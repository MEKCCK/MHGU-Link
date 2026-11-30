// UDS <-> LDN bridge for the MHGU room.  MHXX <-> MHGU only.
//
// Two roles, picked from the game's own traffic:
//   - Host:  the MHXX console creates the hall.  Its beacons become the GU hall
//            (ScanResponse/SyncNetwork); GU Connects are injected into the game
//            as UDS guests (Authentication SEQ1 -> EAPoL-Start); SecureData and
//            Proxy packets are paired by UDS node id / fake IPv4.
//   - Guest: the MHXX console joins a GU hall (the earlier path).
#include "azl/mhgu_bridge.hpp"

#include <algorithm>
#include <cstring>
#include <deque>
#include <optional>
#include <vector>

#include "azl/ldn_wire.hpp"
#include "azl/pia_translate.hpp"
#include "azl/platform.hpp"
#include "azl/uds_frames.hpp"
#include "azl/uds_guest.hpp"
#include "azl/uds_types.hpp"
#include "azl/zstd_frame.hpp"

namespace azl {

namespace {

// MHGU's Pia binds this port; the v1 room's socket proxy compares it on both
// ends, so every translated packet carries it.
constexpr u16 kProxyPort = 12345;
constexpr u64 kBeaconPeriodMs = 100;
constexpr u64 kScanPeriodMs = 1000;
// The hall is a control-plane snapshot: MHGU sends SyncNetwork when its node table changes, not as a
// heartbeat. The UDS beacons keep the session alive; expiring the hall after 3 s silently stopped
// delivering the host's Proxy data (Pia then timed out ~15 s in). Keep it long enough for a quiet
// hall, and let DestroyNetwork/Reset end it.
constexpr u64 kHallMaxAgeMs = 30000;
constexpr u64 kHostBeaconMaxAgeMs = 2000;
constexpr u64 kHostSyncPeriodMs = 1000;
constexpr u64 kGuestHandshakeMs = 5000;
constexpr u16 kLocalNodeId = 2;
constexpr u16 kHostNodeId = 1;
constexpr u16 kBroadcastNodeId = 0xFFFF;
constexpr std::size_t kMhxxPlayers = 4;  // host + 3: the MHXX hall's ceiling
constexpr u64 kMhguCommId = 0x0100770008dd8000ULL;
constexpr u8 kMaxGuests = static_cast<u8>(kMhxxPlayers - 1);

WifiPacket MakePacket(WifiPacket::Type type, const Mac& from, const Mac& to, u8 channel,
                      std::vector<u8> data) {
    WifiPacket packet;
    packet.type = type;
    packet.transmitter_address = from;
    packet.destination_address = to;
    packet.channel = channel;
    packet.data = std::move(data);
    return packet;
}

void CopyName(mhgu::LdnNodeInfo* node, const std::string& name) {
    std::memset(node->user_name.data(), 0, node->user_name.size());
    const std::size_t n = std::min(name.size(), node->user_name.size() - 1);
    std::memcpy(node->user_name.data(), name.data(), n);
}

void NameToNode(const std::string& name, NodeInfo* node) {
    for (std::size_t i = 0; i < 10; ++i) {
        node->username[i] = i < name.size() ? static_cast<u16>(static_cast<u8>(name[i])) : 0;
    }
}

std::string NodeName(const NodeInfo& node) {
    std::string name;
    for (std::size_t i = 0; i < 10 && node.username[i] != 0; ++i) {
        name.push_back(static_cast<char>(node.username[i] & 0xFF));
    }
    return name;
}

std::string LdnName(const mhgu::LdnNodeInfo& node) {
    return std::string(reinterpret_cast<const char*>(node.user_name.data()));
}

Mac MacFor(const std::array<u8, 4>& ip) { return mhgu::MacForIpv4(ip); }

u64 GuestSeed(const std::array<u8, 4>& ip) {
    return 0x4755000000000000ULL | (static_cast<u64>(ip[0]) << 24) |
           (static_cast<u64>(ip[1]) << 16) | (static_cast<u64>(ip[2]) << 8) | ip[3];
}

}  // namespace

class MhguBridge::Impl {
public:
    enum class Role { Unknown, Guest, Host };
    enum class GuestState { AuthSent, AssocSent, EapolSent, Ready };

    struct HostGuest {
        std::array<u8, 4> ip{};
        Mac mac{};
        std::string name;
        u64 seed = 0;
        u16 uds_id = 0;
        GuestState state = GuestState::AuthSent;
        u64 armed_ms = 0;
    };

    explicit Impl(Hooks h, u64 game) : hooks(std::move(h)), game_id(game) {}

    Hooks hooks;
    u64 game_id = 0;
    platform::Mutex mu;

    // Guest role
    mhgu::LdnNetworkInfo hall{};
    bool have_hall = false;
    bool connecting = false;
    bool connected = false;
    bool logoff_sent = false;
    u16 assigned_id = 0;
    std::optional<NodeInfo> self_node;
    mhgu::pia::Context pia_ctx;
    u64 hall_ms = 0;
    u64 last_beacon_ms = 0;
    u64 last_scan_ms = 0;
    u16 sequence = 0;
    u8 game_channel = 0;  ///< the data channel the game's Pia binds (243 in MHXX)

    // Host role
    Role role = Role::Unknown;
    Mac host_mac{};
    u8 host_channel = static_cast<u8>(mhgu::kMhxxChannel);
    u64 host_beacon_ms = 0;
    NetworkInfo host_net{};
    std::vector<NodeInfo> host_nodes;
    std::array<u8, 200> host_appdata{};
    u8 host_appdata_size = 0;
    u64 host_seed = 0;
    u16 host_name[10] = {};
    std::vector<HostGuest> host_guests;
    u64 last_sync_ms = 0;
    bool sync_dirty = false;

    std::deque<WifiPacket> to_game_queue;

    int fast_level = 0;
    u32 hand_over = 1;
    u32 cap_drop = 0;
    u32 send_budget = 0;

    Mac LocalMac() const { return hooks.local_mac ? hooks.local_mac() : Mac{}; }
    std::array<u8, 4> LocalIp() const { return hooks.local_ip ? hooks.local_ip() : std::array<u8, 4>{}; }

    void Reset() {
        hall = mhgu::LdnNetworkInfo{};
        have_hall = false;
        connecting = false;
        connected = false;
        logoff_sent = false;
        assigned_id = 0;
        self_node.reset();
        pia_ctx = mhgu::pia::Context{};
        hall_ms = last_beacon_ms = last_scan_ms = 0;
        sequence = 0;
        game_channel = 0;
        role = Role::Unknown;
        host_mac = Mac{};
        host_beacon_ms = 0;
        host_net = NetworkInfo{};
        host_nodes.clear();
        host_appdata.fill(0);
        host_appdata_size = 0;
        host_seed = 0;
        std::memset(host_name, 0, sizeof(host_name));
        host_guests.clear();
        last_sync_ms = 0;
        sync_dirty = false;
        to_game_queue.clear();
    }

    // ---- Guest helpers (unchanged) -------------------------------------------------------
    void Beacon(std::vector<WifiPacket>* out, u64 now_ms) {
        if (!have_hall) return;
        auto body = mhgu::BuildBeacon(hall, hall.bssid, now_ms * 1000);
        if (body.empty()) return;
        out->push_back(MakePacket(WifiPacket::Type::Beacon, hall.bssid, kBroadcastMac,
                                  static_cast<u8>(mhgu::kMhxxChannel), std::move(body)));
    }

    void Deauth(std::vector<WifiPacket>* out) {
        if (!have_hall) return;
        out->push_back(MakePacket(WifiPacket::Type::Deauthentication, hall.bssid, LocalMac(),
                                  static_cast<u8>(mhgu::kMhxxChannel), {}));
    }

    void RequestConnect(std::optional<mhgu::LdnNodeInfo>* connect) {
        if (connecting) return;
        connecting = true;
        mhgu::LdnNodeInfo node;
        node.ipv4 = LocalIp();
        node.mac = LocalMac();
        node.node_id = 0;
        node.is_connected = 1;
        CopyName(&node, "3DS");
        // The GU room advertises LDN version 1; the game's UDS version (4) would make the
        // host refuse the Connect as a different protocol.
        node.local_communication_version = hall.nodes[0].local_communication_version != 0
                                               ? hall.nodes[0].local_communication_version
                                               : 1;
        *connect = node;
    }

    mhgu::LdnNodeInfo LeavingNode() const {
        mhgu::LdnNodeInfo node;
        node.ipv4 = LocalIp();
        node.mac = LocalMac();
        node.node_id = 0;
        node.is_connected = 0;
        return node;
    }

    std::vector<mhgu::LdnNodeInfo> HallNodes() const {
        return std::vector<mhgu::LdnNodeInfo>(hall.nodes.begin(), hall.nodes.end());
    }

    void SendAll(const std::vector<WifiPacket>& out) const {
        for (const auto& packet : out) {
            if (hooks.to_game) hooks.to_game(packet);
        }
    }

    // ---- Host helpers --------------------------------------------------------------------
    HostGuest* FindGuestByMac(const Mac& mac) {
        for (auto& guest : host_guests) {
            if (guest.mac == mac) return &guest;
        }
        return nullptr;
    }
    HostGuest* FindGuestByIp(const std::array<u8, 4>& ip) {
        for (auto& guest : host_guests) {
            if (guest.ip == ip) return &guest;
        }
        return nullptr;
    }
    HostGuest* FindGuestById(u16 uds_id) {
        for (auto& guest : host_guests) {
            if (guest.state == GuestState::Ready && guest.uds_id == uds_id) return &guest;
        }
        return nullptr;
    }
    HostGuest* OldestWaiting() {
        for (auto& guest : host_guests) {
            if (guest.state == GuestState::EapolSent) return &guest;
        }
        return nullptr;
    }
    std::size_t ReadyCount() const {
        std::size_t count = 0;
        for (const auto& guest : host_guests) {
            if (guest.state == GuestState::Ready) ++count;
        }
        return count;
    }

    mhgu::LdnNetworkInfo HostHall() const {
        mhgu::LdnNetworkInfo out;
        out.id.local_communication_id = kMhguCommId;
        out.id.scene_id = 0;
        out.id.session_high = host_seed ? host_seed : 1;
        out.id.session_low = host_net.network_id() ? host_net.network_id() : 1;
        out.bssid = host_mac;
        out.ssid_length = 4;
        std::memcpy(out.ssid.data(), "MHXX", 4);
        out.channel = static_cast<std::int16_t>(mhgu::kMhxxChannel);
        out.link_level = 3;
        out.network_type = 2;
        out.security_mode = 1;
        out.accept_policy = 0;
        out.has_action_frame = 1;
        // The hall's slot count is the game's own UDS limit (MHXX: 4), not the GU protocol's
        // maximum of 8: the GU side shows it, and the guest's Connect is checked against it.
        const u8 max_nodes = host_net.max_nodes != 0 ? host_net.max_nodes
                                                     : static_cast<u8>(mhgu::kLdnNodeMax);
        out.node_count_max = max_nodes;

        mhgu::LdnNodeInfo host;
        host.ipv4 = LocalIp();
        host.mac = LocalMac();
        host.node_id = 1;
        host.is_connected = 1;
        std::string name;
        for (std::size_t i = 0; i < 10 && host_name[i] != 0; ++i)
            name.push_back(static_cast<char>(host_name[i] & 0xFF));
        CopyName(&host, name.empty() ? "MHXX" : name);
        // The GU side recognises a 3DS-originated hall with the UDS version 4;
        // the guest Connect keeps the hall's own version (see RequestConnect).
        host.local_communication_version = 4;
        out.nodes[0] = host;

        u16 highest = 1;
        for (const auto& guest : host_guests) {
            if (guest.uds_id == 0 || guest.uds_id > max_nodes) {
                continue;
            }
            auto& node = out.nodes[guest.uds_id - 1];
            node.ipv4 = guest.ip;
            node.mac = guest.mac;
            node.node_id = static_cast<std::int8_t>(guest.uds_id);
            node.is_connected = 1;
            CopyName(&node, guest.name);
            node.local_communication_version = 4;
            highest = std::max(highest, guest.uds_id);
        }
        out.node_count = static_cast<u8>(highest);

        out.advertise_data_size = host_appdata_size;
        u8 gu_data[mhgu::kMhxxAppDataSize];
        if (host_appdata_size == mhgu::kMhxxAppDataSize &&
            mhgu::ConvertAppDataToGu(host_appdata.data(), host_appdata_size, gu_data)) {
            std::memcpy(out.advertise_data.data(), gu_data, mhgu::kMhxxAppDataSize);
        } else {
            std::memcpy(out.advertise_data.data(), host_appdata.data(), host_appdata_size);
        }
        out.random_authentication_id = 0;
        return out;
    }

    void QueueAuthSeq1(const HostGuest& guest, std::vector<WifiPacket>* out) const {
        auto auth = GenerateAuthenticationFrame(AuthSeq::Seq1);
        out->push_back(MakePacket(WifiPacket::Type::Authentication, guest.mac, host_mac,
                                  host_channel, std::move(auth)));
    }

    void QueueDeauth(const HostGuest& guest, std::vector<WifiPacket>* out) const {
        out->push_back(MakePacket(WifiPacket::Type::Deauthentication, guest.mac, kBroadcastMac,
                                  host_channel, {}));
    }
};

MhguBridge::MhguBridge(Hooks hooks, u64 game_id)
    : impl_(new Impl(std::move(hooks), game_id)) {}

MhguBridge::~MhguBridge() = default;

void MhguBridge::OnRoomJoined(u64 game_id) {
    platform::LockGuard lock(impl_->mu);
    impl_->game_id = game_id;
    impl_->Reset();
}

void MhguBridge::OnRoomLeft() {
    std::vector<WifiPacket> out;
    {
        platform::LockGuard lock(impl_->mu);
        if (impl_->role == Impl::Role::Host) {
            for (const auto& guest : impl_->host_guests) impl_->QueueDeauth(guest, &out);
        } else if (impl_->connected) {
            impl_->Deauth(&out);
        }
        impl_->Reset();
    }
    impl_->SendAll(out);
}

void MhguBridge::OnRoomInfo(const mhgu::RoomInfo& info) {
    (void)info;  // the plugin's own room-info path drives the member list
}

void MhguBridge::OnTick(u64 now_ms) {
    std::vector<WifiPacket> out;
    bool scan = false;
    std::vector<u8> sync_body;
    bool send_sync = false;
    {
        platform::LockGuard lock(impl_->mu);
        while (!impl_->to_game_queue.empty()) {
            out.push_back(std::move(impl_->to_game_queue.front()));
            impl_->to_game_queue.pop_front();
        }

        if (impl_->role == Impl::Role::Host) {
            if (now_ms - impl_->host_beacon_ms > kHostBeaconMaxAgeMs) {
                impl_->role = Impl::Role::Unknown;
                impl_->host_guests.clear();
                impl_->sync_dirty = false;
            } else {
                for (auto it = impl_->host_guests.begin(); it != impl_->host_guests.end();) {
                    if (it->state != Impl::GuestState::Ready &&
                        now_ms - it->armed_ms > kGuestHandshakeMs) {
                        impl_->QueueDeauth(*it, &out);
                        it = impl_->host_guests.erase(it);
                        impl_->sync_dirty = true;
                    } else {
                        ++it;
                    }
                }
                if (impl_->sync_dirty || now_ms - impl_->last_sync_ms >= kHostSyncPeriodMs) {
                    sync_body = mhgu::BuildNetworkInfo(impl_->HostHall());
                    impl_->last_sync_ms = now_ms;
                    impl_->sync_dirty = false;
                    send_sync = !sync_body.empty();
                }
            }
        } else {
            if (impl_->have_hall && now_ms - impl_->hall_ms > kHallMaxAgeMs) {
                impl_->have_hall = false;
            }
            if (!impl_->have_hall) {
                const auto ip = impl_->LocalIp();
                const bool joined = ip[0] != 0 || ip[1] != 0 || ip[2] != 0 || ip[3] != 0;
                if (joined && now_ms - impl_->last_scan_ms >= kScanPeriodMs) {
                    impl_->last_scan_ms = now_ms;
                    scan = true;
                }
            } else if (now_ms - impl_->last_beacon_ms >= kBeaconPeriodMs) {
                impl_->last_beacon_ms = now_ms;
                impl_->Beacon(&out, now_ms);
            }
        }
    }
    if (scan && impl_->hooks.scan) impl_->hooks.scan();
    impl_->SendAll(out);
    if (send_sync && impl_->hooks.ldn_send) {
        impl_->hooks.ldn_send(mhgu::LdnType::SyncNetwork, sync_body, true);
    }
}

void MhguBridge::OnLdn(mhgu::LdnType type, const std::array<u8, 4>& from, bool broadcast,
                       const std::vector<u8>& body) {
    (void)broadcast;
    std::vector<WifiPacket> out;
    std::vector<u8> response;
    bool send_response = false;
    mhgu::LdnType response_type = mhgu::LdnType::ScanResponse;
    {
        platform::LockGuard lock(impl_->mu);
        auto handle = [&]() {
            if (impl_->role == Impl::Role::Host) {
                if (type == mhgu::LdnType::Scan) {
                    response = mhgu::BuildNetworkInfo(impl_->HostHall());
                    send_response = !response.empty();
                    return;
                }
                if (type == mhgu::LdnType::Connect) {
                    mhgu::LdnNodeInfo node;
                    if (!mhgu::ParseNodeInfo(body.data(), body.size(), &node)) return;
                    if (impl_->host_guests.size() >= kMaxGuests) return;
                    const u8 max_nodes = impl_->host_net.max_nodes != 0
                        ? impl_->host_net.max_nodes
                        : static_cast<u8>(mhgu::kLdnNodeMax);
                    u16 id = 2;
                    while (id <= max_nodes) {
                        bool used = false;
                        for (const auto& guest : impl_->host_guests) used |= guest.uds_id == id;
                        if (!used) break;
                        ++id;
                    }
                    if (id > max_nodes) return;
                    Impl::HostGuest guest;
                    guest.ip = from;
                    guest.mac = MacFor(from);
                    guest.name = LdnName(node);
                    guest.seed = GuestSeed(from);
                    guest.uds_id = id;
                    guest.armed_ms = platform::NowMs();
                    guest.state = Impl::GuestState::AuthSent;
                    impl_->host_guests.push_back(guest);
                    impl_->QueueAuthSeq1(guest, &out);
                    impl_->sync_dirty = true;
                    return;
                }
                if (type == mhgu::LdnType::Disconnect) {
                    mhgu::LdnNodeInfo node;
                    if (!mhgu::ParseNodeInfo(body.data(), body.size(), &node)) return;
                    auto it = std::find_if(
                        impl_->host_guests.begin(), impl_->host_guests.end(),
                        [&](const Impl::HostGuest& guest) {
                            return guest.ip == from || guest.mac == node.mac;
                        });
                    if (it == impl_->host_guests.end()) return;
                    impl_->QueueDeauth(*it, &out);
                    impl_->host_guests.erase(it);
                    impl_->sync_dirty = true;
                    return;
                }
                if (type == mhgu::LdnType::DestroyNetwork) {
                    for (const auto& guest : impl_->host_guests) impl_->QueueDeauth(guest, &out);
                    impl_->host_guests.clear();
                    impl_->sync_dirty = true;
                }
                return;
            }

            // Guest role (unchanged).
            if (type == mhgu::LdnType::ScanResponse || type == mhgu::LdnType::SyncNetwork) {
                mhgu::LdnNetworkInfo hall;
                if (!mhgu::ParseNetworkInfo(body.data(), body.size(), &hall)) return;
                impl_->hall = hall;
                impl_->have_hall = true;
                impl_->hall_ms = platform::NowMs();
                impl_->Beacon(&out, impl_->hall_ms);
                if (type == mhgu::LdnType::SyncNetwork &&
                    (impl_->connecting || impl_->connected) && !impl_->logoff_sent) {
                    u16 self = 0;
                    for (std::size_t slot = 0; slot < hall.nodes.size(); ++slot) {
                        const auto& node = hall.nodes[slot];
                        if (node.is_connected == 0) continue;
                        if (node.mac == impl_->LocalMac() || node.ipv4 == impl_->LocalIp()) {
                            // The LDN slot is 0-based; nwm::UDS numbers its nodes from 1.
                            self = static_cast<u16>(slot + 1);
                            break;
                        }
                    }
                    if (self != 0) {
                        impl_->assigned_id = self;
                        auto map = mhgu::BuildNodeMap(hall);
                        if (!map.empty()) {
                            // The engine only takes a NodeMap from the hall's host.
                            out.push_back(MakePacket(WifiPacket::Type::NodeMap,
                                                     impl_->hall.bssid, kBroadcastMac,
                                                     static_cast<u8>(mhgu::kMhxxChannel),
                                                     std::move(map)));
                        }
                        auto logoff = impl_->self_node
                                          ? mhgu::BuildEapolLogoffIdentified(
                                                self, impl_->HallNodes(), *impl_->self_node)
                                          : mhgu::BuildEapolLogoff(self, impl_->HallNodes());
                        if (!logoff.empty()) {
                            out.push_back(MakePacket(WifiPacket::Type::Data, hall.bssid,
                                                     impl_->LocalMac(),
                                                     static_cast<u8>(mhgu::kMhxxChannel),
                                                     std::move(logoff)));
                        }
                        impl_->logoff_sent = true;
                        impl_->connected = true;
                        impl_->connecting = false;
                    }
                }
                return;
            }
            if (type == mhgu::LdnType::Disconnect) {
                mhgu::LdnNodeInfo node;
                if (mhgu::ParseNodeInfo(body.data(), body.size(), &node) &&
                    node.mac == impl_->LocalMac()) {
                    if (impl_->connected) impl_->Deauth(&out);
                    impl_->connecting = false;
                    impl_->connected = false;
                }
                return;
            }
            if (type == mhgu::LdnType::DestroyNetwork) {
                if (impl_->connected) impl_->Deauth(&out);
                impl_->Reset();
            }
        };
        handle();
    }
    impl_->SendAll(out);
    if (send_response && impl_->hooks.ldn_send) {
        impl_->hooks.ldn_send(response_type, response, true);
    }
}

void MhguBridge::OnProxy(const mhgu::ProxyPacket& packet) {
    std::vector<WifiPacket> out;
    {
        platform::LockGuard lock(impl_->mu);
        auto handle = [&]() {
            if (impl_->role == Impl::Role::Host) {
                Impl::HostGuest* guest = impl_->FindGuestByIp(packet.local_ip);
                if (guest == nullptr || guest->state != Impl::GuestState::Ready) return;
                std::vector<u8> plain;
                if (!mhgu::ZstdDecode(packet.data.data(), packet.data.size(),
                                      mhgu::kZstdMaxOutput, &plain)) {
                    return;
                }
                auto frame = GenerateDataPayload(plain.data(), plain.size(), 1, kHostNodeId,
                                                 guest->uds_id, impl_->sequence++);
                out.push_back(MakePacket(WifiPacket::Type::Data, guest->mac, impl_->host_mac,
                                         impl_->host_channel, std::move(frame)));
                return;
            }

            if (!impl_->have_hall) return;
            std::vector<u8> plain;
            if (!mhgu::ZstdDecode(packet.data.data(), packet.data.size(), mhgu::kZstdMaxOutput,
                                  &plain)) {
                return;
            }
            // The GU host's join accept is where its short id and identity word come from; keep
            // them before the packet is shrunk to XX.
            // The GU side names its short id in the join request it sends before the guest's
            // own request can be expanded; the accept carries it in a different field.
            if (plain.size() == 120 && plain[32] == 0x01 && plain[34] == 0x07) {
                if (plain[35] == 0x01) {
                    impl_->pia_ctx.host_short =
                        static_cast<u16>((plain[53] << 8) | plain[52]);
                    std::memcpy(impl_->pia_ctx.host_word.data(), plain.data() + 62, 4);
                    impl_->pia_ctx.have_host_short = true;
                } else if (plain[35] == 0x00) {
                    impl_->pia_ctx.host_short =
                        static_cast<u16>((plain[56] << 8) | plain[57]);
                    impl_->pia_ctx.have_host_short = true;
                }
            }
            impl_->pia_ctx.host_ip = impl_->hall.nodes[0].ipv4;
            mhgu::pia::GuToXx(&plain, &impl_->pia_ctx);
            const u8 channel = impl_->game_channel != 0 ? impl_->game_channel : 243;
            auto frame = GenerateDataPayload(plain.data(), plain.size(), channel, kLocalNodeId,
                                             kHostNodeId, impl_->sequence++);
            out.push_back(MakePacket(WifiPacket::Type::Data, impl_->hall.bssid, impl_->LocalMac(),
                                     static_cast<u8>(mhgu::kMhxxChannel), std::move(frame)));
        };
        handle();
    }
    impl_->SendAll(out);
}

void MhguBridge::OnWifiFromGame(const WifiPacket& packet) {
    std::vector<WifiPacket> out;
    std::vector<mhgu::ProxyPacket> proxies;
    std::optional<mhgu::LdnNodeInfo> connect;
    std::optional<mhgu::LdnNodeInfo> disconnect;
    {
        platform::LockGuard lock(impl_->mu);
        auto handle = [&]() {
            // A beacon from the game means the console is the UDS host: switch roles.
            if (packet.type == WifiPacket::Type::Beacon) {
                DecodedBeacon decoded;
                if (!DecodeBeaconFrame(packet.data, packet.transmitter_address, &decoded)) return;
                impl_->role = Impl::Role::Host;
                impl_->host_mac = packet.transmitter_address;
                impl_->host_channel = packet.channel;
                impl_->host_net = decoded.network;
                impl_->host_nodes = decoded.nodes;
                impl_->host_appdata_size = static_cast<u8>(
                    std::min<std::size_t>(decoded.application_data.size(), impl_->host_appdata.size()));
                impl_->host_appdata.fill(0);
                std::memcpy(impl_->host_appdata.data(), decoded.application_data.data(),
                            impl_->host_appdata_size);
                impl_->host_seed = decoded.nodes.empty() ? 0 : decoded.nodes[0].friend_code_seed;
                std::memset(impl_->host_name, 0, sizeof(impl_->host_name));
                if (!decoded.nodes.empty()) {
                    std::memcpy(impl_->host_name, decoded.nodes[0].username,
                                sizeof(impl_->host_name));
                }
                impl_->host_beacon_ms = platform::NowMs();
                impl_->sync_dirty = true;
                return;
            }

            if (impl_->role == Impl::Role::Host) {
                if (packet.type == WifiPacket::Type::Authentication) {
                    AuthSeq seq;
                    if (!mhgu::ParseClientAuth(packet.data, &seq) || seq != AuthSeq::Seq2) return;
                    Impl::HostGuest* guest = impl_->FindGuestByMac(packet.destination_address);
                    if (guest != nullptr && guest->state == Impl::GuestState::AuthSent) {
                        guest->state = Impl::GuestState::AssocSent;
                    }
                    return;
                }
                if (packet.type == WifiPacket::Type::AssociationResponse) {
                    Impl::HostGuest* guest = impl_->FindGuestByMac(packet.destination_address);
                    if (guest == nullptr || guest->state != Impl::GuestState::AssocSent) return;
                    NodeInfo node;
                    node.friend_code_seed = guest->seed;
                    NameToNode(guest->name, &node);
                    node.network_node_id = 0;
                    auto start = GenerateEapolStartFrame(1, ConnectionType::Client, node);
                    out.push_back(MakePacket(WifiPacket::Type::Data, guest->mac, impl_->host_mac,
                                             impl_->host_channel, std::move(start)));
                    guest->state = Impl::GuestState::EapolSent;
                    return;
                }
                if (packet.type == WifiPacket::Type::Data) {
                    EtherType ether;
                    if (!GetFrameEtherType(packet.data, &ether)) return;
                    if (ether == EtherType::EAPoL) {
                        EapolLogoff logoff;
                        if (!ParseEapolLogoffFrame(packet.data, &logoff)) return;
                        const u16 id = logoff.assigned_node_id;
                        if (id < 2 || id > mhgu::kLdnNodeMax) return;
                        Impl::HostGuest* guest = nullptr;
                        const NodeInfo& admitted = logoff.nodes[id - 1];
                        for (auto& candidate : impl_->host_guests) {
                            if (candidate.state != Impl::GuestState::EapolSent) continue;
                            if (admitted.network_node_id == id &&
                                admitted.friend_code_seed == candidate.seed &&
                                NodeName(admitted) == candidate.name) {
                                guest = &candidate;
                                break;
                            }
                        }
                        if (guest == nullptr) guest = impl_->OldestWaiting();
                        if (guest == nullptr) return;
                        guest->uds_id = id;
                        guest->state = Impl::GuestState::Ready;
                        impl_->sync_dirty = true;
                        return;
                    }
                    if (ether != EtherType::SecureData) return;
                    SecureDataHeader header;
                    if (!ParseSecureDataHeader(packet.data, &header)) return;
                    if (header.src_node_id != kHostNodeId) return;  // host -> guest only
                    const std::size_t offset = kLlcHeaderSize + kSecureDataHeaderSize;
                    const std::size_t size = header.ActualDataSize();
                    if (offset + size > packet.data.size()) return;
                    const u8* payload = packet.data.data() + offset;
                    const bool broadcast_to_all = header.dest_node_id == kBroadcastNodeId;
                    for (auto& guest : impl_->host_guests) {
                        if (guest.state != Impl::GuestState::Ready) continue;
                        if (!broadcast_to_all && guest.uds_id != header.dest_node_id) continue;
                        mhgu::ProxyPacket proxy;
                        proxy.local_ip = impl_->LocalIp();
                        proxy.local_port = kProxyPort;
                        proxy.remote_domain = 1;
                        proxy.remote_ip = guest.ip;
                        proxy.remote_port = kProxyPort;
                        proxy.protocol = 4;  // UDP
                        proxy.broadcast = broadcast_to_all;
                        if (!mhgu::ZstdRawEncode(payload, size, &proxy.data)) continue;
                        proxies.push_back(std::move(proxy));
                    }
                    return;
                }
                return;
            }

            // ---- Guest role (unchanged) --------------------------------------------------
            if (!impl_->have_hall) return;

            if (packet.type == WifiPacket::Type::Authentication) {
                bool seq1 = false;
                if (!mhgu::ParseClientAuth(packet.data, &seq1) || !seq1) return;
                auto auth = mhgu::BuildAuthSeq2();
                if (!auth.empty()) {
                    out.push_back(MakePacket(WifiPacket::Type::Authentication, impl_->hall.bssid,
                                             impl_->LocalMac(), packet.channel, std::move(auth)));
                }
                auto assoc = mhgu::BuildAssocResponse(0);
                if (!assoc.empty()) {
                    out.push_back(MakePacket(WifiPacket::Type::AssociationResponse,
                                             impl_->hall.bssid, impl_->LocalMac(), packet.channel,
                                             std::move(assoc)));
                }
                // The room's Connect goes out after the game's EAPoL-Start, not at Auth: the
                // GU host assigns the node id in its SyncNetwork answer to that Connect.
                return;
            }

            if (packet.type == WifiPacket::Type::Deauthentication) {
                if (impl_->connected) {
                    impl_->connected = false;
                    disconnect = impl_->LeavingNode();
                }
                impl_->connecting = false;
                return;
            }

            if (packet.type != WifiPacket::Type::Data) return;

            EtherType ether;
            if (!GetFrameEtherType(packet.data, &ether)) return;

            if (ether == EtherType::EAPoL) {
                EapolStart start;
                if (mhgu::ParseClientEapolStart(packet.data, &start)) {
                    // The game's own identity (seed + name) is what its admission Logoff must
                    // match; keep it for the Connect name and the injected Logoff.
                    impl_->self_node = start.node;
                    // The room Connect; the game's NodeMap + Logoff wait for the SyncNetwork
                    // answer, which names the node id the GU host assigned.
                    impl_->RequestConnect(&connect);
                    return;
                }
                EapolLogoff logoff;
                if (ParseEapolLogoffFrame(packet.data, &logoff)) {
                    if (impl_->connected) {
                        impl_->connected = false;
                        disconnect = impl_->LeavingNode();
                    }
                    impl_->connecting = false;
                }
                return;
            }

            if (ether != EtherType::SecureData) return;
            SecureDataHeader header;
            if (!ParseSecureDataHeader(packet.data, &header)) return;
            impl_->game_channel = header.data_channel;
            const std::size_t offset = kLlcHeaderSize + kSecureDataHeaderSize;
            const std::size_t size = header.ActualDataSize();
            if (offset + size > packet.data.size()) return;

            mhgu::ProxyPacket proxy;
            proxy.local_ip = impl_->LocalIp();
            proxy.local_port = kProxyPort;
            proxy.remote_domain = 1;
            proxy.remote_ip = impl_->hall.nodes[0].ipv4;
            proxy.remote_port = kProxyPort;
            proxy.protocol = 4;  // UDP
            proxy.broadcast = packet.destination_address == kBroadcastMac;
            std::vector<u8> pia(packet.data.begin() + offset,
                                packet.data.begin() + offset + size);
            impl_->pia_ctx.local_ip = impl_->LocalIp();
            if (impl_->self_node) {
                impl_->pia_ctx.local_word = mhgu::pia::IdentityWordFromSeed(
                    impl_->self_node->friend_code_seed);
            }
            if (!impl_->pia_ctx.have_host_short && impl_->have_hall) {
                // The GU host's short id is the last two bytes of its endpoint, the same pair
                // the join accept names; the hall carries the host endpoint.
                const auto& hip = impl_->hall.nodes[0].ipv4;
                impl_->pia_ctx.host_short =
                    static_cast<u16>((hip[3] << 8) | hip[2]);
                impl_->pia_ctx.have_host_short = true;
            }
            if (impl_->have_hall) {
                // The GU hall's advertise carries the session-blob host id at 0x14..0x1b; the
                // member-table fallback needs the room's node id -> fake IPv4 table.
                std::memcpy(impl_->pia_ctx.host_id.data(),
                            impl_->hall.advertise_data.data() + 0x14, 8);
                impl_->pia_ctx.station_count = 0;
                for (std::size_t i = 0; i < impl_->hall.nodes.size() &&
                                        impl_->pia_ctx.station_count < 8; ++i) {
                    const auto& node = impl_->hall.nodes[i];
                    if (node.is_connected == 0) continue;
                    auto& station =
                        impl_->pia_ctx.stations[impl_->pia_ctx.station_count++];
                    station.fake_ip = node.ipv4;
                    station.uds_node_id = static_cast<u16>(i + 1);
                }
            }
            mhgu::pia::XxToGu(&pia, &impl_->pia_ctx);
            if (!mhgu::ZstdRawEncode(pia.data(), pia.size(), &proxy.data)) return;
            proxies.push_back(std::move(proxy));
        };
        handle();
        for (auto& packet : out) impl_->to_game_queue.push_back(std::move(packet));
    }
    if (connect && impl_->hooks.connect) impl_->hooks.connect(*connect);
    if (disconnect && impl_->hooks.disconnect) impl_->hooks.disconnect(*disconnect);
    for (const auto& proxy : proxies) {
        if (impl_->hooks.proxy) impl_->hooks.proxy(proxy);
    }
}

void MhguBridge::SetFastData(int level) {
    platform::LockGuard lock(impl_->mu);
    impl_->fast_level = level;
}

void MhguBridge::SetHandOverBurst(u32 packets) {
    platform::LockGuard lock(impl_->mu);
    impl_->hand_over = packets;
}

void MhguBridge::SetCapDrop(u32 placeholders) {
    platform::LockGuard lock(impl_->mu);
    impl_->cap_drop = placeholders;
}

void MhguBridge::SetSendBudget(u32 bytes) {
    platform::LockGuard lock(impl_->mu);
    impl_->send_budget = bytes;
}

}  // namespace azl
