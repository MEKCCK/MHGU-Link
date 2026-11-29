// Yuzu/suyu v1 room client for the MHGU side of the MHXX <-> MHGU bridge.
//
// Wire format = SFML-style packet: big-endian integers, strings and vectors prefixed with a
// u32 length.  ENet 1.3, channel 0, reliable, the message itself as the packet body (no
// length prefix).  The codec follows xxgu-gateway/room-client/src/protocol.cpp.
#include "azl/room_v1.hpp"

#include <enet/enet.h>

#include <algorithm>
#include <cstring>
#include <deque>

#include "azl/room_proto.hpp"

namespace azl {
namespace mhgu {

namespace {

constexpr u32 kNetworkVersion = 1;
constexpr std::size_t kNumChannels = 1;
constexpr u32 kConnectTimeoutMs = 5000;
constexpr u32 kJoinTimeoutMs = 10000;
constexpr u32 kServiceTimeoutMs = 3;
constexpr u32 kGoodbyeWaitMs = 200;
constexpr u32 kStopJoinMs = 2000;
// ENet's defaults for one packet / the unprocessed data of a peer are 32 MB each; the room
// sends LDN bodies (1.1 KB) and room information (a few KB), so these are generous.
constexpr std::size_t kMaxPacketSize = 64 * 1024;
constexpr std::size_t kMaxWaitingData = 192 * 1024;

// v1 message ids (PROTOCOL.md 3.1).
enum MessageId : u8 {
    IdJoinRequest = 1,
    IdJoinSuccess = 2,
    IdRoomInformation = 3,
    IdSetGameInfo = 4,
    IdProxyPacket = 5,
    IdLdnPacket = 6,
    IdChatMessage = 7,
    IdNameCollision = 8,
    IdIpCollision = 9,
    IdVersionMismatch = 10,
    IdWrongPassword = 11,
    IdCloseRoom = 12,
    IdRoomIsFull = 13,
    IdStatusMessage = 14,
    IdHostKicked = 15,
    IdHostBanned = 16,
    IdModPermissionDenied = 22,
    IdModNoSuchUser = 23,
    IdJoinSuccessAsMod = 24,
};

constexpr std::array<u8, 4> kNoPreferredIp{255, 255, 255, 255};
constexpr std::array<u8, 4> kAnyIp{0, 0, 0, 0};

void WriteIp(room::PacketWriter& w, const std::array<u8, 4>& ip) {
    for (const u8 b : ip) {
        w.U8(b);
    }
}

std::array<u8, 4> ReadIp(room::PacketReader& r) {
    std::array<u8, 4> ip{};
    for (u8& b : ip) {
        b = r.U8();
    }
    return ip;
}

std::vector<u8> EncodeJoinRequest(const std::string& nickname, const std::string& password) {
    room::PacketWriter w;
    w.U8(IdJoinRequest);
    w.String(nickname);
    WriteIp(w, kNoPreferredIp);
    w.U32(kNetworkVersion);
    w.String(password);
    w.String("");  // token
    return w.Take();
}

std::vector<u8> EncodeSetGameInfo(const std::string& name, u64 id) {
    room::PacketWriter w;
    w.U8(IdSetGameInfo);
    w.String(name);
    w.U64(id);
    w.String("");  // game version
    return w.Take();
}

std::vector<u8> EncodeLdnPacket(LdnType type, const std::array<u8, 4>& local_ip,
                                const std::array<u8, 4>& remote_ip, bool broadcast,
                                const std::vector<u8>& body) {
    room::PacketWriter w;
    w.U8(IdLdnPacket);
    w.U8(static_cast<u8>(type));
    WriteIp(w, local_ip);
    WriteIp(w, remote_ip);
    w.U8(broadcast ? 1 : 0);
    w.ByteVector(body);
    return w.Take();
}

std::vector<u8> EncodeProxyPacket(const ProxyPacket& packet) {
    room::PacketWriter w;
    w.U8(IdProxyPacket);
    // Local endpoint: the fake IP the room assigned.  Its domain is INET like the remote's;
    // ProxyPacket only carries the remote domain.
    w.U8(1);
    WriteIp(w, packet.local_ip);
    w.U16(packet.local_port);
    w.U8(packet.remote_domain);
    WriteIp(w, packet.remote_ip);
    w.U16(packet.remote_port);
    w.U8(packet.protocol);
    w.U8(packet.broadcast ? 1 : 0);
    w.ByteVector(packet.data);
    return w.Take();
}

bool DecodeRoomInformation(const u8* data, std::size_t size, RoomInfo* out) {
    room::PacketReader r(data, size);
    r.Skip(1);
    RoomInfo info;
    info.name = r.String(room::kKeepRoomName);
    info.description = r.String(room::kKeepDescription);
    info.member_slots = r.U32();
    info.port = r.U16();
    info.preferred_game = r.String(room::kKeepGameName);
    info.host_username = r.String(room::kKeepHostUsername);
    const u32 count = r.U32();
    // Every member carries seven string prefixes / raw fields and a u64: at least 36 bytes.
    if (!r.ok() || count > size / 36 || (info.member_slots != 0 && count > info.member_slots)) {
        return false;
    }
    info.members.clear();
    info.members.reserve(count);
    for (u32 i = 0; i < count; ++i) {
        RoomMember member;
        member.nickname = r.String(room::kKeepNickname);
        member.fake_ip = ReadIp(r);
        member.game_name = r.String(room::kKeepGameName);
        member.game_id = r.U64();
        r.String(0);  // game version
        r.String(0);  // username
        r.String(0);  // display name
        r.String(0);  // avatar URL
        if (!r.ok()) {
            return false;
        }
        info.members.push_back(std::move(member));
    }
    if (!r.ok()) {
        return false;
    }
    *out = std::move(info);
    return true;
}

bool DecodeProxyPacket(const u8* data, std::size_t size, ProxyPacket* out) {
    room::PacketReader r(data, size);
    r.Skip(1);
    const u8 local_domain = r.U8();
    ProxyPacket packet;
    packet.local_ip = ReadIp(r);
    packet.local_port = r.U16();
    packet.remote_domain = r.U8();
    packet.remote_ip = ReadIp(r);
    packet.remote_port = r.U16();
    packet.protocol = r.U8();
    const u8 broadcast = r.U8();
    packet.data = r.ByteVector();
    if (!r.ok() || local_domain > 1 || packet.remote_domain > 1 || broadcast > 1) {
        return false;
    }
    packet.broadcast = broadcast != 0;
    *out = std::move(packet);
    return true;
}

bool DecodeLdnPacket(const u8* data, std::size_t size, LdnType* type,
                     std::array<u8, 4>* local_ip, std::array<u8, 4>* remote_ip, bool* broadcast,
                     std::vector<u8>* body) {
    room::PacketReader r(data, size);
    r.Skip(1);
    const u8 raw_type = r.U8();
    const std::array<u8, 4> local = ReadIp(r);
    const std::array<u8, 4> remote = ReadIp(r);
    const u8 raw_broadcast = r.U8();
    std::vector<u8> payload = r.ByteVector();
    if (!r.ok() || raw_type > static_cast<u8>(LdnType::DestroyNetwork) || raw_broadcast > 1) {
        return false;
    }
    *type = static_cast<LdnType>(raw_type);
    *local_ip = local;
    *remote_ip = remote;
    *broadcast = raw_broadcast != 0;
    *body = std::move(payload);
    return true;
}

bool DecodeJoinSuccess(const u8* data, std::size_t size, std::array<u8, 4>* ip) {
    if (size != 5) {
        return false;
    }
    room::PacketReader r(data, size);
    r.Skip(1);
    *ip = ReadIp(r);
    return r.ok();
}

bool DecodeChat(const u8* data, std::size_t size, std::string* nickname, std::string* message) {
    room::PacketReader r(data, size);
    r.Skip(1);
    *nickname = r.String(64);
    r.String(64);  // username
    *message = r.String(512);
    return r.ok();
}

bool DecodeStatus(const u8* data, std::size_t size) {
    room::PacketReader r(data, size);
    r.Skip(1);
    const u8 type = r.U8();
    r.String(64);
    r.String(64);
    return r.ok() && type >= 1 && type <= 5;
}

RoomV1Client::Error ErrorForMessage(u8 id) {
    switch (id) {
    case IdNameCollision:
        return RoomV1Client::Error::NameCollision;
    case IdIpCollision:
        return RoomV1Client::Error::IpCollision;
    case IdVersionMismatch:
        return RoomV1Client::Error::WrongVersion;
    case IdWrongPassword:
        return RoomV1Client::Error::WrongPassword;
    case IdCloseRoom:
        return RoomV1Client::Error::RoomClosed;
    case IdRoomIsFull:
        return RoomV1Client::Error::RoomFull;
    case IdHostKicked:
        return RoomV1Client::Error::HostKicked;
    case IdHostBanned:
        return RoomV1Client::Error::HostBanned;
    default:
        return RoomV1Client::Error::UnknownError;
    }
}

}  // namespace

class RoomV1Client::Impl {
public:
    using State = RoomV1Client::State;
    using Error = RoomV1Client::Error;
    using LdnCallback =
        std::function<void(LdnType, const std::array<u8, 4>&, bool, const std::vector<u8>&)>;

    explicit Impl(RoomV1Client* owner) : owner_(owner) {}

    bool Start(const Config& config);
    bool Stop();
    void RequestStop(bool quick);
    bool StopWithin(u32 timeout_ms);

    std::array<u8, 4> fake_ip() const {
        platform::LockGuard lock(mutex_);
        return fake_ip_;
    }
    RoomInfo room_info() const {
        platform::LockGuard lock(mutex_);
        return room_info_;
    }

    void SendScan();
    void SendLdnPacket(LdnType type, const std::vector<u8>& body, bool broadcast);
    void SendConnect(const LdnNodeInfo& node);
    void SendDisconnect(const LdnNodeInfo& node);
    void SendDestroyNetwork();
    void SendProxy(const ProxyPacket& packet);
    void SendGameInfo(const std::string& name, u64 id);

    void SetRoomInfoCallback(std::function<void(const RoomInfo&)> cb) {
        platform::LockGuard lock(mutex_);
        room_info_cb_ = std::move(cb);
        cb_generation_.fetch_add(1);
    }
    void SetStateCallback(std::function<void(State, Error)> cb) {
        platform::LockGuard lock(mutex_);
        state_cb_ = std::move(cb);
        cb_generation_.fetch_add(1);
    }
    void SetTickCallback(std::function<void(u64)> cb) {
        platform::LockGuard lock(mutex_);
        tick_cb_ = std::move(cb);
        cb_generation_.fetch_add(1);
    }
    void SetLdnCallback(LdnCallback cb) {
        platform::LockGuard lock(mutex_);
        ldn_cb_ = std::move(cb);
        cb_generation_.fetch_add(1);
    }
    void SetProxyCallback(std::function<void(const ProxyPacket&)> cb) {
        platform::LockGuard lock(mutex_);
        proxy_cb_ = std::move(cb);
        cb_generation_.fetch_add(1);
    }
    void SetChatCallback(std::function<void(const std::string&, const std::string&)> cb) {
        platform::LockGuard lock(mutex_);
        chat_cb_ = std::move(cb);
        cb_generation_.fetch_add(1);
    }

private:
    void Run(Config config, u32 generation);
    bool Live(u32 generation) const {
        return generation_.load() == generation;
    }
    void PublishState(State state);
    void Fail(Error error);
    void Enqueue(std::vector<u8> bytes, bool expendable);

    RoomV1Client* owner_;
    platform::Thread thread_;
    std::atomic<u32> generation_{0};
    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> quick_stop_{false};
    std::atomic<u32> cb_generation_{0};

    mutable platform::Mutex mutex_;  // guards everything below
    TxQueue tx_;
    RoomInfo room_info_;
    std::array<u8, 4> fake_ip_{};
    std::array<u8, 4> host_ip_{};  ///< the hall's sender, learned from ScanResponse/SyncNetwork
    std::function<void(const RoomInfo&)> room_info_cb_;
    std::function<void(State, Error)> state_cb_;
    std::function<void(u64)> tick_cb_;
    LdnCallback ldn_cb_;
    std::function<void(const ProxyPacket&)> proxy_cb_;
    std::function<void(const std::string&, const std::string&)> chat_cb_;
};

void RoomV1Client::Impl::PublishState(State state) {
    owner_->state_.store(static_cast<int>(state));
    std::function<void(State, Error)> cb;
    {
        platform::LockGuard lock(mutex_);
        cb = state_cb_;
    }
    if (cb) {
        cb(state, static_cast<Error>(owner_->error_.load()));
    }
}

void RoomV1Client::Impl::Fail(Error error) {
    owner_->error_.store(static_cast<int>(error));
    PublishState(State::Failed);
}

void RoomV1Client::Impl::Enqueue(std::vector<u8> bytes, bool expendable) {
    TxQueue::Item item;
    item.bytes = std::move(bytes);
    const u64 now = platform::NowMs();
    item.queued_ms = now;
    item.reliable = true;
    item.expendable = expendable;
    TxQueue::Drops drops;
    platform::LockGuard lock(mutex_);
    tx_.Push(std::move(item), now, &drops);
}

bool RoomV1Client::Impl::Start(const Config& config) {
    Stop();
    // The session's number is taken before the flags are cleared: a thread Stop() gave up on and
    // that wakes up now sees another number, whatever it reads in stop_requested_.
    const u32 generation = generation_.fetch_add(1) + 1;
    stop_requested_.store(false);
    quick_stop_.store(false);
    owner_->error_.store(static_cast<int>(Error::None));
    {
        platform::LockGuard lock(mutex_);
        tx_.Clear();
        room_info_ = RoomInfo{};
        fake_ip_ = std::array<u8, 4>{};
    }
    PublishState(State::Connecting);
    if (!thread_.Start([this, config, generation]() { Run(config, generation); })) {
        Fail(Error::UnknownError);
        return false;
    }
    return true;
}

bool RoomV1Client::Impl::Stop() {
    stop_requested_.store(true);
    // Bounded: a network thread stuck in a service call (or not scheduled) must not hang whoever
    // stops the client.  It is left to finish on its own, its session void.
    const bool ended = thread_.JoinTimeout(kStopJoinMs);
    if (!ended) {
        generation_.fetch_add(1);
    }
    if (owner_->state() != State::Idle) {
        PublishState(State::Idle);
    }
    return ended;
}

void RoomV1Client::Impl::RequestStop(bool quick) {
    quick_stop_.store(quick);
    stop_requested_.store(true);
}

bool RoomV1Client::Impl::StopWithin(u32 timeout_ms) {
    RequestStop(true);
    if (!thread_.JoinTimeout(timeout_ms)) {
        return false;
    }
    if (owner_->state() != State::Idle) {
        PublishState(State::Idle);
    }
    return true;
}

void RoomV1Client::Impl::SendScan() {
    if (owner_->state() != State::Joined) {
        return;
    }
    std::array<u8, 4> local;
    {
        platform::LockGuard lock(mutex_);
        local = fake_ip_;
    }
    Enqueue(EncodeLdnPacket(LdnType::Scan, local, kAnyIp, true, {}), false);
}

void RoomV1Client::Impl::SendLdnPacket(LdnType type, const std::vector<u8>& body, bool broadcast) {
    if (owner_->state() != State::Joined) {
        return;
    }
    std::array<u8, 4> local;
    {
        platform::LockGuard lock(mutex_);
        local = fake_ip_;
    }
    Enqueue(EncodeLdnPacket(type, local, kAnyIp, broadcast, body), false);
}

void RoomV1Client::Impl::SendConnect(const LdnNodeInfo& node) {
    if (owner_->state() != State::Joined) {
        return;
    }
    std::array<u8, 4> local;
    std::array<u8, 4> host;
    {
        platform::LockGuard lock(mutex_);
        local = fake_ip_;
        host = host_ip_;
    }
    // The room's relay sends a unicast LDN packet to remote_ip, or to the room host
    // when that address is unknown; the MHXX guest must address the GU hall's sender.
    // Before any ScanResponse has named it, broadcast once (the acceptable fallback).
    const std::vector<u8> body = BuildNodeInfo(node);
    if (body.empty()) {
        return;  // a name that is not NUL terminated cannot be put on the wire
    }
    const bool any = host == kAnyIp;
    Enqueue(EncodeLdnPacket(LdnType::Connect, local, any ? kAnyIp : host, any, body), false);
}

void RoomV1Client::Impl::SendDisconnect(const LdnNodeInfo& node) {
    if (owner_->state() != State::Joined) {
        return;
    }
    std::array<u8, 4> local;
    std::array<u8, 4> host;
    {
        platform::LockGuard lock(mutex_);
        local = fake_ip_;
        host = host_ip_;
    }
    const std::vector<u8> body = BuildNodeInfo(node);
    if (body.empty()) {
        return;
    }
    const bool any = host == kAnyIp;
    Enqueue(EncodeLdnPacket(LdnType::Disconnect, local, any ? kAnyIp : host, any, body), false);
}

void RoomV1Client::Impl::SendDestroyNetwork() {
    if (owner_->state() != State::Joined) {
        return;
    }
    std::array<u8, 4> local;
    {
        platform::LockGuard lock(mutex_);
        local = fake_ip_;
    }
    Enqueue(EncodeLdnPacket(LdnType::DestroyNetwork, local, kAnyIp, true, {}), false);
}

void RoomV1Client::Impl::SendProxy(const ProxyPacket& packet) {
    if (owner_->state() != State::Joined) {
        return;
    }
    Enqueue(EncodeProxyPacket(packet), true);  // game data may go stale on a stalled link
}

void RoomV1Client::Impl::SendGameInfo(const std::string& name, u64 id) {
    if (owner_->state() != State::Joined) {
        return;
    }
    Enqueue(EncodeSetGameInfo(name, id), false);
}

void RoomV1Client::Impl::Run(Config config, u32 generation) {
    const auto live = [this, generation]() { return Live(generation); };
    const auto stopping = [this, generation]() {
        return stop_requested_.load() || !Live(generation);
    };
    bool failed = false;
    const auto fail = [this, &failed, &live](Error error) {
        if (live()) {
            Fail(error);
        }
        failed = true;
    };
    const auto set_state = [this, &live](State state) {
        if (live()) {
            PublishState(state);
        }
    };

    if (enet_initialize() != 0) {
        fail(Error::UnknownError);
        return;
    }

    ENetHost* client = enet_host_create(nullptr, 1, kNumChannels, 0, 0);
    if (!client) {
        fail(Error::CouldNotConnect);
        enet_deinitialize();
        return;
    }
    client->maximumPacketSize = kMaxPacketSize;
    client->maximumWaitingData = kMaxWaitingData;

    ENetAddress address{};
    if (enet_address_set_host(&address, config.host.c_str()) != 0) {
        fail(Error::CouldNotConnect);
        enet_host_destroy(client);
        enet_deinitialize();
        return;
    }
    address.port = config.port;

    ENetPeer* server = enet_host_connect(client, &address, kNumChannels, 0);
    if (!server) {
        fail(Error::UnknownError);
        enet_host_destroy(client);
        enet_deinitialize();
        return;
    }

    bool connected = false;
    for (const u64 until = platform::NowMs() + kConnectTimeoutMs;
         platform::NowMs() < until && !stopping();) {
        ENetEvent event;
        const int served = enet_host_service(client, &event, 100);
        if (served > 0) {
            if (event.type == ENET_EVENT_TYPE_CONNECT) {
                connected = true;
                break;
            }
            if (event.type == ENET_EVENT_TYPE_RECEIVE) {
                enet_packet_destroy(event.packet);
            } else if (event.type == ENET_EVENT_TYPE_DISCONNECT) {
                break;
            }
        } else if (served < 0) {
            platform::SleepMs(2);
        }
    }
    if (!connected) {
        if (!stopping()) {
            fail(Error::CouldNotConnect);
        }
        enet_peer_reset(server);
        enet_host_destroy(client);
        enet_deinitialize();
        return;
    }
    // Bulk-transfer congestion control would destroy unreliable packets; everything here is
    // reliable, and the deceleration is off (the room_client's settings).
    enet_peer_throttle_configure(server, ENET_PEER_PACKET_THROTTLE_INTERVAL,
                                 ENET_PEER_PACKET_THROTTLE_SCALE, 0);

    set_state(State::Joining);
    {
        const u64 now = platform::NowMs();
        TxQueue::Item game_info;
        game_info.bytes = EncodeSetGameInfo(config.game_name, config.game_id);
        game_info.queued_ms = now;
        TxQueue::Item join;
        join.bytes = EncodeJoinRequest(config.nickname, config.password);
        join.queued_ms = now;
        platform::LockGuard lock(mutex_);
        tx_.PushFront(std::move(game_info));
        tx_.PushFront(std::move(join));
    }

    const u64 join_deadline = platform::NowMs() + kJoinTimeoutMs;
    bool have_room_info = false;
    bool have_fake_ip = false;
    std::array<u8, 4> pending_fake_ip{};

    // The callbacks are copied once, not once per packet: a setter bumps cb_generation_.
    u32 cb_generation = ~0u;
    std::function<void(const RoomInfo&)> room_info_cb;
    std::function<void(u64)> tick_cb;
    LdnCallback ldn_cb;
    std::function<void(const ProxyPacket&)> proxy_cb;
    std::function<void(const std::string&, const std::string&)> chat_cb;

    bool keep_running = true;
    while (keep_running && !stopping()) {
        const u32 generation_now = cb_generation_.load(std::memory_order_acquire);
        if (generation_now != cb_generation) {
            platform::LockGuard lock(mutex_);
            room_info_cb = room_info_cb_;
            tick_cb = tick_cb_;
            ldn_cb = ldn_cb_;
            proxy_cb = proxy_cb_;
            chat_cb = chat_cb_;
            cb_generation = generation_now;
        }
        if (tick_cb) {
            tick_cb(platform::NowMs());
        }

        // Everything queued goes out before the socket waits: JoinRequest, SetGameInfo, then the
        // game's LDN / proxy frames.
        std::deque<TxQueue::Item> to_send;
        TxQueue::Drops drops;
        {
            platform::LockGuard lock(mutex_);
            tx_.Take(&to_send, platform::NowMs(), &drops);
        }
        for (TxQueue::Item& item : to_send) {
            if (server->state != ENET_PEER_STATE_CONNECTED) {
                break;
            }
            ENetPacket* packet = enet_packet_create(
                item.bytes.data(), item.bytes.size(),
                item.reliable ? ENET_PACKET_FLAG_RELIABLE : ENET_PACKET_FLAG_UNRELIABLE_FRAGMENT);
            if (!packet) {
                continue;
            }
            if (enet_peer_send(server, 0, packet) != 0) {
                enet_packet_destroy(packet);
            }
        }
        if (!to_send.empty()) {
            enet_host_flush(client);
        }

        ENetEvent event;
        const int served = enet_host_service(client, &event, kServiceTimeoutMs);
        if (served < 0) {
            platform::SleepMs(2);
            continue;
        }
        if (served == 0) {
            if (owner_->state() != State::Joined && platform::NowMs() > join_deadline) {
                fail(Error::CouldNotConnect);
                break;
            }
            continue;
        }

        if (event.type == ENET_EVENT_TYPE_DISCONNECT) {
            if (!stopping()) {
                fail(Error::LostConnection);
            }
            break;
        }
        if (event.type != ENET_EVENT_TYPE_RECEIVE) {
            continue;
        }

        const u8* data = event.packet->data;
        const std::size_t size = event.packet->dataLength;
        if (size > 0) {
            switch (data[0]) {
            case IdJoinSuccess:
            case IdJoinSuccessAsMod: {
                std::array<u8, 4> ip{};
                if (DecodeJoinSuccess(data, size, &ip)) {
                    pending_fake_ip = ip;
                    have_fake_ip = true;
                    if (have_room_info) {
                        {
                            platform::LockGuard lock(mutex_);
                            fake_ip_ = pending_fake_ip;
                        }
                        set_state(State::Joined);
                    }
                }
                break;
            }
            case IdRoomInformation: {
                RoomInfo info;
                if (DecodeRoomInformation(data, size, &info)) {
                    {
                        platform::LockGuard lock(mutex_);
                        room_info_ = info;
                        if (have_fake_ip) {
                            fake_ip_ = pending_fake_ip;
                        }
                    }
                    have_room_info = true;
                    if (room_info_cb) {
                        room_info_cb(info);
                    }
                    if (have_fake_ip && owner_->state() != State::Joined) {
                        set_state(State::Joined);
                    }
                }
                break;
            }
            case IdLdnPacket: {
                LdnType type = LdnType::Scan;
                std::array<u8, 4> local_ip{};
                std::array<u8, 4> remote_ip{};
                bool broadcast = false;
                std::vector<u8> body;
                if (DecodeLdnPacket(data, size, &type, &local_ip, &remote_ip, &broadcast, &body) &&
                    ldn_cb) {
                    if (type == LdnType::ScanResponse || type == LdnType::SyncNetwork) {
                        platform::LockGuard lock(mutex_);
                        host_ip_ = local_ip;
                    }
                    ldn_cb(type, local_ip, broadcast, body);
                }
                break;
            }
            case IdProxyPacket: {
                ProxyPacket packet;
                if (DecodeProxyPacket(data, size, &packet) && proxy_cb) {
                    proxy_cb(packet);
                }
                break;
            }
            case IdChatMessage: {
                std::string nickname;
                std::string message;
                if (DecodeChat(data, size, &nickname, &message) && chat_cb) {
                    chat_cb(nickname, message);
                }
                break;
            }
            case IdStatusMessage:
                // Join/leave/ban notices: the plugin derives membership from RoomInformation.
                (void)DecodeStatus(data, size);
                break;
            case IdNameCollision:
            case IdIpCollision:
            case IdVersionMismatch:
            case IdWrongPassword:
            case IdCloseRoom:
            case IdRoomIsFull:
            case IdHostKicked:
            case IdHostBanned:
                fail(ErrorForMessage(data[0]));
                keep_running = false;
                break;
            default:
                // Moderation replies (22/23) and unknown ids: nothing this client uses.
                break;
            }
        }
        enet_packet_destroy(event.packet);

        if (!keep_running) {
            break;
        }
    }

    // A polite leave: the room's Disconnect is flushed and awaited briefly (a quick stop skips it).
    if (server->state == ENET_PEER_STATE_CONNECTED && !quick_stop_.load()) {
        enet_peer_disconnect(server, 0);
        enet_host_flush(client);
        for (const u64 until = platform::NowMs() + kGoodbyeWaitMs;
             platform::NowMs() < until && !quick_stop_.load();) {
            ENetEvent event;
            const int served = enet_host_service(client, &event, 20);
            if (served < 0) {
                break;
            }
            if (served == 0) {
                continue;
            }
            if (event.type == ENET_EVENT_TYPE_RECEIVE) {
                enet_packet_destroy(event.packet);
            } else if (event.type == ENET_EVENT_TYPE_DISCONNECT) {
                break;
            }
        }
    }
    enet_peer_reset(server);
    enet_host_destroy(client);
    enet_deinitialize();

    if (live()) {
        platform::LockGuard lock(mutex_);
        tx_.Clear();
    }
    if (live() && !failed && owner_->state() != State::Idle) {
        PublishState(State::Idle);
    }
}

RoomV1Client::RoomV1Client() : impl_(new Impl(this)) {}

RoomV1Client::~RoomV1Client() {
    impl_->Stop();
}

bool RoomV1Client::Start(const Config& config) {
    return impl_->Start(config);
}

bool RoomV1Client::Stop() {
    return impl_->Stop();
}

void RoomV1Client::RequestStop(bool quick) {
    impl_->RequestStop(quick);
}

bool RoomV1Client::StopWithin(u32 timeout_ms) {
    return impl_->StopWithin(timeout_ms);
}

std::array<u8, 4> RoomV1Client::fake_ip() const {
    return impl_->fake_ip();
}

Mac RoomV1Client::mac() const {
    return MacForIpv4(impl_->fake_ip());
}

RoomInfo RoomV1Client::room_info() const {
    return impl_->room_info();
}

void RoomV1Client::ClearError() {
    if (state() == State::Idle) {
        error_.store(static_cast<int>(Error::None));
    }
}

void RoomV1Client::SendScan() {
    impl_->SendScan();
}

void RoomV1Client::SendLdnPacket(LdnType type, const std::vector<u8>& body, bool broadcast) {
    impl_->SendLdnPacket(type, body, broadcast);
}

void RoomV1Client::SendConnect(const LdnNodeInfo& node) {
    impl_->SendConnect(node);
}

void RoomV1Client::SendDisconnect(const LdnNodeInfo& node) {
    impl_->SendDisconnect(node);
}

void RoomV1Client::SendDestroyNetwork() {
    impl_->SendDestroyNetwork();
}

void RoomV1Client::SendProxy(const ProxyPacket& packet) {
    impl_->SendProxy(packet);
}

void RoomV1Client::SendGameInfo(const std::string& name, u64 id) {
    impl_->SendGameInfo(name, id);
}

void RoomV1Client::SetRoomInfoCallback(std::function<void(const RoomInfo&)> cb) {
    impl_->SetRoomInfoCallback(std::move(cb));
}

void RoomV1Client::SetStateCallback(std::function<void(State, Error)> cb) {
    impl_->SetStateCallback(std::move(cb));
}

void RoomV1Client::SetTickCallback(std::function<void(u64)> cb) {
    impl_->SetTickCallback(std::move(cb));
}

void RoomV1Client::SetLdnCallback(
    std::function<void(LdnType, const std::array<u8, 4>&, bool, const std::vector<u8>&)> cb) {
    impl_->SetLdnCallback(std::move(cb));
}

void RoomV1Client::SetProxyCallback(std::function<void(const ProxyPacket&)> cb) {
    impl_->SetProxyCallback(std::move(cb));
}

void RoomV1Client::SetChatCallback(std::function<void(const std::string&, const std::string&)> cb) {
    impl_->SetChatCallback(std::move(cb));
}

const char* RoomV1Client::StateName(State state) {
    switch (state) {
    case State::Idle:
        return "Idle";
    case State::Connecting:
        return "Connecting";
    case State::Joining:
        return "Joining";
    case State::Joined:
        return "Joined";
    case State::Failed:
        return "Failed";
    }
    return "?";
}

const char* RoomV1Client::ErrorName(Error error) {
    switch (error) {
    case Error::None:
        return "None";
    case Error::CouldNotConnect:
        return "Could not connect to the room";
    case Error::NameCollision:
        return "Nickname already in use";
    case Error::IpCollision:
        return "IP address already in use";
    case Error::WrongVersion:
        return "Room version mismatch";
    case Error::WrongPassword:
        return "Wrong password";
    case Error::RoomFull:
        return "Room is full";
    case Error::HostKicked:
        return "Kicked from the room";
    case Error::HostBanned:
        return "Banned from the room";
    case Error::RoomClosed:
        return "Room closed by its host";
    case Error::LostConnection:
        return "Connection lost";
    case Error::UnknownError:
        return "Unknown error";
    }
    return "?";
}

}  // namespace mhgu
}  // namespace azl
