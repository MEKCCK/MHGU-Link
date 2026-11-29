// MHGU (Yuzu/suyu v1) room backend.  Scope: Monster Hunter XX <-> MHGU only.
//
// This is the session shell: it owns the v1 room client, gates the room to
// MHXX, and converts the room's member list to the shape the plugin already
// uses.  The UDS<->LDN data path is MhguBridge (azl/mhgu_bridge.hpp); it is
// attached here so the plugin keeps seeing one IRoomClient.
#include "azl/mhgu_room.hpp"

#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>

#include "azl/ldn_wire.hpp"
#include "azl/mhgu_bridge.hpp"
#include "azl/platform.hpp"
#include "azl/room_v1.hpp"

namespace azl {

namespace {

RoomState MapState(mhgu::RoomV1Client::State s) {
    switch (s) {
    case mhgu::RoomV1Client::State::Idle:
        return RoomState::Idle;
    case mhgu::RoomV1Client::State::Connecting:
        return RoomState::Connecting;
    case mhgu::RoomV1Client::State::Joining:
        return RoomState::Joining;
    case mhgu::RoomV1Client::State::Joined:
        return RoomState::Joined;
    case mhgu::RoomV1Client::State::Failed:
        return RoomState::Idle;
    }
    return RoomState::Idle;
}

RoomLinkError MapError(mhgu::RoomV1Client::Error e) {
    switch (e) {
    case mhgu::RoomV1Client::Error::None:
        return RoomLinkError::None;
    case mhgu::RoomV1Client::Error::CouldNotConnect:
        return RoomLinkError::CouldNotConnect;
    case mhgu::RoomV1Client::Error::NameCollision:
        return RoomLinkError::NameCollision;
    case mhgu::RoomV1Client::Error::IpCollision:
        return RoomLinkError::MacCollision;  // the v1 room's identity is its fake IPv4
    case mhgu::RoomV1Client::Error::WrongVersion:
        return RoomLinkError::WrongVersion;
    case mhgu::RoomV1Client::Error::WrongPassword:
        return RoomLinkError::WrongPassword;
    case mhgu::RoomV1Client::Error::RoomFull:
        return RoomLinkError::RoomIsFull;
    case mhgu::RoomV1Client::Error::HostKicked:
        return RoomLinkError::HostKicked;
    case mhgu::RoomV1Client::Error::HostBanned:
        return RoomLinkError::HostBanned;
    case mhgu::RoomV1Client::Error::RoomClosed:
        return RoomLinkError::RoomClosed;
    case mhgu::RoomV1Client::Error::LostConnection:
        return RoomLinkError::LostConnection;
    case mhgu::RoomV1Client::Error::UnknownError:
        return RoomLinkError::UnknownError;
    }
    return RoomLinkError::UnknownError;
}

room::RoomInfo Convert(const mhgu::RoomInfo& in) {
    room::RoomInfo out;
    out.name = in.name;
    out.description = in.description;
    out.member_slots = in.member_slots;
    out.port = in.port;
    out.preferred_game = in.preferred_game;
    out.host_username = in.host_username;
    out.members.reserve(in.members.size());
    for (const auto& m : in.members) {
        room::MemberInfo member;
        member.nickname = m.nickname;
        member.mac = mhgu::MacForIpv4(m.fake_ip);
        member.game_name = m.game_name;
        member.game_id = m.game_id;
        out.members.push_back(std::move(member));
    }
    return out;
}

}  // namespace

class MhguRoomClient::Impl {
public:
    RoomLinkConfig config;
    mhgu::RoomV1Client room;
    std::unique_ptr<MhguBridge> bridge;

    platform::Mutex info_mutex;
    room::RoomInfo info;

    std::atomic<int> local_error{static_cast<int>(RoomLinkError::None)};

    std::function<void(const WifiPacket&)> wifi_cb;
    std::function<bool(const u8*, std::size_t)> prefilter_cb;
    std::function<void(u64)> tick_cb;
    std::function<void(RoomState, RoomLinkError)> state_cb;
    std::function<void(const room::RoomInfo&)> room_info_cb;
    std::atomic<ChatSink*> chat_sink{nullptr};

    void PublishState(mhgu::RoomV1Client::State s, mhgu::RoomV1Client::Error e) {
        const RoomState rs = MapState(s);
        const RoomLinkError re = local_error.load() != static_cast<int>(RoomLinkError::None)
                                     ? static_cast<RoomLinkError>(local_error.load())
                                     : MapError(e);
        auto cb = state_cb;
        if (cb) cb(rs, re);
    }
};

MhguRoomClient::MhguRoomClient() : impl_(new Impl()) {
    auto& d = *impl_;
    d.room.SetRoomInfoCallback([this](const mhgu::RoomInfo& in) {
        room::RoomInfo converted = Convert(in);
        {
            platform::LockGuard lock(impl_->info_mutex);
            impl_->info = converted;
        }
        if (impl_->bridge) impl_->bridge->OnRoomInfo(in);
        auto cb = impl_->room_info_cb;
        if (cb) cb(converted);
    });
    d.room.SetStateCallback([this](mhgu::RoomV1Client::State s, mhgu::RoomV1Client::Error e) {
        impl_->PublishState(s, e);
    });
    d.room.SetTickCallback([this](u64 now_ms) {
        if (impl_->bridge) impl_->bridge->OnTick(now_ms);
        auto cb = impl_->tick_cb;
        if (cb) cb(now_ms);
    });
    d.room.SetLdnCallback([this](mhgu::LdnType type, const std::array<u8, 4>& from, bool broadcast,
                                 const std::vector<u8>& body) {
        if (impl_->bridge) impl_->bridge->OnLdn(type, from, broadcast, body);
    });
    d.room.SetProxyCallback([this](const mhgu::ProxyPacket& packet) {
        if (impl_->bridge) impl_->bridge->OnProxy(packet);
    });
}

MhguRoomClient::~MhguRoomClient() {
    Stop();
}

bool MhguRoomClient::Start(const RoomLinkConfig& config) {
    if (impl_->room.state() != mhgu::RoomV1Client::State::Idle) {
        impl_->room.Stop();
    }
    impl_->local_error.store(static_cast<int>(RoomLinkError::None));
    if (!IsMhguRoomTitle(config.game_id)) {
        impl_->local_error.store(static_cast<int>(RoomLinkError::UnsupportedTitle));
        auto cb = impl_->state_cb;
        if (cb) cb(RoomState::Idle, RoomLinkError::UnsupportedTitle);
        return false;
    }

    impl_->config = config;
    MhguBridge::Hooks hooks;
    hooks.to_game = [this](const WifiPacket& packet) {
        auto cb = impl_->wifi_cb;
        if (cb) cb(packet);
    };
    hooks.scan = [this]() { impl_->room.SendScan(); };
    hooks.connect = [this](const mhgu::LdnNodeInfo& node) { impl_->room.SendConnect(node); };
    hooks.disconnect = [this](const mhgu::LdnNodeInfo& node) { impl_->room.SendDisconnect(node); };
    hooks.proxy = [this](const mhgu::ProxyPacket& packet) { impl_->room.SendProxy(packet); };
    hooks.ldn_send = [this](mhgu::LdnType type, const std::vector<u8>& body, bool broadcast) {
        impl_->room.SendLdnPacket(type, body, broadcast);
    };
    hooks.local_mac = [this]() { return mhgu::MacForIpv4(impl_->room.fake_ip()); };
    hooks.local_ip = [this]() { return impl_->room.fake_ip(); };
    impl_->bridge.reset(new MhguBridge(std::move(hooks), config.game_id));
    impl_->bridge->OnRoomJoined(config.game_id);

    mhgu::RoomV1Client::Config rc;
    rc.host = config.host;
    rc.port = config.port;
    rc.nickname = config.nickname;
    rc.password = config.password;
    rc.game_name = config.game_name;
    rc.game_id = config.game_id;
    return impl_->room.Start(rc);
}

bool MhguRoomClient::Stop() {
    if (impl_->bridge) impl_->bridge->OnRoomLeft();
    return impl_->room.Stop();
}

void MhguRoomClient::RequestStop(bool quick) {
    if (impl_->bridge) impl_->bridge->OnRoomLeft();
    impl_->room.RequestStop(quick);
}

bool MhguRoomClient::StopWithin(u32 timeout_ms) {
    if (impl_->bridge) impl_->bridge->OnRoomLeft();
    return impl_->room.StopWithin(timeout_ms);
}

RoomState MhguRoomClient::state() const {
    return MapState(impl_->room.state());
}

RoomLinkError MhguRoomClient::error() const {
    const int local = impl_->local_error.load();
    if (local != static_cast<int>(RoomLinkError::None)) return static_cast<RoomLinkError>(local);
    return MapError(impl_->room.error());
}

int MhguRoomClient::last_errno() const {
    return 0;  // the v1 client reports the failure in its state/error
}

bool MhguRoomClient::joined() const {
    return impl_->room.joined();
}

Mac MhguRoomClient::mac() const {
    return impl_->room.joined() ? mhgu::MacForIpv4(impl_->room.fake_ip()) : Mac{};
}

room::RoomInfo MhguRoomClient::room_info() const {
    platform::LockGuard lock(impl_->info_mutex);
    return impl_->info;
}

void MhguRoomClient::ClearError() {
    impl_->local_error.store(static_cast<int>(RoomLinkError::None));
    impl_->room.ClearError();
}

void MhguRoomClient::SendWifiPacket(const WifiPacket& packet) {
    if (impl_->bridge) impl_->bridge->OnWifiFromGame(packet);
}

void MhguRoomClient::SetWifiCallback(std::function<void(const WifiPacket&)> cb) {
    impl_->wifi_cb = std::move(cb);
}

void MhguRoomClient::SetWifiPrefilter(std::function<bool(const u8*, std::size_t)> cb) {
    impl_->prefilter_cb = std::move(cb);
}

void MhguRoomClient::SetTickCallback(std::function<void(u64 now_ms)> cb) {
    impl_->tick_cb = std::move(cb);
}

void MhguRoomClient::SetStateCallback(std::function<void(RoomState, RoomLinkError)> cb) {
    impl_->state_cb = std::move(cb);
}

void MhguRoomClient::SetRoomInfoCallback(std::function<void(const room::RoomInfo&)> cb) {
    impl_->room_info_cb = std::move(cb);
}

void MhguRoomClient::SetChatSink(ChatSink* sink) {
    impl_->chat_sink.store(sink, std::memory_order_release);
}

ChatSink* MhguRoomClient::chat_sink() const {
    return impl_->chat_sink.load(std::memory_order_acquire);
}

void MhguRoomClient::SetFastData(int level) {
    if (impl_->bridge) impl_->bridge->SetFastData(level);
}

void MhguRoomClient::SetFastData(bool fast) {
    SetFastData(fast ? 1 : 0);
}

void MhguRoomClient::SetHandOverBurst(u32 packets) {
    if (impl_->bridge) impl_->bridge->SetHandOverBurst(packets);
}

void MhguRoomClient::SetCapDrop(u32 placeholders) {
    if (impl_->bridge) impl_->bridge->SetCapDrop(placeholders);
}

void MhguRoomClient::SetSendBudget(u32 bytes) {
    if (impl_->bridge) impl_->bridge->SetSendBudget(bytes);
}

RoomLinkStats MhguRoomClient::link_stats() const {
    return RoomLinkStats{};
}

u32 MhguRoomClient::RecentStallMs(u64 now_ms, u32 within_ms) const {
    (void)now_ms;
    (void)within_ms;
    return 0;
}

void MhguRoomClient::UpdateGameInfo(const std::string& name, u64 id) {
    impl_->room.SendGameInfo(name, id);
}

}  // namespace azl
