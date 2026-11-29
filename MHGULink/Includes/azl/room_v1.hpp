// Yuzu/suyu v1 room client (the MHGU side of the bridge).
//
// The 3DS talks UDS to the game; MHGU talks LDN + socket-proxy through a v1
// room server.  This client owns the room session: ENet transport, the v1
// message set, and the LDN/proxy callbacks the bridge consumes.
//
// Scope: Monster Hunter XX <-> Monster Hunter Generations Ultimate only.
// Other games keep using the existing Azahar/Citra v4 room client.
#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <string>
#include <vector>

#include "azl/common.hpp"
#include "azl/ldn_wire.hpp"
#include "azl/platform.hpp"
#include "azl/tx_queue.hpp"

namespace azl {
namespace mhgu {

enum class LdnType : u8 {
    Scan = 0,
    ScanResponse = 1,
    Connect = 2,
    SyncNetwork = 3,
    Disconnect = 4,
    DestroyNetwork = 5,
};

struct ProxyPacket {
    std::array<u8, 4> local_ip{};
    u16 local_port = 0;
    u8 remote_domain = 1;  // INET
    std::array<u8, 4> remote_ip{};
    u16 remote_port = 0;
    u8 protocol = 4;  // UDP (suyu: Unspecified=0, IP=1, ICMP=2, TCP=3, UDP=4)
    bool broadcast = false;
    std::vector<u8> data;  // one Zstd frame
};

struct RoomMember {
    std::string nickname;
    std::array<u8, 4> fake_ip{};
    std::string game_name;
    u64 game_id = 0;
};

struct RoomInfo {
    std::string name;
    std::string description;
    std::string preferred_game;
    std::string host_username;
    u32 member_slots = 0;
    u16 port = 0;
    std::vector<RoomMember> members;
};

class RoomV1Client {
public:
    enum class State : int { Idle = 0, Connecting, Joining, Joined, Failed };
    enum class Error : int {
        None = 0,
        CouldNotConnect,
        NameCollision,
        IpCollision,
        WrongVersion,
        WrongPassword,
        RoomFull,
        HostKicked,
        HostBanned,
        RoomClosed,
        LostConnection,
        UnknownError,
    };

    struct Config {
        std::string host;
        u16 port = 24872;
        std::string nickname;
        std::string password;
        std::string game_name;
        u64 game_id = 0;
    };

    RoomV1Client();
    ~RoomV1Client();
    RoomV1Client(const RoomV1Client&) = delete;
    RoomV1Client& operator=(const RoomV1Client&) = delete;

    bool Start(const Config& config);
    bool Stop();
    void RequestStop(bool quick);
    bool StopWithin(u32 timeout_ms);

    State state() const { return static_cast<State>(state_.load()); }
    Error error() const { return static_cast<Error>(error_.load()); }
    bool joined() const { return state() == State::Joined; }
    std::array<u8, 4> fake_ip() const;
    Mac mac() const;
    RoomInfo room_info() const;
    void ClearError();

    // Outbound room messages.  Thread safe and bounded; silently dropped unless
    // the session is joined.
    void SendScan();
    // Host role: a room-wide LDN body (ScanResponse / SyncNetwork), broadcast to the members.
    void SendLdnPacket(LdnType type, const std::vector<u8>& body, bool broadcast);
    void SendConnect(const LdnNodeInfo& node);
    void SendDisconnect(const LdnNodeInfo& node);
    void SendDestroyNetwork();
    void SendProxy(const ProxyPacket& packet);
    void SendGameInfo(const std::string& name, u64 id);

    // Called from the network thread.
    void SetRoomInfoCallback(std::function<void(const RoomInfo&)> cb);
    void SetStateCallback(std::function<void(State, Error)> cb);
    // Once per network-loop round, with platform::NowMs().
    void SetTickCallback(std::function<void(u64 now_ms)> cb);
    void SetLdnCallback(
        std::function<void(LdnType, const std::array<u8, 4>& from, bool broadcast, const std::vector<u8>& body)> cb);
    void SetProxyCallback(std::function<void(const ProxyPacket&)> cb);
    // Optional: the room's own chat/status text (the plugin shows it).
    void SetChatCallback(std::function<void(const std::string& nickname, const std::string& message)> cb);

    static const char* StateName(State state);
    static const char* ErrorName(Error error);

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
    std::atomic<int> state_{static_cast<int>(State::Idle)};
    std::atomic<int> error_{static_cast<int>(Error::None)};
};

}  // namespace mhgu
}  // namespace azl
