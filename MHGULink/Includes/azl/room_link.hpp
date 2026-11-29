// Backend-neutral room link.
//
// Two backends exist:
//   - RoomClient  : the original Azahar/Citra room (network version 4)
//   - MhguRoom    : a Yuzu/suyu v1 room, MHXX <-> MHGU only
//
// The plugin owns an IRoomClient and only depends on this interface, so the
// Citra path keeps its exact behaviour while the MHGU backend is selected per
// room.  The MHGU backend is refused for every title but MHXX.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "azl/common.hpp"
#include "azl/room_proto.hpp"
#include "azl/uds_frames.hpp"

namespace azl {

class ChatSink;

enum class RoomState : int { Idle = 0, Connecting, Joining, Joined };

enum class RoomLinkError : int {
    None = 0,
    CouldNotConnect,
    NameCollision,
    MacCollision,
    ConsoleIdCollision,
    WrongVersion,
    WrongPassword,
    RoomIsFull,
    HostBanned,
    HostKicked,
    LostConnection,
    RoomClosed,          ///< the room's host closed the room
    NetworkUnavailable,  ///< the local socket could not even be created (WiFi down, soc busy)
    UnknownError,
    UnsupportedTitle,  ///< the MHGU room was selected for a game other than MHXX
};

struct RoomLinkConfig {
    enum class Kind : int { CitraV4 = 0, MhguV1 = 1 };

    Kind kind = Kind::CitraV4;
    std::string host;
    u16 port = room::kDefaultPort;
    std::string nickname;
    std::string password;
    // Citra v4
    std::string console_id_hash;
    Mac preferred_mac = kNoPreferredMac;
    // Shared game identity (Citra publishes it; the MHGU room needs it too)
    std::string game_name;
    u64 game_id = 0;
};

struct RoomLinkStats {
    u32 rtt_ms = 0;
    u32 rtt_var_ms = 0;
    u32 loss_permille = 0;  ///< recent packet loss, per thousand
    u32 lost_total = 0;     ///< reliable commands that timed out and were resent
    u32 throttle = 0;       ///< ENet's throttle, 32 = full speed
    u32 in_transit = 0;     ///< reliable bytes sent and not acknowledged yet
    u32 sent_total = 0;
};

class IRoomClient {
public:
    virtual ~IRoomClient() = default;

    virtual bool Start(const RoomLinkConfig& config) = 0;
    virtual bool Stop() = 0;
    virtual void RequestStop(bool quick) = 0;
    virtual bool StopWithin(u32 timeout_ms) = 0;

    virtual RoomState state() const = 0;
    virtual RoomLinkError error() const = 0;
    virtual int last_errno() const = 0;
    virtual bool joined() const = 0;
    virtual Mac mac() const = 0;
    virtual room::RoomInfo room_info() const = 0;
    virtual void ClearError() = 0;

    virtual void SendWifiPacket(const WifiPacket& packet) = 0;

    virtual void SetWifiCallback(std::function<void(const WifiPacket&)> cb) = 0;
    virtual void SetWifiPrefilter(std::function<bool(const u8*, std::size_t)> cb) = 0;
    virtual void SetTickCallback(std::function<void(u64 now_ms)> cb) = 0;
    virtual void SetStateCallback(std::function<void(RoomState, RoomLinkError)> cb) = 0;
    virtual void SetRoomInfoCallback(std::function<void(const room::RoomInfo&)> cb) = 0;
    virtual void SetChatSink(ChatSink* sink) = 0;
    virtual ChatSink* chat_sink() const = 0;

    virtual void SetFastData(int level) = 0;
    virtual void SetFastData(bool fast) = 0;
    virtual void SetHandOverBurst(u32 packets) = 0;
    virtual void SetCapDrop(u32 placeholders) = 0;
    virtual void SetSendBudget(u32 bytes) = 0;

    virtual RoomLinkStats link_stats() const = 0;
    virtual u32 RecentStallMs(u64 now_ms, u32 within_ms) const = 0;
    virtual void UpdateGameInfo(const std::string& name, u64 id) = 0;
};

}  // namespace azl
