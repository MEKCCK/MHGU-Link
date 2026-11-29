// MHGU (Yuzu/suyu v1) room backend, MHXX <-> MHGU only.
//
// A real 3DS running Monster Hunter XX joins a Monster Hunter Generations
// Ultimate room directly: the game keeps talking nwm::UDS to the existing
// UdsEngine, and this backend translates those frames to the LDN / socket
// proxy shapes MHGU uses.  No other game is accepted: the room type is
// refused unless the application is MHXX.
#pragma once

#include <memory>

#include "azl/room_link.hpp"

namespace azl {

/// True only for Monster Hunter XX (application title ids of its regions).
constexpr bool IsMhguRoomTitle(u64 game_id) {
    const u32 high = static_cast<u32>(game_id >> 32);
    const u32 low = static_cast<u32>(game_id);
    return high == 0x00040000u && (low == 0x00197100u || low == 0x001B8100u);
}

class MhguRoomClient final : public IRoomClient {
public:
    MhguRoomClient();
    ~MhguRoomClient() override;
    MhguRoomClient(const MhguRoomClient&) = delete;
    MhguRoomClient& operator=(const MhguRoomClient&) = delete;

    bool Start(const RoomLinkConfig& config) override;
    bool Stop() override;
    void RequestStop(bool quick) override;
    bool StopWithin(u32 timeout_ms) override;

    RoomState state() const override;
    RoomLinkError error() const override;
    int last_errno() const override;
    bool joined() const override;
    Mac mac() const override;
    room::RoomInfo room_info() const override;
    void ClearError() override;

    void SendWifiPacket(const WifiPacket& packet) override;

    void SetWifiCallback(std::function<void(const WifiPacket&)> cb) override;
    void SetWifiPrefilter(std::function<bool(const u8*, std::size_t)> cb) override;
    void SetTickCallback(std::function<void(u64 now_ms)> cb) override;
    void SetStateCallback(std::function<void(RoomState, RoomLinkError)> cb) override;
    void SetRoomInfoCallback(std::function<void(const room::RoomInfo&)> cb) override;
    void SetChatSink(ChatSink* sink) override;
    ChatSink* chat_sink() const override;

    void SetFastData(int level) override;
    void SetFastData(bool fast) override;
    void SetHandOverBurst(u32 packets) override;
    void SetCapDrop(u32 placeholders) override;
    void SetSendBudget(u32 bytes) override;

    RoomLinkStats link_stats() const override;
    u32 RecentStallMs(u64 now_ms, u32 within_ms) const override;
    void UpdateGameInfo(const std::string& name, u64 id) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace azl
