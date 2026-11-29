// UDS <-> LDN bridge for the MHGU room, guest role.
//
// The game keeps talking nwm::UDS (azl::WifiPacket) to the existing UdsEngine.
// This bridge presents a GU LDN hall to it as an MHXX host, and carries the
// game's client frames to the v1 room as LDN Connect / ProxyPacket.  Scope:
// Monster Hunter XX <-> MHGU only.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

#include "azl/common.hpp"
#include "azl/room_v1.hpp"
#include "azl/uds_frames.hpp"

namespace azl {

class MhguBridge {
public:
    struct Hooks {
        // Toward the game (the plugin forwards these to UdsEngine::OnWifiPacket).
        std::function<void(const WifiPacket&)> to_game;
        // Toward the room.
        std::function<void()> scan;
        std::function<void(const mhgu::LdnNodeInfo&)> connect;
        std::function<void(const mhgu::LdnNodeInfo&)> disconnect;
        std::function<void(const mhgu::ProxyPacket&)> proxy;
        // Host role: a room-wide LDN body (ScanResponse / SyncNetwork).
        std::function<void(mhgu::LdnType, const std::vector<u8>&, bool)> ldn_send;
        // Identity of this console in the room.
        std::function<Mac()> local_mac;
        std::function<std::array<u8, 4>()> local_ip;
    };

    MhguBridge(Hooks hooks, u64 game_id);
    ~MhguBridge();
    MhguBridge(const MhguBridge&) = delete;
    MhguBridge& operator=(const MhguBridge&) = delete;

    void OnRoomJoined(u64 game_id);
    void OnRoomLeft();
    void OnRoomInfo(const mhgu::RoomInfo& info);
    void OnTick(u64 now_ms);

    // From the v1 room.
    void OnLdn(mhgu::LdnType type, const std::array<u8, 4>& from, bool broadcast,
               const std::vector<u8>& body);
    void OnProxy(const mhgu::ProxyPacket& packet);

    // From the game (UdsEngine transport.send).
    void OnWifiFromGame(const WifiPacket& packet);

    // ENet tuning knobs the plugin exposes; the bridge keeps them for the
    // backend and has no behaviour of its own for them yet.
    void SetFastData(int level);
    void SetHandOverBurst(u32 packets);
    void SetCapDrop(u32 placeholders);
    void SetSendBudget(u32 bytes);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace azl
