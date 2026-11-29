// MHGU (Yuzu/suyu v1 room) LDN wire structures.
//
// The 3DS carries the game's UDS traffic; the MHGU side of the room speaks
// Nintendo LDN (Local Network Distribution) control bytes.  These are the two
// LDN bodies the room relays:
//   - NodeInfo:      0x40 bytes, LdnPacketType::Connect / Disconnect
//   - NetworkInfo:   0x480 bytes, LdnPacketType::ScanResponse / SyncNetwork
//
// Layouts are the ones the Yuzu/suyu-v1 room and xxgu-gateway already use
// (xxgu-gateway/citra-control/src/ldn_ctrl.cpp).  This mode exists only for
// Monster Hunter XX <-> Monster Hunter Generations Ultimate: there is no
// generic UDS/LDN translation for other games.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "azl/common.hpp"

namespace azl {
namespace mhgu {

constexpr std::size_t kLdnNodeInfoSize = 0x40;
constexpr std::size_t kLdnNetworkInfoSize = 0x480;
constexpr std::size_t kLdnNodeMax = 8;
constexpr std::size_t kLdnUserNameBytes = 32;
constexpr std::size_t kLdnSsidBytes = 32;
constexpr std::size_t kLdnAdvertiseMax = 0x180;

struct LdnNodeInfo {
    std::array<u8, 4> ipv4{};
    Mac mac{};
    std::int8_t node_id = 0;
    u8 is_connected = 0;
    std::array<u8, kLdnUserNameBytes + 1> user_name{};  // NUL terminated
    std::int16_t local_communication_version = 0;
};

struct LdnNetworkId {
    u64 local_communication_id = 0;
    u16 scene_id = 0;
    u64 session_high = 0;
    u64 session_low = 0;
};

struct LdnNetworkInfo {
    LdnNetworkId id;
    Mac bssid{};
    u8 ssid_length = 0;
    std::array<u8, kLdnSsidBytes + 1> ssid{};
    std::int16_t channel = 0;
    std::int8_t link_level = 0;
    u8 network_type = 0;
    std::array<u8, 0x10> security_parameter{};
    u16 security_mode = 0;
    u8 accept_policy = 0;
    u8 has_action_frame = 0;
    u8 node_count_max = 0;
    u8 node_count = 0;
    std::array<LdnNodeInfo, kLdnNodeMax> nodes{};
    u16 advertise_data_size = 0;
    std::array<u8, kLdnAdvertiseMax> advertise_data{};
    u64 random_authentication_id = 0;
};

// Exact-length decode: a body shorter or longer than the wire size is refused.
bool ParseNodeInfo(const u8* data, std::size_t size, LdnNodeInfo* out);
bool ParseNetworkInfo(const u8* data, std::size_t size, LdnNetworkInfo* out);

std::vector<u8> BuildNodeInfo(const LdnNodeInfo& node);
std::vector<u8> BuildNetworkInfo(const LdnNetworkInfo& network);

// A node's room-side address, used where a MAC is needed but the room only has
// an IPv4 (the same derivation xxgu-gateway uses: 02:55: + the four bytes).
Mac MacForIpv4(const std::array<u8, 4>& ipv4);

}  // namespace mhgu
}  // namespace azl
