// MHGU (Yuzu/suyu v1 room) LDN wire codec.
//
// Field order and offsets mirror the room's own codec
// (xxgu-gateway/citra-control/src/ldn_ctrl.cpp: write_network_id, write_common,
// write_ldn, write_node_info) and the v1 protocol notes in xxgu-gateway/PROTOCOL.md.
//
// The wire NetworkInfo holds the identity, the common block, then an LdnNetworkInfo
// whose node table is 8 entries of 0x40 (0x68 + 8*0x40 = 0x268, advertise_size at
// 0x26A).  LdnNetworkInfo::nodes is larger than the wire table (UDS bookkeeping);
// only the first eight entries cross the wire.
#include "azl/ldn_wire.hpp"

#include <cstring>

namespace azl {
namespace mhgu {
namespace {

// NodeInfo (0x40).
constexpr std::size_t kNodeIpv4 = 0x00;
constexpr std::size_t kNodeMac = 0x04;
constexpr std::size_t kNodeId = 0x0A;
constexpr std::size_t kNodeConnected = 0x0B;
constexpr std::size_t kNodeName = 0x0C;
constexpr std::size_t kWireUserNameBytes = kLdnUserNameBytes + 1;  // 32 chars + NUL
constexpr std::size_t kNodePad = kNodeName + kWireUserNameBytes;   // 0x2D
constexpr std::size_t kNodeLcv = kNodePad + 1;                    // 0x2E
constexpr std::size_t kNodeReserved = kNodeLcv + 2;               // 0x30

// NetworkInfo (0x480).
constexpr std::size_t kNetLocalCommId = 0x00;
constexpr std::size_t kNetSceneId = 0x0A;
constexpr std::size_t kNetSessionHigh = 0x10;
constexpr std::size_t kNetSessionLow = 0x18;
constexpr std::size_t kNetBssid = 0x20;
constexpr std::size_t kNetSsidLength = 0x26;
constexpr std::size_t kNetSsid = 0x27;
constexpr std::size_t kNetChannel = 0x48;
constexpr std::size_t kNetLinkLevel = 0x4A;
constexpr std::size_t kNetNetworkType = 0x4B;
constexpr std::size_t kNetSecurityParameter = 0x50;
constexpr std::size_t kNetSecurityMode = 0x60;
constexpr std::size_t kNetAcceptPolicy = 0x62;
constexpr std::size_t kNetHasActionFrame = 0x63;
constexpr std::size_t kNetNodeCountMax = 0x66;
constexpr std::size_t kNetNodeCount = 0x67;
constexpr std::size_t kNetNodes = 0x68;
constexpr std::size_t kNetAdvertiseSize = 0x26A;
constexpr std::size_t kNetAdvertiseData = 0x26C;
constexpr std::size_t kNetReserved = kNetAdvertiseData + kLdnAdvertiseMax;  // 0x3EC
constexpr std::size_t kNetRandomAuthId = 0x478;
constexpr std::size_t kNetReservedBytes = 0x8C;

static_assert(kWireUserNameBytes == 33, "wire user name");
static_assert(kLdnNodeInfoSize == 0x40, "NodeInfo wire size");
static_assert(kLdnNetworkInfoSize == 0x480, "NetworkInfo wire size");
static_assert(kNodeReserved + 0x10 == kLdnNodeInfoSize, "NodeInfo tail");
static_assert(kLdnNodeMax * kLdnNodeInfoSize + kNetNodes + 2 == kNetAdvertiseSize, "node table");
static_assert(kNetAdvertiseData + kLdnAdvertiseMax == kNetReserved, "advertise block");
static_assert(kNetReserved + kNetReservedBytes == kNetRandomAuthId, "reserved block");
static_assert(kNetRandomAuthId + 8 == kLdnNetworkInfoSize, "random auth id");

bool HasNul(const u8* data, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i) {
        if (data[i] == 0) {
            return true;
        }
    }
    return false;
}

// Wire name is 32 chars + NUL; the in-memory name is 16 chars + NUL.  Only a
// NUL-terminated prefix fits in both, and whatever follows the terminator is
// zero on the wire.
void WriteNode(u8* dst, const LdnNodeInfo& node) {
    std::memcpy(dst + kNodeIpv4, node.ipv4.data(), node.ipv4.size());
    std::memcpy(dst + kNodeMac, node.mac.data(), node.mac.size());
    dst[kNodeId] = static_cast<u8>(node.node_id);
    dst[kNodeConnected] = node.is_connected;
    std::memcpy(dst + kNodeName, node.user_name.data(), node.user_name.size());
    StoreLE16(dst + kNodeLcv, static_cast<u16>(node.local_communication_version));
}

bool ReadNode(const u8* src, LdnNodeInfo* out) {
    if (!HasNul(src + kNodeName, kWireUserNameBytes)) {
        return false;
    }
    LdnNodeInfo node{};
    std::memcpy(node.ipv4.data(), src + kNodeIpv4, node.ipv4.size());
    std::memcpy(node.mac.data(), src + kNodeMac, node.mac.size());
    node.node_id = static_cast<std::int8_t>(src[kNodeId]);
    node.is_connected = src[kNodeConnected];
    std::memcpy(node.user_name.data(), src + kNodeName, node.user_name.size());
    node.local_communication_version = static_cast<std::int16_t>(LoadLE16(src + kNodeLcv));
    *out = node;
    return true;
}

}  // namespace

Mac MacForIpv4(const std::array<u8, 4>& ipv4) {
    return {0x02, 0x55, ipv4[0], ipv4[1], ipv4[2], ipv4[3]};
}

std::vector<u8> BuildNodeInfo(const LdnNodeInfo& node) {
    if (!HasNul(node.user_name.data(), node.user_name.size())) {
        return {};
    }
    std::vector<u8> out(kLdnNodeInfoSize, 0);
    WriteNode(out.data(), node);
    return out;
}

bool ParseNodeInfo(const u8* data, std::size_t size, LdnNodeInfo* out) {
    if (data == nullptr || out == nullptr || size != kLdnNodeInfoSize) {
        return false;
    }
    return ReadNode(data, out);
}

std::vector<u8> BuildNetworkInfo(const LdnNetworkInfo& network) {
    if (!HasNul(network.ssid.data(), network.ssid.size()) || network.ssid_length > kLdnSsidBytes) {
        return {};
    }
    if (network.node_count > kLdnNodeMax || network.node_count_max > kLdnNodeMax) {
        return {};
    }
    if (network.advertise_data_size > kLdnAdvertiseMax) {
        return {};
    }
    for (std::size_t i = 0; i < kLdnNodeMax; ++i) {
        if (!HasNul(network.nodes[i].user_name.data(), network.nodes[i].user_name.size())) {
            return {};
        }
    }

    std::vector<u8> out(kLdnNetworkInfoSize, 0);
    u8* dst = out.data();
    StoreLE64(dst + kNetLocalCommId, network.id.local_communication_id);
    // 0x08..0x09 reserved
    StoreLE16(dst + kNetSceneId, network.id.scene_id);
    // 0x0C..0x0F reserved
    StoreLE64(dst + kNetSessionHigh, network.id.session_high);
    StoreLE64(dst + kNetSessionLow, network.id.session_low);
    std::memcpy(dst + kNetBssid, network.bssid.data(), network.bssid.size());
    dst[kNetSsidLength] = network.ssid_length;
    std::memcpy(dst + kNetSsid, network.ssid.data(), network.ssid.size());
    StoreLE16(dst + kNetChannel, static_cast<u16>(network.channel));
    dst[kNetLinkLevel] = static_cast<u8>(network.link_level);
    dst[kNetNetworkType] = network.network_type;
    std::memcpy(dst + kNetSecurityParameter, network.security_parameter.data(),
                network.security_parameter.size());
    StoreLE16(dst + kNetSecurityMode, network.security_mode);
    dst[kNetAcceptPolicy] = network.accept_policy;
    dst[kNetHasActionFrame] = network.has_action_frame;
    // 0x64..0x65 reserved
    dst[kNetNodeCountMax] = network.node_count_max;
    dst[kNetNodeCount] = network.node_count;
    for (std::size_t i = 0; i < kLdnNodeMax; ++i) {
        WriteNode(dst + kNetNodes + i * kLdnNodeInfoSize, network.nodes[i]);
    }
    // 0x268..0x269 reserved
    StoreLE16(dst + kNetAdvertiseSize, network.advertise_data_size);
    std::memcpy(dst + kNetAdvertiseData, network.advertise_data.data(),
                network.advertise_data.size());
    // 0x3EC..0x477 reserved
    StoreLE64(dst + kNetRandomAuthId, network.random_authentication_id);
    return out;
}

bool ParseNetworkInfo(const u8* data, std::size_t size, LdnNetworkInfo* out) {
    if (data == nullptr || out == nullptr || size != kLdnNetworkInfoSize) {
        return false;
    }
    if (!HasNul(data + kNetSsid, kLdnSsidBytes + 1) || data[kNetSsidLength] > kLdnSsidBytes) {
        return false;
    }
    if (data[kNetNodeCount] > kLdnNodeMax || data[kNetNodeCountMax] > kLdnNodeMax) {
        return false;
    }
    if (LoadLE16(data + kNetAdvertiseSize) > kLdnAdvertiseMax) {
        return false;
    }

    LdnNetworkInfo network{};
    network.id.local_communication_id = LoadLE64(data + kNetLocalCommId);
    network.id.scene_id = LoadLE16(data + kNetSceneId);
    network.id.session_high = LoadLE64(data + kNetSessionHigh);
    network.id.session_low = LoadLE64(data + kNetSessionLow);
    std::memcpy(network.bssid.data(), data + kNetBssid, network.bssid.size());
    network.ssid_length = data[kNetSsidLength];
    std::memcpy(network.ssid.data(), data + kNetSsid, network.ssid.size());
    network.channel = static_cast<std::int16_t>(LoadLE16(data + kNetChannel));
    network.link_level = static_cast<std::int8_t>(data[kNetLinkLevel]);
    network.network_type = data[kNetNetworkType];
    std::memcpy(network.security_parameter.data(), data + kNetSecurityParameter,
                network.security_parameter.size());
    network.security_mode = LoadLE16(data + kNetSecurityMode);
    network.accept_policy = data[kNetAcceptPolicy];
    network.has_action_frame = data[kNetHasActionFrame];
    network.node_count_max = data[kNetNodeCountMax];
    network.node_count = data[kNetNodeCount];
    for (std::size_t i = 0; i < kLdnNodeMax; ++i) {
        if (!ReadNode(data + kNetNodes + i * kLdnNodeInfoSize, &network.nodes[i])) {
            return false;
        }
    }
    network.advertise_data_size = LoadLE16(data + kNetAdvertiseSize);
    std::memcpy(network.advertise_data.data(), data + kNetAdvertiseData,
                network.advertise_data.size());
    network.random_authentication_id = LoadLE64(data + kNetRandomAuthId);
    *out = network;
    return true;
}

}  // namespace mhgu
}  // namespace azl
