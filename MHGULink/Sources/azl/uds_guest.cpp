#include "azl/uds_guest.hpp"

#include <algorithm>
#include <cstring>

#include "azl/crypto.hpp"

namespace azl {
namespace mhgu {

namespace {

// Node list inside the encrypted beacon payload: md5[16] + bitmask(be16), then one record per
// slot.  Same stride as azl::NodeInfo's wire form (seed 8, name 10 x u16, id 2) and the same
// header GenerateEncryptedData writes (uds_frames.cpp).
constexpr std::size_t kBeaconListHeaderSize = 0x12;
constexpr std::size_t kBeaconNodeStride = 0x28;
constexpr std::size_t kNetworkInfoTagPayload = 0x1F;  // NetworkInfo[0xC..0x2A] carried by the tag
constexpr std::size_t kEncryptedTagHeaderSize = 4;    // OUI[3] + type
static_assert(kLdnNodeMax <= kUdsMaxNodes, "an LDN node table must fit the UDS node ids");

// The NetworkInfo tag is the only place the beacon repeats the NetworkInfo; the rest of the
// struct only feeds the CTR key.  This is what GenerateNintendoNetworkInfoTag copies.
constexpr u8 kNetworkInfoTagType = 21;

constexpr u8 kNintendoTagWord[2] = {static_cast<u8>(kMhxxTagWord >> 8),
                                    static_cast<u8>(kMhxxTagWord)};

/// The 10 x u16 user name field from an LDN NUL-terminated ASCII name.  Refuses anything the
/// reference converter refuses (no NUL, over 10 bytes, outside 0x20..0x7E) rather than mojibake.
bool LoadUserName(const LdnNodeInfo& node, u16 out[10]) {
    std::size_t length = 0;
    while (length < node.user_name.size() && node.user_name[length] != 0) {
        ++length;
    }
    if (length == node.user_name.size() || length > 10) {
        return false;
    }
    for (std::size_t i = 0; i < length; ++i) {
        const u8 c = node.user_name[i];
        if (c < 0x20 || c > 0x7E) {
            return false;
        }
        out[i] = c;
    }
    return true;
}

void StoreHostUserName(u16 out[10]) {
    std::size_t i = 0;
    for (; kMhxxHostUserName[i] != '\0' && i < 10; ++i) {
        out[i] = static_cast<u16>(static_cast<u8>(kMhxxHostUserName[i]));
    }
}

/// One record per slot, node id = slot + 1; a disconnected slot stays an empty record.  Slot 0
/// is always the profile host, whatever the LDN list says there.  `count` is how many entries
/// of `nodes` exist (the rest of `slots` are empty).
bool BuildNodeTable(const LdnNodeInfo* nodes, std::size_t count, std::size_t slots,
                    std::vector<NodeInfo>* out) {
    out->clear();
    out->reserve(slots);
    for (std::size_t slot = 0; slot < slots; ++slot) {
        NodeInfo node;
        if (slot == 0) {
            node.friend_code_seed = kMhxxHostSeed;
            StoreHostUserName(node.username);
            node.network_node_id = kMhxxHostNodeId;
        } else if (slot < count && nodes[slot].is_connected != 0) {
            // The LDN node list has no friend-code seed for a guest: zero is what the reference
            // bridge declares (the host's own identity is the only captured one).
            if (!LoadUserName(nodes[slot], node.username)) {
                return false;
            }
            node.network_node_id = static_cast<u16>(slot + 1);
        }
        out->push_back(node);
    }
    return true;
}

u8 ConnectedCount(const std::vector<NodeInfo>& nodes) {
    u8 count = 0;
    for (const NodeInfo& node : nodes) {
        if (node.network_node_id != 0) {
            ++count;
        }
    }
    return count;
}

/// The MHGU hall's 200-byte advertise data is not XX appdata: GU's host-id slot is absent in XX
/// and its password/player fields sit eight bytes later.  Field moves, not a whole-buffer shift
/// (reference: xxgu-gateway create_beacon_from_gu_hall / v278-advertise-blob REPORT 1.2).
/// False when the buffer is not the 200-byte layout the moves are defined for.
bool ConvertHallAdvertise(const LdnNetworkInfo& hall, u8 out[kMhxxAppDataSize]) {
    if (hall.advertise_data_size != kMhxxAppDataSize) {
        return false;
    }
    const u8* gu = hall.advertise_data.data();
    // The paired reference layout has 0x20 == 1; MHGU 1.4.0's recompiled client advertises 0
    // there.  Both are accepted because the moves copy the surrounding bytes verbatim.
    if (LoadLE32(gu + 8) != 1 || LoadLE32(gu + 0x1C) != 1) {
        return false;
    }
    const u32 marker = LoadLE32(gu + 0x20);
    if (marker != 0 && marker != 1) {
        return false;
    }

    std::memset(out, 0, kMhxxAppDataSize);
    std::memcpy(out, gu, 0x0C);
    // out[0x0C..0x1C) stays zero: GU's host-id slot has no XX counterpart.
    std::memcpy(out + 0x1C, gu + 0x1C, 0x50 - 0x1C);
    std::memcpy(out + 0x50, gu + 0x58, 8);
    std::memcpy(out + 0x5C, gu + 0x64, 4);
    std::memcpy(out + 0x60, gu + 0x68, 8);
    std::memcpy(out + 0x68, gu + 0x70, 0x50);
    std::memcpy(out + 0xB8, gu + 0xC0, 2);
    return true;
}


/// The beacon's appdata field: the converted XX bytes when the paired layout is recognised,
/// otherwise the hall's advertise bytes verbatim (bounded to 200).  Never fails a hall.
u8 FillAppData(const LdnNetworkInfo& hall, u8 out[kMhxxAppDataSize]) {
    if (ConvertHallAdvertise(hall, out)) {
        return static_cast<u8>(kMhxxAppDataSize);
    }
    const std::size_t count = std::min<std::size_t>(hall.advertise_data_size, kMhxxAppDataSize);
    std::memset(out, 0, kMhxxAppDataSize);
    std::memcpy(out, hall.advertise_data.data(), count);
    return static_cast<u8>(count);
}

}  // namespace

bool ConvertAppDataToGu(const u8* xx, std::size_t size, u8 out[kMhxxAppDataSize]) {
    if (size != kMhxxAppDataSize) {
        return false;
    }
    std::memset(out, 0, kMhxxAppDataSize);
    std::memcpy(out, xx, 0x0C);
    // out[0x0C..0x1C) stays zero: GU's host-id slot has no XX counterpart.
    std::memcpy(out + 0x1C, xx + 0x1C, 0x50 - 0x1C);
    std::memcpy(out + 0x58, xx + 0x50, 8);
    std::memcpy(out + 0x64, xx + 0x5C, 4);
    std::memcpy(out + 0x68, xx + 0x60, 8);
    std::memcpy(out + 0x70, xx + 0x68, 0x50);
    std::memcpy(out + 0xC0, xx + 0xB8, 2);
    return true;
}

std::vector<u8> BuildBeacon(const LdnNetworkInfo& hall, Mac host_mac, u64 timestamp) {
    // The hall's own node table: slots past node_count_max carry nothing, whatever their stale
    // is_connected flag says.  Room for the host and a guest at least (the reference layout
    // guard refuses max_nodes < 2), and never more records than the LDN table has.
    const std::size_t count = std::min<std::size_t>(
        kLdnNodeMax, std::max<int>(hall.node_count_max, hall.node_count));
    const std::size_t slots = std::max<std::size_t>(count, 2);

    std::vector<NodeInfo> nodes;
    if (!BuildNodeTable(hall.nodes.data(), count, slots, &nodes)) {
        return {};
    }

    u8 app_data[kMhxxAppDataSize];
    const u8 app_size = FillAppData(hall, app_data);

    NetworkInfo network_info{};
    network_info.host_mac_address = host_mac;
    network_info.channel = kMhxxChannel;
    network_info.initialized = 1;
    network_info.oui_value[0] = kNintendoOui[0];
    network_info.oui_value[1] = kNintendoOui[1];
    network_info.oui_value[2] = kNintendoOui[2];
    network_info.oui_type = kNetworkInfoTagType;
    StoreBE32(network_info.wlan_comm_id_be, kMhxxWlanCommId);
    network_info.id = 0;
    // The two bytes after max_nodes that the frozen encoder leaves zero: the MHXX host's tag
    // word.  They are inside the tag's SHA-1, so they must be set before GenerateBeaconFrame.
    network_info.pad2[0] = kNintendoTagWord[0];
    network_info.pad2[1] = kNintendoTagWord[1];
    StoreBE16(network_info.attributes_be, kMhxxAttributes);
    StoreBE32(network_info.network_id_be, 0);
    network_info.total_nodes = ConnectedCount(nodes);
    network_info.max_nodes = static_cast<u8>(nodes.size());
    network_info.application_data_size = app_size;
    std::memcpy(network_info.application_data, app_data, app_size);

    std::vector<u8> frame = GenerateBeaconFrame(network_info, nodes);
    // The fixed-parameters header starts with the host uptime; GenerateBeaconFrame writes a
    // capture's constant, the caller owns the real clock.
    if (frame.size() >= 8) {
        StoreLE64(frame.data(), timestamp);
    }
    return frame;
}

std::vector<u8> BuildAuthSeq2() {
    return GenerateAuthenticationFrame(AuthSeq::Seq2);
}

std::vector<u8> BuildAssocResponse(u32 network_id) {
    // Citra's own host answers association id 1.
    return GenerateAssocResponseFrame(0, 1, network_id);
}

std::vector<u8> BuildEapolStart(u16 association_id, ConnectionType type, const NodeInfo& node) {
    return GenerateEapolStartFrame(association_id, type, node);
}

std::vector<u8> BuildEapolLogoff(u16 assigned_node_id, const std::vector<LdnNodeInfo>& nodes,
                                 const NodeInfo* self) {
    const std::size_t count = std::min<std::size_t>(nodes.size(), kLdnNodeMax);
    const std::size_t slots = std::max<std::size_t>(count, 2);
    std::vector<NodeInfo> table;
    if (!BuildNodeTable(nodes.data(), count, slots, &table)) {
        return {};
    }
    // The LDN list has no friend-code seed for a guest; the client's own EAPoL-Start does. Put
    // that record in the admitted slot, or the game rejects the Logoff as somebody else's.
    if (self != nullptr && assigned_node_id >= 1 && assigned_node_id <= table.size()) {
        table[assigned_node_id - 1] = *self;
        table[assigned_node_id - 1].network_node_id = assigned_node_id;
    }
    return GenerateEapolLogoffFrame(assigned_node_id, table, static_cast<u8>(table.size()),
                                    ConnectedCount(table));
}

std::vector<u8> BuildEapolLogoffIdentified(u16 assigned_node_id,
                                           const std::vector<LdnNodeInfo>& nodes,
                                           const NodeInfo& self) {
    const std::size_t count = std::min<std::size_t>(nodes.size(), kLdnNodeMax);
    const std::size_t slots = std::max<std::size_t>(count, 2);
    std::vector<NodeInfo> table;
    if (!BuildNodeTable(nodes.data(), count, slots, &table)) {
        return {};
    }
    if (assigned_node_id >= 1 && assigned_node_id <= table.size()) {
        table[assigned_node_id - 1] = self;
        table[assigned_node_id - 1].network_node_id = assigned_node_id;
    }
    return GenerateEapolLogoffFrame(assigned_node_id, table, static_cast<u8>(table.size()),
                                    ConnectedCount(table));
}

std::vector<u8> BuildNodeMap(const LdnNetworkInfo& hall) {
    std::vector<NodeMapEntry> entries;
    entries.reserve(kLdnNodeMax);
    for (std::size_t slot = 0; slot < kLdnNodeMax; ++slot) {
        const LdnNodeInfo& node = hall.nodes[slot];
        if (node.is_connected == 0) {
            continue;
        }
        NodeMapEntry entry;
        entry.node_id = static_cast<u16>(slot + 1);  // same numbering as the node table
        const bool has_mac =
            std::any_of(node.mac.begin(), node.mac.end(), [](u8 b) { return b != 0; });
        entry.mac = has_mac ? node.mac : MacForIpv4(node.ipv4);
        entries.push_back(entry);
    }
    return GenerateNodeMapPacket(entries);
}

bool ParseClientAuth(const std::vector<u8>& frame, AuthSeq* out) {
    if (out == nullptr) {
        return false;
    }
    AuthSeq seq;
    if (!GetAuthenticationSeqNumber(frame, &seq)) {
        return false;
    }
    if (seq != AuthSeq::Seq1 && seq != AuthSeq::Seq2) {
        return false;
    }
    *out = seq;
    return true;
}

bool ParseClientAuth(const std::vector<u8>& frame, bool* is_seq1) {
    if (is_seq1 == nullptr) {
        return false;
    }
    AuthSeq seq;
    if (!ParseClientAuth(frame, &seq)) {
        return false;
    }
    *is_seq1 = seq == AuthSeq::Seq1;
    return true;
}

bool ParseClientEapolStart(const std::vector<u8>& frame, EapolStart* out) {
    if (out == nullptr) {
        return false;
    }
    EtherType type;
    if (!GetFrameEtherType(frame, &type) || type != EtherType::EAPoL) {
        return false;
    }
    u16 magic = 0;
    if (!GetEapolFrameType(frame, &magic) || magic != kEapolStartMagic) {
        return false;
    }
    return ParseEapolStartFrame(frame, out);
}

bool ParseClientEapolStart(const std::vector<u8>& frame, u16* association_id) {
    if (association_id == nullptr) {
        return false;
    }
    EapolStart start;
    if (!ParseClientEapolStart(frame, &start)) {
        return false;
    }
    *association_id = start.association_id;
    return true;
}

}  // namespace mhgu

bool DecodeBeaconFrame(const std::vector<u8>& frame, const Mac& host, DecodedBeacon* out) {
    if (out == nullptr) {
        return false;
    }
    *out = DecodedBeacon{};

    const BeaconTags tags = FindBeaconTags(frame);
    if (tags.network == nullptr || tags.network_size < mhgu::kNetworkInfoTagPayload ||
        tags.nodes[0] == nullptr) {
        return false;
    }

    // The tag is the NetworkInfo from its OUI on; the CTR's other inputs (wlan_comm_id, id,
    // network_id) are inside it, so the partial struct below reconstructs the key.
    NetworkInfo network_info{};
    std::memcpy(network_info.oui_value, tags.network, mhgu::kNetworkInfoTagPayload);
    network_info.host_mac_address = host;

    // CTR is a stream: part 1 is its own keystream offset, so both tags are joined before
    // decryption.
    u8 blob[mhgu::kBeaconListHeaderSize + kUdsMaxNodes * mhgu::kBeaconNodeStride];
    std::size_t size = 0;
    for (int part = 0; part < 2; ++part) {
        if (tags.nodes[part] == nullptr) {
            continue;
        }
        if (tags.nodes_size[part] < mhgu::kEncryptedTagHeaderSize) {
            return false;
        }
        const std::size_t payload = tags.nodes_size[part] - mhgu::kEncryptedTagHeaderSize;
        if (size + payload > sizeof(blob)) {
            return false;
        }
        std::memcpy(blob + size, tags.nodes[part] + mhgu::kEncryptedTagHeaderSize, payload);
        size += payload;
    }
    if (size < mhgu::kBeaconListHeaderSize) {
        return false;
    }
    DecryptBeacon(network_info, blob, size);

    const std::size_t slots = std::min<std::size_t>(network_info.max_nodes, kUdsMaxNodes);
    const std::size_t meaningful = mhgu::kBeaconListHeaderSize + slots * 0x1E;
    if (size < meaningful) {
        return false;
    }
    u8 md5[16];
    Md5(blob + 16, meaningful - 16, md5);
    if (std::memcmp(md5, blob, sizeof(md5)) != 0) {
        return false;
    }
    out->node_bitmask = LoadBE16(blob + 16);
    if (size < mhgu::kBeaconListHeaderSize + slots * mhgu::kBeaconNodeStride) {
        return false;
    }
    out->nodes.reserve(slots);
    for (std::size_t slot = 0; slot < slots; ++slot) {
        const u8* record = blob + mhgu::kBeaconListHeaderSize + slot * mhgu::kBeaconNodeStride;
        NodeInfo node;
        node.friend_code_seed = LoadBE64(record);
        for (int i = 0; i < 10; ++i) {
            node.username[i] = LoadBE16(record + 8 + i * 2);
        }
        node.network_node_id = LoadBE16(record + 0x1C);
        out->nodes.push_back(node);
    }

    const u8* app_data = nullptr;
    u32 app_size = 0;
    if (GetBeaconApplicationData(tags, &app_data, &app_size)) {
        out->application_data.assign(app_data, app_data + app_size);
        network_info.application_data_size = static_cast<u8>(app_size);
        std::memcpy(network_info.application_data, app_data, app_size);
    }
    out->network = network_info;
    return true;
}

}  // namespace azl
