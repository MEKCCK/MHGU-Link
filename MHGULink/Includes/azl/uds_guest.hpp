// MHXX UDS host frames for the MHGU room (the guest-role bridge's host side).
//
// The MHGU room speaks LDN; a real Monster Hunter XX console expects a UDS 802.11
// host and its nwm::UDS service.  This module turns an LDN hall (the room's
// ScanResponse / SyncNetwork NetworkInfo) into the frames a real MHXX host would
// send that console, and parses the frames the console sends back.  The frames
// themselves are built by azl/uds_frames (the Azahar port): this file only fills
// the MHXX profile into it, never duplicates a builder.
//
// MHXX <-> MHGU only: the wlan_comm_id, channel and host record below are the
// values a captured real MHXX host advertises (xxgu-gateway --uds-profile mhxx),
// and they are wrong for every other title.
#pragma once

#include <cstddef>
#include <vector>

#include "azl/common.hpp"
#include "azl/ldn_wire.hpp"
#include "azl/uds_frames.hpp"
#include "azl/uds_types.hpp"

namespace azl {
namespace mhgu {

// ---- MHXX host profile (captured from a real MHXX host beacon) ------------------------------
// V-111 / xxgu-gateway --uds-profile mhxx.  The room's LDN values are not used for these: an
// MHXX console compares them against what its own game expects and ignores the hall otherwise.
constexpr u32 kMhxxWlanCommId = 0x00197110;
constexpr u8 kMhxxChannel = 11;
constexpr u16 kMhxxAttributes = 0x8000;
constexpr u16 kMhxxTagWord = 0x0001;  ///< NetworkInfo[0x1E..0x1F], the two bytes after max_nodes
constexpr u64 kMhxxHostSeed = 0x856D00022C01AFE1ull;
constexpr u16 kMhxxHostNodeId = 1;
constexpr u16 kMhxxFirstGuestNodeId = 2;  ///< the id the host assigns its first guest
constexpr std::size_t kMhxxAppDataSize = kApplicationDataSize;  ///< 200 bytes
inline constexpr char kMhxxHostUserName[] = "CITRA";

// ---- Host -> guest ------------------------------------------------------------------------
// Every builder returns an empty vector when the hall cannot be represented (a connected LDN
// name that is not the ASCII 10 x u16 field can carry); the bridge treats that as "no frame".

// A complete MHXX beacon body for the hall; `timestamp` is the host uptime in microseconds (the
// beacon's first field).  The application data is the GU hall advertisement converted to the XX
// 200-byte layout; when the advertisement is not the paired 200-byte layout the guard expects,
// the LDN bytes are copied as-is instead of failing the hall.
std::vector<u8> BuildBeacon(const LdnNetworkInfo& hall, Mac host_mac, u64 timestamp);

// Host role: the MHXX 200-byte appdata converted to the GU advertise layout (the inverse
// of the field moves ConvertHallAdvertise applies).  False when the input is not 200 bytes.
bool ConvertAppDataToGu(const u8* xx, std::size_t size, u8 out[kMhxxAppDataSize]);

std::vector<u8> BuildAuthSeq2();

// Association response the host answers a joining guest with (assoc id 1, the given network id;
// the MHXX profile advertises network id 0).
std::vector<u8> BuildAssocResponse(u32 network_id);

// EAPoL-Start.  The real client sends this to the host; kept here for the bridge's room-side
// injection of the console's own start.
std::vector<u8> BuildEapolStart(u16 association_id, ConnectionType type, const NodeInfo& node);

// EAPoL-Logoff advertising the room's node table with `assigned_node_id` as the guest's id.
// Record i belongs to UDS node id i + 1, node 0 is the profile host (seed + MHXX host name),
// later slots come from `nodes` at the same index and stay empty (id 0) while disconnected.
std::vector<u8> BuildEapolLogoff(u16 assigned_node_id, const std::vector<LdnNodeInfo>& nodes,
                                 const NodeInfo* self = nullptr);

/// The same Logoff with the admitted slot carrying the client's own EAPoL-Start record (seed and
/// name). Kept separate from BuildEapolLogoff so the host-role call sites keep their exact path.
std::vector<u8> BuildEapolLogoffIdentified(u16 assigned_node_id,
                                           const std::vector<LdnNodeInfo>& nodes,
                                           const NodeInfo& self);

// NodeMap (Azahar-private packet): every connected LDN node, its MAC and its UDS node id (the
// same ids the beacon/logoff node table assigns).
std::vector<u8> BuildNodeMap(const LdnNetworkInfo& hall);

// ---- Guest -> host ------------------------------------------------------------------------
// The game's Authentication body: `is_seq1` is true for the join request (seq 1), false for the
// seq-2 reply.  False if the body is short or carries a sequence this protocol does not use.
bool ParseClientAuth(const std::vector<u8>& frame, bool* is_seq1);
// The same parse for a caller that wants the sequence itself.
bool ParseClientAuth(const std::vector<u8>& frame, AuthSeq* out);

// The game's EAPoL-Start: LLC/EtherType and magic are checked, then `association_id` is read.
bool ParseClientEapolStart(const std::vector<u8>& frame, u16* association_id);
// The same parse with the joining node's declared identity (seed, name, node id 0).
bool ParseClientEapolStart(const std::vector<u8>& frame, EapolStart* out);

}  // namespace mhgu

// ---- Beacon read-back ---------------------------------------------------------------------
// What DecodeBeaconFrame recovers from a beacon body.  `network` carries the fields of the
// NetworkInfo tag (host MAC from the argument: the tag does not repeat it) and the application
// data; `nodes` is the decrypted node list, one record per max_nodes slot (id 0 = empty slot).
struct DecodedBeacon {
    NetworkInfo network{};
    u16 node_bitmask = 0;  ///< the list's id bitmask field (Azahar's beacons leave it zero)
    std::vector<NodeInfo> nodes;
    std::vector<u8> application_data;
};

// Decrypts and verifies a beacon body (MD5 over the node list, zero-key AES-128-CTR) and reads
// back its tag and node list.  `host` is the transmitting MAC, part of the CTR.  False when the
// body is not an UDS beacon, a tag is missing, or the node list does not verify.
bool DecodeBeaconFrame(const std::vector<u8>& frame, const Mac& host, DecodedBeacon* out);

}  // namespace azl
