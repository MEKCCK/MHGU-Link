// Host test for azl/uds_guest: the MHXX host frames built from an LDN hall, and the client
// frames read back.  Run by Tests/run.sh (or by hand, see the report).
#include <cstdio>
#include <cstring>
#include <vector>

#include "azl/crypto.hpp"
#include "azl/uds_guest.hpp"

using namespace azl;

static int g_fail = 0;
static int g_checks = 0;
#define CHECK(c)                                                                  \
    do {                                                                          \
        ++g_checks;                                                               \
        if (!(c)) {                                                               \
            std::printf("FAIL line %d: %s\n", __LINE__, #c);                      \
            ++g_fail;                                                             \
        }                                                                         \
    } while (0)

static const Mac kHostMac = {0x02, 0x55, 0x0A, 0x00, 0x00, 0x01};

static mhgu::LdnNetworkInfo MakeHall() {
    mhgu::LdnNetworkInfo hall{};
    hall.bssid = kHostMac;
    hall.channel = 11;
    hall.node_count_max = 4;
    hall.node_count = 3;

    hall.nodes[0].ipv4 = {10, 0, 0, 1};
    hall.nodes[0].mac = kHostMac;
    hall.nodes[0].node_id = 0;
    hall.nodes[0].is_connected = 1;
    std::memcpy(hall.nodes[0].user_name.data(), "GUHOST", 7);  // profile name wins

    hall.nodes[1].ipv4 = {10, 0, 0, 2};
    hall.nodes[1].mac = {0x02, 0x55, 0x0A, 0x00, 0x00, 0x02};
    hall.nodes[1].node_id = 1;
    hall.nodes[1].is_connected = 1;
    std::memcpy(hall.nodes[1].user_name.data(), "GUESTA", 7);

    hall.nodes[2].ipv4 = {10, 0, 0, 3};
    hall.nodes[2].mac = {0x02, 0x55, 0x0A, 0x00, 0x00, 0x03};
    hall.nodes[2].node_id = 2;
    hall.nodes[2].is_connected = 1;
    std::memcpy(hall.nodes[2].user_name.data(), "GUESTB", 7);

    hall.nodes[3].ipv4 = {10, 0, 0, 4};
    hall.nodes[3].node_id = 3;
    hall.nodes[3].is_connected = 0;
    std::memcpy(hall.nodes[3].user_name.data(), "GHOST", 6);

    // A 200-byte MHGU 1.4.0 hall advertisement: the paired-layout guard fields plus a
    // position-dependent byte so every field move shows up.
    hall.advertise_data_size = 200;
    for (std::size_t i = 0; i < 200; ++i) {
        hall.advertise_data[i] = static_cast<u8>(i * 7 + 3);
    }
    StoreLE32(hall.advertise_data.data() + 8, 1);
    StoreLE32(hall.advertise_data.data() + 0x1C, 1);
    StoreLE32(hall.advertise_data.data() + 0x20, 0);
    return hall;
}

static bool NameIs(const NodeInfo& node, const char* text) {
    for (std::size_t i = 0; i < 10; ++i) {
        const u16 want = text[i] == '\0' ? 0 : static_cast<u16>(static_cast<u8>(text[i]));
        if (node.username[i] != want) {
            return false;
        }
        if (text[i] == '\0') {
            return true;
        }
    }
    return false;
}

static void CheckBeacon() {
    const mhgu::LdnNetworkInfo hall = MakeHall();
    const u64 timestamp = 0x123456789ABCull;
    const std::vector<u8> frame = mhgu::BuildBeacon(hall, kHostMac, timestamp);
    CHECK(frame.size() == 469);  // 0x28 per node (4 slots) after the Citra stride fix

    // Fixed-parameters header: the caller's host uptime, the profile beacon interval.
    CHECK(LoadLE64(frame.data()) == timestamp);
    CHECK(LoadLE16(frame.data() + 8) == kDefaultBeaconInterval);

    const BeaconTags tags = FindBeaconTags(frame);
    CHECK(tags.network != nullptr);
    CHECK(tags.nodes[0] != nullptr);
    CHECK(tags.nodes[1] == nullptr);

    // NetworkInfo tag: OUI/type, then the MHXX profile words.
    const u8* net = tags.network;
    CHECK(net[0] == kNintendoOui[0] && net[1] == kNintendoOui[1] && net[2] == kNintendoOui[2]);
    CHECK(net[3] == 21);
    CHECK(LoadBE32(net + 4) == mhgu::kMhxxWlanCommId);
    CHECK(net[8] == 0);  // beacon id
    CHECK(LoadBE16(net + 10) == mhgu::kMhxxAttributes);
    CHECK(LoadBE32(net + 12) == 0);       // network id
    CHECK(net[16] == 3);                  // three connected nodes
    CHECK(net[17] == 4);                  // four slots
    CHECK(net[18] == 0 && net[19] == 1);  // the MHXX tag word after max_nodes
    CHECK(net[51] == 200);                // appdata size byte

    // The tag's SHA-1 covers those bytes: recompute it the way the builder does (with the hash
    // field itself zeroed).
    u8 tag_copy[0x1F + 20 + 1 + mhgu::kMhxxAppDataSize];
    CHECK(tags.network_size == sizeof(tag_copy));
    std::memcpy(tag_copy, net, tags.network_size);
    std::memset(tag_copy + 0x1F, 0, 20);
    u8 sha[20];
    Sha1(tag_copy, tags.network_size, sha);
    CHECK(std::memcmp(sha, net + 0x1F, 20) == 0);

    // Application data: the GU -> XX field moves.
    const u8* app = net + 52;
    const u8* gu = hall.advertise_data.data();
    CHECK(std::memcmp(app, gu, 0x0C) == 0);
    for (std::size_t i = 0x0C; i < 0x1C; ++i) {
        CHECK(app[i] == 0);  // GU's host-id slot has no XX counterpart
    }
    CHECK(std::memcmp(app + 0x1C, gu + 0x1C, 0x50 - 0x1C) == 0);
    CHECK(std::memcmp(app + 0x50, gu + 0x58, 8) == 0);
    CHECK(std::memcmp(app + 0x5C, gu + 0x64, 4) == 0);
    CHECK(std::memcmp(app + 0x60, gu + 0x68, 8) == 0);
    CHECK(std::memcmp(app + 0x68, gu + 0x70, 0x50) == 0);
    CHECK(std::memcmp(app + 0xB8, gu + 0xC0, 2) == 0);
    for (std::size_t i = 0x58; i < 0x5C; ++i) {
        CHECK(app[i] == 0);
    }
    for (std::size_t i = 0xBA; i < 200; ++i) {
        CHECK(app[i] == 0);
    }

    // A game scanning this beacon sees node ids 1, 2, 3.
    u16 mask = 0;
    CHECK(GetBeaconNodeMask(tags, kHostMac, &mask));
    CHECK(mask == 0x0007);

    // Full read-back: tag, node list and appdata.
    DecodedBeacon decoded;
    CHECK(DecodeBeaconFrame(frame, kHostMac, &decoded));
    CHECK(decoded.network.wlan_comm_id() == mhgu::kMhxxWlanCommId);
    CHECK(decoded.network.network_id() == 0);
    CHECK(decoded.network.id == 0);
    CHECK(LoadBE16(decoded.network.attributes_be) == mhgu::kMhxxAttributes);
    CHECK(decoded.network.total_nodes == 3);
    CHECK(decoded.network.max_nodes == 4);
    CHECK(decoded.application_data.size() == 200);
    CHECK(decoded.network.application_data_size == 200);
    CHECK(decoded.application_data.size() == 200 &&
          std::memcmp(decoded.application_data.data(), app, 200) == 0);

    CHECK(decoded.nodes.size() == 4);
    if (decoded.nodes.size() == 4) {
        CHECK(decoded.nodes[0].network_node_id == 1);
        CHECK(decoded.nodes[0].friend_code_seed == mhgu::kMhxxHostSeed);
        CHECK(NameIs(decoded.nodes[0], mhgu::kMhxxHostUserName));
        CHECK(decoded.nodes[1].network_node_id == 2);
        CHECK(decoded.nodes[1].friend_code_seed == 0);
        CHECK(NameIs(decoded.nodes[1], "GUESTA"));
        CHECK(decoded.nodes[2].network_node_id == 3);
        CHECK(NameIs(decoded.nodes[2], "GUESTB"));
        CHECK(decoded.nodes[3].network_node_id == 0);
        CHECK(decoded.nodes[3].friend_code_seed == 0);
    }

    // A wrong host MAC breaks the CTR: the MD5 check must refuse it.
    DecodedBeacon broken;
    const Mac other = {0x02, 0x55, 0x0A, 0x00, 0x00, 0x09};
    CHECK(!DecodeBeaconFrame(frame, other, &broken));
    CHECK(!DecodeBeaconFrame(std::vector<u8>{}, kHostMac, &broken));

    // A hall whose advertisement is not the paired layout is not dropped: the LDN bytes go out
    // verbatim, bounded to the 200-byte field.
    mhgu::LdnNetworkInfo raw = hall;
    raw.advertise_data_size = 199;
    const std::vector<u8> raw_frame = mhgu::BuildBeacon(raw, kHostMac, timestamp);
    CHECK(!raw_frame.empty());
    DecodedBeacon raw_decoded;
    CHECK(DecodeBeaconFrame(raw_frame, kHostMac, &raw_decoded));
    CHECK(raw_decoded.application_data.size() == 199);
    CHECK(raw_decoded.network.application_data_size == 199);
    CHECK(raw_decoded.application_data.size() == 199 &&
          std::memcmp(raw_decoded.application_data.data(), raw.advertise_data.data(), 199) == 0);

    raw = hall;
    StoreLE32(raw.advertise_data.data() + 8, 2);  // unknown GU layout
    const std::vector<u8> guarded_frame = mhgu::BuildBeacon(raw, kHostMac, timestamp);
    CHECK(!guarded_frame.empty());
    DecodedBeacon guarded_decoded;
    CHECK(DecodeBeaconFrame(guarded_frame, kHostMac, &guarded_decoded));
    CHECK(guarded_decoded.application_data.size() == 200);
    CHECK(guarded_decoded.application_data.size() == 200 &&
          std::memcmp(guarded_decoded.application_data.data(), raw.advertise_data.data(), 200) == 0);

    // A connected node name the 10 x u16 field cannot carry refuses the hall (no frame).
    mhgu::LdnNetworkInfo bad = hall;
    bad.nodes[1].user_name[0] = 0xE3;  // a UTF-8 guest name
    CHECK(mhgu::BuildBeacon(bad, kHostMac, timestamp).empty());

    // A full hall (kLdnNodeMax nodes): the node list crosses GenerateBeaconFrame's 0xFA split
    // into the second encrypted tag, and the decoder must join both parts before the CTR.
    mhgu::LdnNetworkInfo full = hall;
    full.node_count_max = static_cast<u8>(mhgu::kLdnNodeMax);
    full.node_count = static_cast<u8>(mhgu::kLdnNodeMax);
    for (std::size_t i = 1; i < mhgu::kLdnNodeMax; ++i) {
        full.nodes[i].is_connected = 1;
        full.nodes[i].ipv4 = {10, 0, 0, static_cast<u8>(i + 1)};
        full.nodes[i].mac = {0x02, 0x55, 0x0A, 0x00, 0x00, static_cast<u8>(i + 1)};
        char name[8];
        std::snprintf(name, sizeof(name), "P%02zu", i);
        std::memcpy(full.nodes[i].user_name.data(), name, std::strlen(name) + 1);
    }
    const std::vector<u8> big = mhgu::BuildBeacon(full, kHostMac, timestamp);
    const BeaconTags big_tags = FindBeaconTags(big);
    CHECK(big_tags.nodes[0] != nullptr);
    CHECK(big_tags.nodes[1] != nullptr);
    DecodedBeacon big_decoded;
    CHECK(DecodeBeaconFrame(big, kHostMac, &big_decoded));
    CHECK(big_decoded.nodes.size() == mhgu::kLdnNodeMax);
    if (big_decoded.nodes.size() == mhgu::kLdnNodeMax) {
        CHECK(big_decoded.nodes[mhgu::kLdnNodeMax - 1].network_node_id == mhgu::kLdnNodeMax);
        CHECK(NameIs(big_decoded.nodes[mhgu::kLdnNodeMax - 1], "P07"));
    }
    CHECK(big_decoded.network.total_nodes == mhgu::kLdnNodeMax);
    u16 big_mask = 0;
    CHECK(GetBeaconNodeMask(big_tags, kHostMac, &big_mask));
    CHECK(big_mask == 0x00FF);
}

static void CheckAuthAndAssociation() {
    const std::vector<u8> auth = mhgu::BuildAuthSeq2();
    CHECK(auth.size() == 6);
    AuthSeq seq = AuthSeq::Seq1;
    CHECK(GetAuthenticationSeqNumber(auth, &seq));
    CHECK(seq == AuthSeq::Seq2);

    // The seq-1 frame the game sends: parsed as the join request.
    const std::vector<u8> join = GenerateAuthenticationFrame(AuthSeq::Seq1);
    bool is_seq1 = false;
    CHECK(mhgu::ParseClientAuth(join, &is_seq1));
    CHECK(is_seq1);
    CHECK(mhgu::ParseClientAuth(auth, &is_seq1));
    CHECK(!is_seq1);
    CHECK(mhgu::ParseClientAuth(auth, &seq));
    CHECK(seq == AuthSeq::Seq2);
    CHECK(!mhgu::ParseClientAuth(std::vector<u8>(6, 0), &is_seq1));  // seq 0 is not one of the two
    CHECK(!mhgu::ParseClientAuth(std::vector<u8>{}, &is_seq1));

    const std::vector<u8> assoc = mhgu::BuildAssocResponse(0);
    CHECK(assoc.size() == 6 + 10);
    u16 status = 1;
    u16 association_id = 0;
    CHECK(GetAssociationResult(assoc, &status, &association_id));
    CHECK(status == 0);
    CHECK(association_id == 1);
    // The SSID tag carries the network id as eight upper-case hex characters.
    CHECK(assoc[6] == 0 && assoc[7] == 8);
    CHECK(std::memcmp(assoc.data() + 8, "00000000", 8) == 0);
    const std::vector<u8> assoc2 = mhgu::BuildAssocResponse(0xA1B2C3D4u);
    CHECK(assoc2.size() == 6 + 10);
    CHECK(std::memcmp(assoc2.data() + 8, "A1B2C3D4", 8) == 0);
}

static void CheckEapol() {
    NodeInfo node;
    node.friend_code_seed = 0x4755000000000A02ull;
    node.username[0] = 'G';
    node.username[1] = 'U';
    node.network_node_id = 2;

    const std::vector<u8> start = mhgu::BuildEapolStart(1, ConnectionType::Client, node);
    CHECK(start.size() == 8 + 0x30);
    u16 start_assoc = 0;
    CHECK(mhgu::ParseClientEapolStart(start, &start_assoc));
    CHECK(start_assoc == 1);
    EapolStart parsed;
    CHECK(mhgu::ParseClientEapolStart(start, &parsed));
    CHECK(parsed.connection_type == static_cast<u8>(ConnectionType::Client));
    CHECK(parsed.node.friend_code_seed == node.friend_code_seed);
    CHECK(parsed.node.username[0] == 'G' && parsed.node.username[1] == 'U');
    CHECK(parsed.node.network_node_id == 0);  // client leaves it unassigned

    // Wrong EtherType / magic / a short frame are refused.
    CHECK(!mhgu::ParseClientEapolStart(mhgu::BuildAssocResponse(0), &start_assoc));
    CHECK(!mhgu::ParseClientEapolStart(std::vector<u8>(8 + 0x30, 0), &start_assoc));

    // Logoff: the assigned id and the node table the beacon advertises.
    const mhgu::LdnNetworkInfo hall = MakeHall();
    const std::vector<mhgu::LdnNodeInfo> list(hall.nodes.begin(), hall.nodes.begin() + 4);
    const std::vector<u8> logoff = mhgu::BuildEapolLogoff(mhgu::kMhxxFirstGuestNodeId, list);
    CHECK(logoff.size() == 8 + 0x298);
    CHECK(!mhgu::ParseClientEapolStart(logoff, &start_assoc));
    EapolLogoff logoff_parsed;
    CHECK(ParseEapolLogoffFrame(logoff, &logoff_parsed));
    CHECK(logoff_parsed.assigned_node_id == mhgu::kMhxxFirstGuestNodeId);
    CHECK(logoff_parsed.connected_nodes == 3);
    CHECK(logoff_parsed.max_nodes == 4);
    CHECK(logoff_parsed.nodes[0].network_node_id == 1);
    CHECK(logoff_parsed.nodes[0].friend_code_seed == mhgu::kMhxxHostSeed);
    CHECK(NameIs(logoff_parsed.nodes[0], mhgu::kMhxxHostUserName));
    CHECK(logoff_parsed.nodes[1].network_node_id == 2);
    CHECK(NameIs(logoff_parsed.nodes[1], "GUESTA"));
    CHECK(logoff_parsed.nodes[2].network_node_id == 3);
    CHECK(NameIs(logoff_parsed.nodes[2], "GUESTB"));
    CHECK(logoff_parsed.nodes[3].network_node_id == 0);

    // An empty list still yields the host record and a 2-slot table.
    const std::vector<u8> lone = mhgu::BuildEapolLogoff(2, {});
    CHECK(lone.size() == 8 + 0x298);
    CHECK(ParseEapolLogoffFrame(lone, &logoff_parsed));
    CHECK(logoff_parsed.max_nodes == 2);
    CHECK(logoff_parsed.connected_nodes == 1);
    CHECK(logoff_parsed.nodes[0].network_node_id == 1);
    CHECK(logoff_parsed.nodes[1].network_node_id == 0);
}

static void CheckNodeMap() {
    const mhgu::LdnNetworkInfo hall = MakeHall();
    const std::vector<u8> map = mhgu::BuildNodeMap(hall);
    CHECK(map.size() == 8 + 3 * 8);

    std::vector<NodeMapEntry> entries;
    CHECK(ParseNodeMapPacket(map, &entries));
    CHECK(entries.size() == 3);
    if (entries.size() == 3) {
        CHECK(entries[0].node_id == 1);
        CHECK(entries[0].mac == kHostMac);
        CHECK(entries[1].node_id == 2);
        CHECK(entries[1].mac == hall.nodes[1].mac);
        CHECK(entries[2].node_id == 3);
        CHECK(entries[2].mac == hall.nodes[2].mac);
    }

    // A node with no MAC at all falls back to the room's IPv4-derived address.
    mhgu::LdnNetworkInfo derived = hall;
    derived.nodes[1].mac = {};
    CHECK(ParseNodeMapPacket(mhgu::BuildNodeMap(derived), &entries));
    CHECK(entries.size() == 3 && entries[1].mac == mhgu::MacForIpv4(derived.nodes[1].ipv4));
}

int main() {
    CheckBeacon();
    CheckAuthAndAssociation();
    CheckEapol();
    CheckNodeMap();
    std::printf("uds_guest_test: %d checks, %d failures\n", g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}
