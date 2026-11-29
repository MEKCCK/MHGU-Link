// azl/ldn_wire.cpp: the MHGU (Yuzu/suyu v1) LDN bodies.  Run from MHGULink:
//   g++ -std=c++17 -O1 -g -Wall -Wextra -Wno-unused-parameter -IIncludes -pthread
//       Tests/ldn_wire_test.cpp Sources/azl/ldn_wire.cpp -o /tmp/ldn_wire_test && /tmp/ldn_wire_test
//
// Field order/offsets are the room's own (citra-control/src/ldn_ctrl.cpp); the
// assertions pin the exact bytes as well as the round trip.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "azl/ldn_wire.hpp"

using namespace azl;
using namespace azl::mhgu;

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        ++g_checks;                                                                                \
        if (!(cond)) {                                                                             \
            ++g_failures;                                                                          \
            std::fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                 \
        }                                                                                          \
    } while (0)

template <std::size_t N>
std::array<u8, N> WireCopy(const std::vector<u8>& body) {
    std::array<u8, N> out{};
    std::copy_n(body.begin(), std::min(body.size(), N), out.begin());
    return out;
}

LdnNodeInfo MakeNode(int i) {
    LdnNodeInfo n;
    n.ipv4 = {10, 20, 0, static_cast<u8>(i)};
    n.mac = MacForIpv4(n.ipv4);
    n.node_id = static_cast<std::int8_t>(i);
    n.is_connected = 1;
    char name[24];
    std::snprintf(name, sizeof name, "NODE-%d", i);
    std::memcpy(n.user_name.data(), name, std::strlen(name) + 1);
    n.local_communication_version = static_cast<std::int16_t>(100 + i);
    return n;
}

bool NodeEquals(const LdnNodeInfo& a, const LdnNodeInfo& b) {
    return a.ipv4 == b.ipv4 && a.mac == b.mac && a.node_id == b.node_id &&
           a.is_connected == b.is_connected && a.user_name == b.user_name &&
           a.local_communication_version == b.local_communication_version;
}

void TestMacForIpv4() {
    const Mac mac = MacForIpv4({192, 168, 4, 7});
    CHECK(mac == (Mac{0x02, 0x55, 192, 168, 4, 7}));
}

void TestNodeInfo() {
    LdnNodeInfo node = MakeNode(3);
    const std::vector<u8> body = BuildNodeInfo(node);
    CHECK(body.size() == kLdnNodeInfoSize);
    CHECK(body.size() == 0x40);

    // Exact wire offsets from write_node_info.
    CHECK(body[0x00] == 10 && body[0x03] == 3);
    CHECK(std::memcmp(body.data() + 0x04, node.mac.data(), 6) == 0);
    CHECK(body[0x0A] == 3);
    CHECK(body[0x0B] == 1);
    CHECK(std::memcmp(body.data() + 0x0C, "NODE-3", 7) == 0);
    CHECK(body[0x13] == 0);
    CHECK(body[0x2D] == 0);  // the byte the room writes after the name
    CHECK(LoadLE16(body.data() + 0x2E) == 103);
    for (std::size_t i = 0x30; i < 0x40; ++i) {
        CHECK(body[i] == 0);
    }

    LdnNodeInfo parsed;
    CHECK(ParseNodeInfo(body.data(), body.size(), &parsed));
    CHECK(NodeEquals(parsed, node));

    // The full 32-character wire name survives (header field is 32 + NUL).
    LdnNodeInfo long_name = MakeNode(1);
    long_name.user_name.fill('A');
    long_name.user_name[32] = 0;
    long_name.node_id = -1;
    long_name.is_connected = 0;
    long_name.local_communication_version = -2;
    const std::vector<u8> long_body = BuildNodeInfo(long_name);
    CHECK(long_body.size() == 0x40);
    CHECK(long_body[0x0C + 31] == 'A');
    CHECK(long_body[0x0C + 32] == 0);
    LdnNodeInfo long_parsed;
    CHECK(ParseNodeInfo(long_body.data(), long_body.size(), &long_parsed));
    CHECK(NodeEquals(long_parsed, long_name));

    // Exact-length gate.
    CHECK(!ParseNodeInfo(body.data(), 0x3F, &parsed));
    std::vector<u8> long_body_extra = body;
    long_body_extra.push_back(0);
    CHECK(!ParseNodeInfo(long_body_extra.data(), long_body_extra.size(), &parsed));

    // Unterminated user name is refused on both directions.
    LdnNodeInfo bad_name = MakeNode(2);
    bad_name.user_name.fill(0xAA);
    CHECK(BuildNodeInfo(bad_name).empty());
    std::array<u8, kLdnNodeInfoSize> bad_wire = WireCopy<kLdnNodeInfoSize>(body);
    std::fill_n(bad_wire.begin() + 0x0C, 33, static_cast<u8>(0xAA));
    CHECK(!ParseNodeInfo(bad_wire.data(), bad_wire.size(), &parsed));
}

LdnNetworkInfo MakeNetwork() {
    LdnNetworkInfo n;
    n.id.local_communication_id = 0x1122334455667788ULL;
    n.id.scene_id = 0x2345;
    n.id.session_high = 0x99AABBCCDDEEFF00ULL;
    n.id.session_low = 0x0123456789ABCDEFULL;
    n.bssid = {0x02, 0x55, 10, 0, 0, 1};
    const char ssid[] = "MHGU-ROOM";
    n.ssid_length = static_cast<u8>(std::strlen(ssid));
    std::memcpy(n.ssid.data(), ssid, sizeof ssid);
    n.channel = 6;
    n.link_level = 3;
    n.network_type = 2;
    for (std::size_t i = 0; i < n.security_parameter.size(); ++i) {
        n.security_parameter[i] = static_cast<u8>(i * 3 + 1);
    }
    n.security_mode = 1;
    n.accept_policy = 0;
    n.has_action_frame = 0;
    n.node_count_max = 8;
    n.node_count = 8;
    for (int i = 0; i < 8; ++i) {
        n.nodes[static_cast<std::size_t>(i)] = MakeNode(i);
    }
    const char adv[] = "ADVERTISE-DATA";
    n.advertise_data_size = static_cast<u16>(sizeof adv - 1);
    std::memcpy(n.advertise_data.data(), adv, sizeof adv);
    n.random_authentication_id = 0xDEADBEEFCAFEF00DULL;
    return n;
}

bool NetworkEquals(const LdnNetworkInfo& a, const LdnNetworkInfo& b) {
    if (a.id.local_communication_id != b.id.local_communication_id || a.id.scene_id != b.id.scene_id ||
        a.id.session_high != b.id.session_high || a.id.session_low != b.id.session_low ||
        a.bssid != b.bssid || a.ssid_length != b.ssid_length || a.ssid != b.ssid ||
        a.channel != b.channel || a.link_level != b.link_level ||
        a.network_type != b.network_type || a.security_parameter != b.security_parameter ||
        a.security_mode != b.security_mode || a.accept_policy != b.accept_policy ||
        a.has_action_frame != b.has_action_frame || a.node_count_max != b.node_count_max ||
        a.node_count != b.node_count || a.advertise_data_size != b.advertise_data_size ||
        a.advertise_data != b.advertise_data ||
        a.random_authentication_id != b.random_authentication_id) {
        return false;
    }
    for (std::size_t i = 0; i < kLdnNodeMax; ++i) {
        if (!NodeEquals(a.nodes[i], b.nodes[i])) {
            return false;
        }
    }
    return true;
}

void TestNetworkInfo() {
    const LdnNetworkInfo network = MakeNetwork();
    const std::vector<u8> body = BuildNetworkInfo(network);
    CHECK(body.size() == kLdnNetworkInfoSize);
    CHECK(body.size() == 0x480);

    // Exact wire offsets from write_network_id / write_common / write_ldn.
    CHECK(LoadLE64(body.data() + 0x00) == network.id.local_communication_id);
    CHECK(LoadLE16(body.data() + 0x0A) == network.id.scene_id);
    CHECK(LoadLE64(body.data() + 0x10) == network.id.session_high);
    CHECK(LoadLE64(body.data() + 0x18) == network.id.session_low);
    CHECK(std::memcmp(body.data() + 0x20, network.bssid.data(), 6) == 0);
    CHECK(body[0x26] == network.ssid_length);
    CHECK(std::memcmp(body.data() + 0x27, network.ssid.data(), 33) == 0);
    CHECK(LoadLE16(body.data() + 0x48) == 6);
    CHECK(body[0x4A] == 3);
    CHECK(body[0x4B] == 2);
    CHECK(std::memcmp(body.data() + 0x50, network.security_parameter.data(), 0x10) == 0);
    CHECK(LoadLE16(body.data() + 0x60) == 1);
    CHECK(body[0x62] == 0);
    CHECK(body[0x63] == 0);
    CHECK(body[0x66] == 8);
    CHECK(body[0x67] == 8);
    // Node 0 at 0x68, node 7 at 0x68 + 7 * 0x40 = 0x228.
    CHECK(std::memcmp(body.data() + 0x68, network.nodes[0].ipv4.data(), 4) == 0);
    CHECK(std::memcmp(body.data() + 0x6C, network.nodes[0].mac.data(), 6) == 0);
    CHECK(body[0x72] == 0);
    CHECK(body[0x73] == 1);
    CHECK(std::memcmp(body.data() + 0x74, "NODE-0", 7) == 0);
    CHECK(LoadLE16(body.data() + 0x68 + 0x2E) == 100);
    CHECK(body[0x228 + 0x0A] == 7);
    CHECK(std::memcmp(body.data() + 0x228 + 0x0C, "NODE-7", 7) == 0);
    CHECK(LoadLE16(body.data() + 0x26A) == network.advertise_data_size);
    CHECK(std::memcmp(body.data() + 0x26C, network.advertise_data.data(), 0x180) == 0);
    CHECK(LoadLE64(body.data() + 0x478) == network.random_authentication_id);

    LdnNetworkInfo parsed;
    CHECK(ParseNetworkInfo(body.data(), body.size(), &parsed));
    CHECK(NetworkEquals(parsed, network));

    // Exact-length gate.
    CHECK(!ParseNetworkInfo(body.data(), 0x47F, &parsed));
    std::vector<u8> longer = body;
    longer.push_back(0);
    CHECK(!ParseNetworkInfo(longer.data(), longer.size(), &parsed));

    // node_count / node_count_max above the 8 wire slots.
    LdnNetworkInfo over = network;
    over.node_count = 9;
    CHECK(BuildNetworkInfo(over).empty());
    over = network;
    over.node_count = 17;
    CHECK(BuildNetworkInfo(over).empty());
    over = network;
    over.node_count_max = 9;
    CHECK(BuildNetworkInfo(over).empty());
    std::array<u8, kLdnNetworkInfoSize> bad = WireCopy<kLdnNetworkInfoSize>(body);
    bad[0x67] = 9;
    CHECK(!ParseNetworkInfo(bad.data(), bad.size(), &parsed));
    bad[0x67] = 17;
    CHECK(!ParseNetworkInfo(bad.data(), bad.size(), &parsed));
    bad = WireCopy<kLdnNetworkInfoSize>(body);
    bad[0x66] = 9;
    CHECK(!ParseNetworkInfo(bad.data(), bad.size(), &parsed));

    // advertise_data_size above the 0x180 block.
    over = network;
    over.advertise_data_size = kLdnAdvertiseMax + 1;
    CHECK(BuildNetworkInfo(over).empty());
    bad = WireCopy<kLdnNetworkInfoSize>(body);
    StoreLE16(bad.data() + 0x26A, kLdnAdvertiseMax + 1);
    CHECK(!ParseNetworkInfo(bad.data(), bad.size(), &parsed));

    // SSID must be length-bounded and NUL-terminated.
    over = network;
    over.ssid.fill(0xBB);
    CHECK(BuildNetworkInfo(over).empty());
    over = network;
    over.ssid_length = 33;
    CHECK(BuildNetworkInfo(over).empty());
    bad = WireCopy<kLdnNetworkInfoSize>(body);
    std::fill_n(bad.begin() + 0x27, 33, static_cast<u8>(0xBB));
    CHECK(!ParseNetworkInfo(bad.data(), bad.size(), &parsed));
    bad = WireCopy<kLdnNetworkInfoSize>(body);
    bad[0x26] = 33;
    CHECK(!ParseNetworkInfo(bad.data(), bad.size(), &parsed));

    // A node in the table with an unterminated name.
    over = network;
    over.nodes[7].user_name.fill(0xAA);
    CHECK(BuildNetworkInfo(over).empty());
    bad = WireCopy<kLdnNetworkInfoSize>(body);
    std::fill_n(bad.begin() + 0x228 + 0x0C, 33, static_cast<u8>(0xAA));
    CHECK(!ParseNetworkInfo(bad.data(), bad.size(), &parsed));
}

}  // namespace

int main() {
    TestMacForIpv4();
    TestNodeInfo();
    TestNetworkInfo();
    std::printf("ldn_wire_test: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
