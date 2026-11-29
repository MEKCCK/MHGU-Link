// PC-side fake MHGU host for the integration test.
//
// Speaks the Yuzu/suyu v1 room protocol through the gateway's own transport
// (room_transport::Transport), advertises an LDN hall, answers Scan, accepts
// Connect/Disconnect, broadcasts SyncNetwork every ~500 ms, and echoes proxy
// payloads that start with "PING".  This is the counterpart the MHXX guest
// bridge is tested against; it has no game logic.
//
// Build (the gateway headers use C++20 defaulted comparisons, and its objects
// were built with C++20):
//   G=~/Project/MHGU-Relink/xxgu-gateway
//   g++ -std=c++20 -O2 -g -Wall -Wextra -IIncludes
//       -I$G/room-transport/include -I$G/room-client/include
//       -I$G/room-transport/vendor/enet-2662c0de09e36f2a2030ccc2c528a3e4c9e8138a/include
//       -c Tests/mhgu_fake_host.cpp -o /tmp/mhgu_fake_host.o
//   g++ -std=c++20 -O2 -g -o /tmp/mhgu_fake_host /tmp/mhgu_fake_host.o /tmp/ldn_wire.o
//       $G/build/obj/room-transport/src/transport.o
//       $G/build/obj/room-client/src/protocol.o $G/build/obj/room-client/src/session.o
//       $G/build/obj/enet/*.o -lzstd -lpthread
//   (/tmp/ldn_wire.o: g++ -std=c++17 ... -c Sources/azl/ldn_wire.cpp -o /tmp/ldn_wire.o)
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

#include <zstd.h>

#include "azl/ldn_wire.hpp"
#include "room_transport/transport.hpp"

namespace {

using Clock = std::chrono::steady_clock;
using azl::mhgu::LdnNetworkInfo;
using azl::mhgu::LdnNodeInfo;
using room_client::IPv4;

volatile std::sig_atomic_t g_stop = 0;

void OnSignal(int) {
    g_stop = 1;
}

constexpr std::uint64_t kSyncPeriodMs = 500;
constexpr std::size_t kProxyHistoryMax = 64;
constexpr std::size_t kProxyPayloadMax = 65536;
constexpr std::size_t kAdvertiseSize = 200;

struct Config {
    std::uint16_t port = 24972;
    int seconds = 0;
};

void Usage() {
    std::fprintf(stderr, "usage: mhgu_fake_host [-port N] [-seconds N]\n");
}

bool ParseInt(const char* text, long* out) {
    if (text == nullptr || *text == '\0') {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    const long value = std::strtol(text, &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0') {
        return false;
    }
    *out = value;
    return true;
}

bool ParseArgs(int argc, char** argv, Config* out) {
    Config config;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        long value = 0;
        if (arg == "-port") {
            if (i + 1 >= argc || !ParseInt(argv[++i], &value) || value < 1 || value > 65535) {
                Usage();
                return false;
            }
            config.port = static_cast<std::uint16_t>(value);
        } else if (arg == "-seconds") {
            if (i + 1 >= argc || !ParseInt(argv[++i], &value) || value < 0) {
                Usage();
                return false;
            }
            config.seconds = static_cast<int>(value);
        } else {
            Usage();
            return false;
        }
    }
    *out = config;
    return true;
}

std::string IpToString(const IPv4& ip) {
    char buf[20];
    std::snprintf(buf, sizeof buf, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    return buf;
}

bool IsZeroIp(const IPv4& ip) {
    return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0;
}

bool IsZeroMac(const azl::Mac& mac) {
    for (const azl::u8 byte : mac) {
        if (byte != 0) {
            return false;
        }
    }
    return true;
}

// Deterministic 200-byte advertise block; the tag makes it recognisable in a
// packet capture, the rest is a simple pattern.
void FillAdvertise(LdnNetworkInfo* hall) {
    hall->advertise_data_size = static_cast<azl::u16>(kAdvertiseSize);
    for (std::size_t i = 0; i < kAdvertiseSize; ++i) {
        hall->advertise_data[i] = static_cast<azl::u8>((i * 37u + 11u) & 0xFFu);
    }
    const char tag[] = "MHGU-FAKE-HOST";
    std::memcpy(hall->advertise_data.data(), tag, sizeof tag - 1);
}

LdnNetworkInfo MakeHall() {
    LdnNetworkInfo hall;
    hall.id.local_communication_id = 0x0100770008dd8000ULL;
    hall.id.scene_id = 0;
    hall.id.session_high = 0;
    hall.id.session_low = 0;
    hall.bssid = {0x02, 0x55, 0x0a, 0xff, 0x01, 0x01};
    const char ssid[] = "MHGU-HALL";
    hall.ssid_length = static_cast<azl::u8>(sizeof ssid - 1);
    std::memcpy(hall.ssid.data(), ssid, sizeof ssid);
    hall.channel = 11;
    hall.link_level = 3;
    hall.network_type = 2;  // Ldn
    hall.security_mode = 0;
    hall.accept_policy = 0;
    hall.has_action_frame = 0;
    hall.node_count_max = static_cast<azl::u8>(azl::mhgu::kLdnNodeMax);
    hall.node_count = 0;
    hall.random_authentication_id = 0x1122334455667788ULL;
    FillAdvertise(&hall);
    return hall;
}

void SetHostNode(LdnNetworkInfo* hall, const IPv4& self) {
    LdnNodeInfo host;
    host.ipv4 = self;
    host.mac = hall->bssid;
    host.node_id = 1;
    host.is_connected = 1;
    const char name[] = "GU-Host";
    std::memcpy(host.user_name.data(), name, sizeof name);
    host.local_communication_version = 1;
    hall->nodes[0] = host;
    hall->node_count = 1;
}

bool SendLdn(room_transport::Transport& transport, const IPv4& self, room_client::LdnType type,
             bool broadcast, const IPv4& remote, std::vector<std::uint8_t> body) {
    room_client::LdnPacket packet;
    packet.type = type;
    packet.local_ip = self;
    packet.remote_ip = remote;
    packet.broadcast = broadcast;
    packet.data = std::move(body);
    try {
        return transport.send(packet);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "send ldn type=%u failed: %s\n", static_cast<unsigned>(type), error.what());
        return false;
    }
}

void SendNetwork(room_transport::Transport& transport, const IPv4& self, room_client::LdnType type,
                 const LdnNetworkInfo& hall) {
    std::vector<std::uint8_t> body = azl::mhgu::BuildNetworkInfo(hall);
    if (body.empty()) {
        std::fprintf(stderr, "BuildNetworkInfo refused the hall\n");
        return;
    }
    const IPv4 broadcast{255, 255, 255, 255};
    SendLdn(transport, self, type, true, broadcast, std::move(body));
}

bool CompressPayload(const std::uint8_t* data, std::size_t size, std::vector<std::uint8_t>* out) {
    out->resize(ZSTD_compressBound(size));
    const std::size_t written = ZSTD_compress(out->data(), out->size(), data, size, 1);
    if (ZSTD_isError(written)) {
        out->clear();
        return false;
    }
    out->resize(written);
    return true;
}

bool DecompressPayload(const std::vector<std::uint8_t>& frame, std::vector<std::uint8_t>* out) {
    const unsigned long long content = ZSTD_getFrameContentSize(frame.data(), frame.size());
    if (content == ZSTD_CONTENTSIZE_ERROR || content == ZSTD_CONTENTSIZE_UNKNOWN ||
        content > kProxyPayloadMax) {
        return false;
    }
    out->resize(static_cast<std::size_t>(content));
    if (content == 0) {
        return true;
    }
    const std::size_t written = ZSTD_decompress(out->data(), out->size(), frame.data(), frame.size());
    if (ZSTD_isError(written) || written != out->size()) {
        out->clear();
        return false;
    }
    return true;
}

struct ProxyRecord {
    IPv4 from{};
    std::size_t bytes = 0;
    std::uint8_t protocol = 0;
    bool broadcast = false;
};

void HandleProxy(const room_client::ProxyPacket& packet, room_transport::Transport& transport,
                 const IPv4& self, std::deque<ProxyRecord>* history) {
    std::vector<std::uint8_t> payload;
    const bool decoded = DecompressPayload(packet.data, &payload);
    const std::size_t shown = decoded ? payload.size() : packet.data.size();
    std::printf("proxy from=%s bytes=%zu protocol=%u broadcast=%d\n",
                IpToString(packet.local.ip).c_str(), shown,
                static_cast<unsigned>(packet.protocol), packet.broadcast ? 1 : 0);
    std::fflush(stdout);

    if (history->size() == kProxyHistoryMax) {
        history->pop_front();
    }
    history->push_back(
        ProxyRecord{packet.local.ip, shown, static_cast<std::uint8_t>(packet.protocol), packet.broadcast});

    if (!decoded || payload.size() < 4 || std::memcmp(payload.data(), "PING", 4) != 0) {
        return;
    }
    std::vector<std::uint8_t> echo_frame;
    if (!CompressPayload(payload.data(), payload.size(), &echo_frame)) {
        std::fprintf(stderr, "proxy echo compression failed\n");
        return;
    }
    room_client::ProxyPacket echo;
    echo.local.family = room_client::Domain::Inet;
    echo.local.ip = self;
    echo.local.port = packet.remote.port;
    echo.remote.family = room_client::Domain::Inet;
    echo.remote.ip = packet.local.ip;
    echo.remote.port = packet.local.port;
    echo.protocol = packet.protocol;
    echo.broadcast = false;
    echo.data = std::move(echo_frame);
    try {
        transport.send(echo);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "proxy echo send failed: %s\n", error.what());
    }
}

void HandleLdn(const room_client::LdnPacket& packet, room_transport::Transport& transport,
               const IPv4& self, LdnNetworkInfo* hall) {
    switch (packet.type) {
    case room_client::LdnType::Scan:
        std::printf("scan from %s -> ScanResponse\n", IpToString(packet.local_ip).c_str());
        std::fflush(stdout);
        SendNetwork(transport, self, room_client::LdnType::ScanResponse, *hall);
        break;
    case room_client::LdnType::Connect: {
        LdnNodeInfo node;
        if (!azl::mhgu::ParseNodeInfo(packet.data.data(), packet.data.size(), &node)) {
            std::fprintf(stderr, "connect: bad NodeInfo (%zu bytes)\n", packet.data.size());
            break;
        }
        if (hall->node_count >= azl::mhgu::kLdnNodeMax) {
            std::fprintf(stderr, "connect: node table full\n");
            break;
        }
        node.node_id = static_cast<std::int8_t>(hall->node_count + 1);
        node.is_connected = 1;
        hall->nodes[hall->node_count] = node;
        ++hall->node_count;
        std::printf("connect from=%s node=%d count=%u\n", IpToString(node.ipv4).c_str(),
                    static_cast<int>(node.node_id), static_cast<unsigned>(hall->node_count));
        std::fflush(stdout);
        SendNetwork(transport, self, room_client::LdnType::SyncNetwork, *hall);
        break;
    }
    case room_client::LdnType::Disconnect: {
        LdnNodeInfo node;
        const bool parsed = azl::mhgu::ParseNodeInfo(packet.data.data(), packet.data.size(), &node);
        std::size_t index = hall->node_count;
        for (std::size_t i = 1; i < hall->node_count && parsed; ++i) {
            const LdnNodeInfo& candidate = hall->nodes[i];
            const bool same_ip = !IsZeroIp(node.ipv4) && candidate.ipv4 == node.ipv4;
            const bool same_mac = !IsZeroMac(node.mac) && candidate.mac == node.mac;
            if (same_ip || same_mac || candidate.node_id == node.node_id) {
                index = i;
                break;
            }
        }
        if (index >= hall->node_count) {
            std::fprintf(stderr, "disconnect: no matching node\n");
            break;
        }
        for (std::size_t i = index + 1; i < hall->node_count; ++i) {
            hall->nodes[i - 1] = hall->nodes[i];
        }
        --hall->node_count;
        hall->nodes[hall->node_count] = LdnNodeInfo{};
        std::printf("disconnect from=%s count=%u\n", IpToString(packet.local_ip).c_str(),
                    static_cast<unsigned>(hall->node_count));
        std::fflush(stdout);
        SendNetwork(transport, self, room_client::LdnType::SyncNetwork, *hall);
        break;
    }
    case room_client::LdnType::DestroyNetwork:
        std::printf("destroy network from %s (hall kept)\n", IpToString(packet.local_ip).c_str());
        std::fflush(stdout);
        break;
    case room_client::LdnType::SyncNetwork:
    case room_client::LdnType::ScanResponse:
        break;
    }
}

void HandleMessage(const room_client::Message& message, room_transport::Transport& transport,
                   const IPv4& self, LdnNetworkInfo* hall, std::deque<ProxyRecord>* history) {
    if (const auto* ldn = std::get_if<room_client::LdnPacket>(&message)) {
        HandleLdn(*ldn, transport, self, hall);
    } else if (const auto* proxy = std::get_if<room_client::ProxyPacket>(&message)) {
        HandleProxy(*proxy, transport, self, history);
    } else if (const auto* room = std::get_if<room_client::RoomInformation>(&message)) {
        std::printf("room \"%s\" members=%zu\n", room->name.c_str(), room->members.size());
        std::fflush(stdout);
    } else if (const auto* error = std::get_if<room_client::ServerError>(&message)) {
        std::fprintf(stderr, "server error id=%u\n", static_cast<unsigned>(error->id));
    }
}

}  // namespace

int main(int argc, char** argv) {
    Config config;
    if (!ParseArgs(argc, argv, &config)) {
        return 2;
    }
    std::signal(SIGINT, OnSignal);
    std::signal(SIGTERM, OnSignal);

    room_transport::Options options;
    options.port = config.port;
    options.connect_timeout_ms = 3000;
    options.session.join_timeout_ms = 5000;
    options.session.leave_timeout_ms = 1000;

    try {
        room_transport::Transport transport(options);
        room_client::JoinRequest request;
        request.nickname = "GU-Host";
        request.version = room_client::network_version;
        request.password.clear();
        transport.start(request);

        LdnNetworkInfo hall = MakeHall();
        std::deque<ProxyRecord> proxy_history;
        IPv4 self{};
        bool joined = false;
        bool failed = false;
        const Clock::time_point started = Clock::now();
        const Clock::time_point deadline =
            config.seconds > 0 ? started + std::chrono::seconds(config.seconds) : Clock::time_point::max();
        Clock::time_point next_sync = started;

        while (!g_stop && Clock::now() < deadline) {
            transport.poll(5);
            const room_transport::Snapshot snapshot = transport.snapshot();
            if (snapshot.state == room_transport::State::Failed) {
                std::fprintf(stderr, "transport failed: %s\n", snapshot.failure.c_str());
                failed = true;
                break;
            }
            if (!joined && snapshot.state == room_transport::State::Joined && snapshot.assigned_ip) {
                self = *snapshot.assigned_ip;
                SetHostNode(&hall, self);
                joined = true;
                std::printf("joined as %s\n", IpToString(self).c_str());
                std::fflush(stdout);
                next_sync = Clock::now();
            }
            while (auto message = transport.pop()) {
                HandleMessage(*message, transport, self, &hall, &proxy_history);
            }
            if (!joined) {
                if (Clock::now() - started > std::chrono::seconds(6)) {
                    std::fprintf(stderr, "join timed out\n");
                    failed = true;
                    break;
                }
            } else {
                const Clock::time_point now = Clock::now();
                if (now >= next_sync) {
                    SendNetwork(transport, self, room_client::LdnType::SyncNetwork, hall);
                    next_sync = now + std::chrono::milliseconds(kSyncPeriodMs);
                }
            }
        }

        transport.stop();
        if (failed) {
            return 1;
        }
        if (!joined) {
            std::fprintf(stderr, "did not join\n");
            return 1;
        }
        std::printf("stopped\n");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
