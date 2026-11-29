// PC-side fake GU guest for the MHGU room host test.
//
// Joins a v1 room, scans for the MHXX hall (ScanResponse), connects (LDN
// Connect), and sends/echoes Proxy payloads so the host bridge can be checked
// end to end.
#include <zstd.h>

#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <deque>
#include <string>
#include <thread>
#include <vector>

#include "azl/ldn_wire.hpp"
#include "room_transport/transport.hpp"

using namespace room_client;

namespace {

constexpr std::uint16_t kProxyPort = 12345;
constexpr std::uint16_t kProxyPayloadMax = 60000;

IPv4 AnyIp() { return IPv4{0, 0, 0, 0}; }

bool Compress(const std::vector<std::uint8_t>& plain, std::vector<std::uint8_t>* out) {
    out->assign(ZSTD_compressBound(plain.size()), 0);
    const std::size_t written = ZSTD_compress(out->data(), out->size(), plain.data(), plain.size(), 1);
    if (ZSTD_isError(written)) return false;
    out->resize(written);
    return true;
}

bool Decompress(const std::vector<std::uint8_t>& frame, std::vector<std::uint8_t>* out) {
    const unsigned long long size = ZSTD_getFrameContentSize(frame.data(), frame.size());
    if (size == ZSTD_CONTENTSIZE_ERROR || size == ZSTD_CONTENTSIZE_UNKNOWN ||
        size > kProxyPayloadMax) {
        return false;
    }
    out->assign(static_cast<std::size_t>(size), 0);
    const std::size_t got = ZSTD_decompress(out->data(), out->size(), frame.data(), frame.size());
    if (ZSTD_isError(got) || got != size) return false;
    return true;
}

std::string IpText(const IPv4& ip) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    return buf;
}

struct Guest {
    room_transport::Transport* transport = nullptr;
    IPv4 self{};
    std::string nickname = "GU-Guest";
    bool hall_seen = false;
    bool connect_sent = false;
    bool connected = false;
    std::size_t node_count = 0;
    IPv4 host{};
    std::chrono::steady_clock::time_point next_scan;
    std::chrono::steady_clock::time_point next_ping;

    void SendScan() {
        LdnPacket p;
        p.type = LdnType::Scan;
        p.local_ip = self;
        p.remote_ip = AnyIp();
        p.broadcast = true;
        transport->send(p);
        std::printf("scan -> room\n");
        std::fflush(stdout);
    }

    void SendConnect() {
        azl::mhgu::LdnNodeInfo node;
        node.ipv4 = self;
        node.mac = azl::mhgu::MacForIpv4(self);
        node.node_id = 0;
        node.is_connected = 1;
        std::snprintf(reinterpret_cast<char*>(node.user_name.data()), node.user_name.size(), "%s",
                      nickname.c_str());
        node.local_communication_version = 4;
        const auto body = azl::mhgu::BuildNodeInfo(node);
        if (body.empty()) {
            std::printf("connect: body refused\n");
            return;
        }
        LdnPacket p;
        p.type = LdnType::Connect;
        p.local_ip = self;
        p.remote_ip = host;
        p.broadcast = false;
        p.data = body;
        transport->send(p);
        connect_sent = true;
        std::printf("connect -> %s\n", IpText(host).c_str());
        std::fflush(stdout);
    }

    void SendPing() {
        std::vector<std::uint8_t> frame;
        const std::vector<std::uint8_t> payload = {'P', 'I', 'N', 'G'};
        if (!Compress(payload, &frame)) return;
        ProxyPacket p;
        p.local.family = Domain::Inet;
        p.local.ip = self;
        p.local.port = kProxyPort;
        p.remote.family = Domain::Inet;
        p.remote.ip = host;
        p.remote.port = kProxyPort;
        p.protocol = SocketProtocol::Udp;
        p.broadcast = false;
        p.data = frame;
        transport->send(p);
        std::printf("proxy PING -> %s\n", IpText(host).c_str());
        std::fflush(stdout);
    }

    void OnLdn(const LdnPacket& packet) {
        if (packet.type == LdnType::ScanResponse) {
            azl::mhgu::LdnNetworkInfo hall;
            if (azl::mhgu::ParseNetworkInfo(packet.data.data(), packet.data.size(), &hall)) {
                if (!hall_seen) {
                    std::printf("ScanResponse: ssid=%.*s nodes=%u adv=%u from %s\n",
                                static_cast<int>(hall.ssid_length),
                                reinterpret_cast<const char*>(hall.ssid.data()), hall.node_count,
                                hall.advertise_data_size, IpText(packet.local_ip).c_str());
                    std::fflush(stdout);
                }
                hall_seen = true;
                host = packet.local_ip;
                if (!connect_sent) SendConnect();
            }
            return;
        }
        if (packet.type == LdnType::SyncNetwork) {
            azl::mhgu::LdnNetworkInfo hall;
            if (azl::mhgu::ParseNetworkInfo(packet.data.data(), packet.data.size(), &hall)) {
                if (hall.node_count != node_count) {
                    std::printf("SyncNetwork: nodes=%u\n", hall.node_count);
                    std::fflush(stdout);
                }
                node_count = hall.node_count;
                host = packet.local_ip;
                if (hall.node_count >= 2 && !connected) {
                    connected = true;
                    SendPing();
                }
            }
            return;
        }
        if (packet.type == LdnType::Disconnect) {
            std::printf("Disconnect from %s\n", IpText(packet.local_ip).c_str());
            std::fflush(stdout);
            return;
        }
        if (packet.type == LdnType::DestroyNetwork) {
            std::printf("DestroyNetwork\n");
            std::fflush(stdout);
        }
    }

    void OnProxy(const ProxyPacket& packet) {
        std::vector<std::uint8_t> payload;
        if (!Decompress(packet.data, &payload)) {
            std::printf("proxy from %s: undecodable (%zu bytes)\n", IpText(packet.local.ip).c_str(),
                        packet.data.size());
            std::fflush(stdout);
            return;
        }
        std::printf("proxy from %s: %.*s\n", IpText(packet.local.ip).c_str(),
                    static_cast<int>(payload.size()), reinterpret_cast<const char*>(payload.data()));
        std::fflush(stdout);
        if (payload.empty()) return;
        std::vector<std::uint8_t> frame;
        if (!Compress(payload, &frame)) return;
        ProxyPacket echo;
        echo.local.family = Domain::Inet;
        echo.local.ip = self;
        echo.local.port = kProxyPort;
        echo.remote.family = Domain::Inet;
        echo.remote.ip = packet.local.ip;
        echo.remote.port = kProxyPort;
        echo.protocol = packet.protocol;
        echo.broadcast = false;
        echo.data = frame;
        transport->send(echo);
        std::printf("echo %.*s -> %s\n", static_cast<int>(payload.size()),
                    reinterpret_cast<const char*>(payload.data()), IpText(packet.local.ip).c_str());
        std::fflush(stdout);
    }
};

}  // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    int port = 24974;
    int seconds = 30;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (std::strcmp(argv[i], "-port") == 0) port = std::atoi(argv[i + 1]);
        if (std::strcmp(argv[i], "-seconds") == 0) seconds = std::atoi(argv[i + 1]);
    }

    room_transport::Options o;
    o.address = "127.0.0.1";
    o.port = static_cast<std::uint16_t>(port);
    o.allow_remote = true;
    room_transport::Transport t(o);

    JoinRequest jr;
    jr.nickname = "GU-Guest";
    jr.version = network_version;
    t.start(jr);

    std::optional<IPv4> self;
    for (int i = 0; i < 1200; ++i) {
        t.poll(5);
        auto s = t.snapshot();
        if (s.state == room_transport::State::Joined && s.assigned_ip) {
            self = s.assigned_ip;
            break;
        }
        if (s.state == room_transport::State::Failed) {
            std::printf("join failed: %s\n", s.failure.c_str());
            return 1;
        }
    }
    if (!self) {
        std::printf("join timed out\n");
        return 2;
    }
    std::printf("joined as %s\n", IpText(*self).c_str());
    std::fflush(stdout);

    Guest guest;
    guest.transport = &t;
    guest.self = *self;
    guest.next_scan = std::chrono::steady_clock::now();
    guest.next_ping = std::chrono::steady_clock::now();

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (std::chrono::steady_clock::now() < deadline) {
        t.poll(5);
        while (auto message = t.pop()) {
            if (const auto* ldn = std::get_if<LdnPacket>(&*message)) {
                guest.OnLdn(*ldn);
            } else if (const auto* proxy = std::get_if<ProxyPacket>(&*message)) {
                guest.OnProxy(*proxy);
            }
        }
        const auto now = std::chrono::steady_clock::now();
        if (!guest.hall_seen && now >= guest.next_scan) {
            guest.SendScan();
            guest.next_scan = now + std::chrono::seconds(1);
        }
        if (guest.connected && now >= guest.next_ping) {
            // Keep a PING in flight until the host echoes one.
            guest.SendPing();
            guest.next_ping = now + std::chrono::seconds(2);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    t.leave();
    for (int i = 0; i < 100; ++i) t.poll(5);
    return 0;
}
