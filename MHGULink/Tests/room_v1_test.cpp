// room_v1_test: the Yuzu/suyu v1 client against the real mhgu-roomsrv.
//
// The test starts the local room server, joins as MHGU-Test, waits for the assigned fake IP
// and the room's member list, then sends an LDN Scan, an LDN Connect (hand-built 0x40 NodeInfo)
// and one proxy packet with a small Zstandard frame.  Any failure, or a lost session, fails.
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <atomic>
#include <chrono>
#include <string>
#include <thread>

#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "azl/room_v1.hpp"

using namespace azl;
using namespace azl::mhgu;

static int g_failures = 0;
#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

namespace {

constexpr u16 kPort = 24972;

class RoomServer {
public:
    explicit RoomServer(const std::string& path) {
        pid_ = fork();
        if (pid_ == 0) {
            const int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, 1);
                dup2(devnull, 2);
            }
            execl(path.c_str(), "mhgu-roomsrv", "-port", "24972", "-name", "MHGU", "-password", "",
                  static_cast<char*>(nullptr));
            _exit(127);
        }
    }
    ~RoomServer() {
        if (pid_ <= 0) {
            return;
        }
        kill(pid_, SIGTERM);
        int status = 0;
        for (int i = 0; i < 100; ++i) {
            if (waitpid(pid_, &status, WNOHANG) == pid_) {
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        kill(pid_, SIGKILL);
        waitpid(pid_, &status, 0);
    }
    RoomServer(const RoomServer&) = delete;
    RoomServer& operator=(const RoomServer&) = delete;

private:
    pid_t pid_ = -1;
};

// One standard Zstandard frame: magic, single-segment header with a 2-byte content size, one
// raw last block and its payload.
const unsigned char kZstdFrame[] = {0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x02,
                                    0x11, 0x00, 0x00, 'h',  'i'};

std::string ServerPath() {
    const char* home = std::getenv("HOME");
    return std::string(home != nullptr ? home : "") +
           "/Project/MHGU-Relink/target/release/mhgu-roomsrv";
}

bool AllBytes(const std::array<u8, 4>& ip, u8 value) {
    for (const u8 b : ip) {
        if (b != value) {
            return false;
        }
    }
    return true;
}

}  // namespace

int main() {
    const std::string server_path = ServerPath();
    if (access(server_path.c_str(), X_OK) != 0) {
        std::printf("SKIP: mhgu-roomsrv not found at %s\n", server_path.c_str());
        return 2;
    }

    RoomServer server(server_path);
    std::this_thread::sleep_for(std::chrono::milliseconds(400));

    RoomV1Client client;
    std::atomic<int> ticks{0};
    std::atomic<int> state_changes{0};
    client.SetTickCallback([&ticks](u64) { ticks.fetch_add(1, std::memory_order_relaxed); });
    client.SetStateCallback([&state_changes](RoomV1Client::State, RoomV1Client::Error) {
        state_changes.fetch_add(1, std::memory_order_relaxed);
    });

    RoomV1Client::Config config;
    config.host = "127.0.0.1";
    config.port = kPort;
    config.nickname = "MHGU-Test";
    config.password = "";
    config.game_name = "Monster Hunter XX";
    config.game_id = 0x00040000001B5000ull;

    CHECK(client.Start(config));
    for (int i = 0; i < 1200 && !client.joined() && client.state() != RoomV1Client::State::Failed; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (!client.joined()) {
        std::printf("NOT JOINED: state=%s error=%s\n", RoomV1Client::StateName(client.state()),
                    RoomV1Client::ErrorName(client.error()));
        client.Stop();
        return 1;
    }
    CHECK(client.state() == RoomV1Client::State::Joined);
    CHECK(client.error() == RoomV1Client::Error::None);

    const std::array<u8, 4> fake_ip = client.fake_ip();
    CHECK(!AllBytes(fake_ip, 0xFF));
    CHECK(!AllBytes(fake_ip, 0x00));
    const Mac mac = client.mac();
    CHECK(mac == MacForIpv4(fake_ip));

    const RoomInfo info = client.room_info();
    std::printf("joined \"%s\" as %s, fake ip %u.%u.%u.%u, %zu member(s)\n", info.name.c_str(),
                config.nickname.c_str(), fake_ip[0], fake_ip[1], fake_ip[2], fake_ip[3],
                info.members.size());
    CHECK(info.name == "MHGU");
    CHECK(info.member_slots >= 1);
    bool self = false;
    for (const RoomMember& member : info.members) {
        if (member.nickname == config.nickname) {
            self = true;
            CHECK(member.fake_ip == fake_ip);
        }
    }
    CHECK(self);
    CHECK(state_changes.load() >= 2);  // Connecting, Joining, Joined

    // A 0x40 NodeInfo built by hand (the room relays it; MHGU's host parses it).
    LdnNodeInfo node;
    node.ipv4 = fake_ip;
    node.mac = mac;
    node.node_id = 1;
    node.is_connected = 1;
    const char* node_name = "MHGU-Test";
    std::memcpy(node.user_name.data(), node_name, std::strlen(node_name));
    node.local_communication_version = 1;

    client.SendScan();
    client.SendConnect(node);

    ProxyPacket proxy;
    proxy.local_ip = fake_ip;
    proxy.local_port = 12345;
    proxy.remote_domain = 1;
    proxy.remote_ip = {10, 255, 255, 255};
    proxy.remote_port = 12346;
    proxy.protocol = 4;  // UDP
    proxy.broadcast = true;
    proxy.data.assign(kZstdFrame, kZstdFrame + sizeof(kZstdFrame));
    client.SendProxy(proxy);

    client.SendGameInfo(config.game_name, config.game_id);

    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    CHECK(client.state() == RoomV1Client::State::Joined);
    CHECK(client.error() == RoomV1Client::Error::None);
    CHECK(ticks.load() > 0);

    CHECK(client.StopWithin(2000));
    CHECK(client.state() == RoomV1Client::State::Idle);
    CHECK(client.mac() == MacForIpv4(fake_ip));

    if (g_failures == 0) {
        std::printf("PASS room_v1_test (ticks=%d)\n", ticks.load());
        return 0;
    }
    std::printf("FAILED: %d check(s)\n", g_failures);
    return 1;
}
