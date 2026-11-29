// PC end-to-end: a real UdsEngine (MHXX guest) through MhguRoomClient / MhguBridge
// to mhgu-roomsrv and a fake GU host.  Scope: MHXX <-> MHGU only.
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include "azl/ldn_wire.hpp"
#include "azl/mhgu_room.hpp"
#include "azl/uds_engine.hpp"
#include "azl/uds_frames.hpp"
#include "azl/uds_guest.hpp"

using namespace azl;

namespace {

class FakeKernel : public KernelOps {
public:
    u32 CreateEvent() override {
        std::lock_guard<std::mutex> l(m_);
        const u32 id = next_++;
        events_[id] = false;
        return id;
    }
    u32 DuplicateForGame(u32 h) override { return h; }
    void SignalEvent(u32 h) override {
        std::lock_guard<std::mutex> l(m_);
        if (events_.count(h)) events_[h] = true;
        cv_.notify_all();
    }
    void ClearEvent(u32 h) override {
        std::lock_guard<std::mutex> l(m_);
        if (events_.count(h)) events_[h] = false;
    }
    bool WaitEvent(u32 h, s64 timeout_ns) override {
        std::unique_lock<std::mutex> l(m_);
        const bool ok = cv_.wait_for(l, std::chrono::nanoseconds(timeout_ns),
                                     [&] { return !events_.count(h) || events_[h]; });
        if (ok && events_.count(h)) {
            events_[h] = false;
            return true;
        }
        return false;
    }
    void CloseEvent(u32 h) override {
        std::lock_guard<std::mutex> l(m_);
        events_.erase(h);
        cv_.notify_all();
    }
    void SleepNs(s64) override {}

private:
    std::mutex m_;
    std::condition_variable cv_;
    std::map<u32, bool> events_;
    u32 next_ = 1;
};

template <typename F>
bool WaitFor(F&& f, int ms) {
    const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (std::chrono::steady_clock::now() < until) {
        if (f()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return f();
}

}  // namespace

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    FakeKernel kernel;
    MhguRoomClient room;

    std::mutex mu;
    std::optional<WifiPacket> beacon;
    std::optional<WifiPacket> last_data;
    std::unique_ptr<UdsEngine> engine;

    room.SetWifiCallback([&](const WifiPacket& packet) {
        if (packet.type == WifiPacket::Type::Beacon) {
            std::lock_guard<std::mutex> l(mu);
            beacon = packet;
        }
        if (packet.type == WifiPacket::Type::Data) {
            std::lock_guard<std::mutex> l(mu);
            last_data = packet;
        }
        if (engine) engine->OnWifiPacket(packet);
    });

    UdsEngine::Transport transport;
    transport.send = [&](WifiPacket& packet) {
        if (room.joined()) packet.transmitter_address = room.mac();
        room.SendWifiPacket(packet);
    };
    transport.get_mac = [&]() { return room.joined() ? room.mac() : Mac{}; };
    engine.reset(new UdsEngine(&kernel, transport));

    NodeInfo node;
    node.friend_code_seed = 0x2222;
    node.username[0] = '3';
    node.username[1] = 'D';
    node.username[2] = 'S';
    node.network_node_id = 0;
    u32 event = 0;
    if (engine->Initialize(node, 0x14000, 0x400, &event) != 0) {
        std::printf("Initialize failed\n");
        return 1;
    }

    RoomLinkConfig config;
    config.kind = RoomLinkConfig::Kind::MhguV1;
    config.host = "127.0.0.1";
    config.port = 24973;
    config.nickname = "3DS-Guest";
    config.game_name = "Monster Hunter XX";
    config.game_id = 0x00040000001B8100ULL;
    if (!room.Start(config)) {
        std::printf("room Start failed\n");
        return 2;
    }
    if (!WaitFor([&] { return room.joined(); }, 5000)) {
        std::printf("room not joined\n");
        return 3;
    }
    std::printf("room joined, mac=%02x:%02x:%02x:%02x:%02x:%02x\n", room.mac()[0],
                room.mac()[1], room.mac()[2], room.mac()[3], room.mac()[4], room.mac()[5]);

    if (!WaitFor([&] { std::lock_guard<std::mutex> l(mu); return beacon.has_value(); }, 5000)) {
        std::printf("no beacon from the bridge\n");
        return 4;
    }
    WifiPacket b;
    {
        std::lock_guard<std::mutex> l(mu);
        b = *beacon;
    }
    DecodedBeacon decoded;
    if (!DecodeBeaconFrame(b.data, b.transmitter_address, &decoded)) {
        std::printf("beacon decode failed (%zu bytes)\n", b.data.size());
        return 5;
    }
    std::printf("beacon: wlan=%08x nodes=%zu appdata=%zu\n", decoded.network.wlan_comm_id(),
                decoded.nodes.size(), decoded.application_data.size());

    const std::vector<u8> before = b.data;
    std::printf("connecting...\n");
    if (engine->ConnectToNetwork(reinterpret_cast<u8*>(&decoded.network),
                                 sizeof(NetworkInfo), 1) != 0) {
        std::printf("ConnectToNetwork failed\n");
        return 6;
    }
    const ConnectionStatus status = engine->GetConnectionStatus();
    std::printf("connected: status=%u node=%u nodes=%u\n", status.status, status.network_node_id,
                status.total_nodes);
    if (status.status != static_cast<u32>(NetworkStatus::ConnectedAsClient)) {
        std::printf("not a client\n");
        return 7;
    }

    u32 bind_event = 0;
    if (engine->Bind(2, 0x5F4, 1, kBroadcastNetworkNodeId, &bind_event) != 0) {
        std::printf("Bind failed\n");
        return 8;
    }
    const u8 ping[] = "PING";
    if (engine->SendTo(1, 1, sizeof(ping), 0, ping, sizeof(ping)) != 0) {
        std::printf("SendTo failed\n");
        return 9;
    }

    std::vector<u8> out(0x5C8);
    u32 size = 0;
    u16 src = 0;
    const bool got = WaitFor(
        [&] {
            size = 0;
            return engine->PullPacket(2, 0x5C6, out.data(), static_cast<u32>(out.size()), &size,
                                      &src) == 0 &&
                   size != 0;
        },
        5000);
    if (!got) {
        std::printf("no echoed packet\n");
        return 10;
    }
    std::printf("echoed %u bytes from node %u: %.*s\n", size, src, static_cast<int>(size),
                reinterpret_cast<const char*>(out.data()));
    if (size != sizeof(ping) || std::memcmp(out.data(), ping, sizeof(ping)) != 0) {
        std::printf("echo payload mismatch\n");
        return 11;
    }
    (void)before;

    engine->Shutdown();
    room.Stop();
    std::printf("mhgu_bridge_test PASS\n");
    return 0;
}
