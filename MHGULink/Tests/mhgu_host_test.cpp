// PC end-to-end, host role: a real UdsEngine creates the MHXX hall, the bridge
// turns it into an LDN hall, injects a GU guest into the engine, and carries
// PING / PONG over Proxy packets.  MHXX <-> MHGU only.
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
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return f();
}

std::string PullText(UdsEngine* engine, u32 bind_id, u16* src) {
    std::vector<u8> out(0x5C8);
    u32 size = 0;
    if (engine->PullPacket(bind_id, 0x5C6, out.data(), static_cast<u32>(out.size()), &size, src) !=
        0) {
        return {};
    }
    if (size == 0) return {};
    return std::string(reinterpret_cast<const char*>(out.data()), size);
}

}  // namespace

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    FakeKernel kernel;
    MhguRoomClient room;
    std::unique_ptr<UdsEngine> engine;

    room.SetWifiCallback([&](const WifiPacket& packet) {
        if (engine) engine->OnWifiPacket(packet);
    });

    RoomLinkConfig config;
    config.kind = RoomLinkConfig::Kind::MhguV1;
    config.host = "127.0.0.1";
    config.port = 24974;
    config.nickname = "3DS-Host";
    config.game_name = "Monster Hunter XX";
    config.game_id = 0x00040000001B8100ULL;
    if (!room.Start(config)) {
        std::printf("room Start failed\n");
        return 1;
    }
    if (!WaitFor([&] { return room.joined(); }, 5000)) {
        std::printf("room not joined\n");
        return 2;
    }
    std::printf("room joined, mac=%02x:%02x:%02x:%02x:%02x:%02x\n", room.mac()[0], room.mac()[1],
                room.mac()[2], room.mac()[3], room.mac()[4], room.mac()[5]);

    UdsEngine::Transport transport;
    transport.send = [&](WifiPacket& packet) {
        if (room.joined()) packet.transmitter_address = room.mac();
        room.SendWifiPacket(packet);
    };
    transport.get_mac = [&]() { return room.joined() ? room.mac() : Mac{}; };
    engine.reset(new UdsEngine(&kernel, transport));

    NodeInfo node;
    node.friend_code_seed = 0x1111;
    node.username[0] = 'H';
    node.username[1] = 'o';
    node.username[2] = 's';
    node.username[3] = 't';
    u32 event = 0;
    if (engine->Initialize(node, 0x14000, 0x400, &event) != 0) {
        std::printf("Initialize failed\n");
        return 3;
    }

    NetworkInfo ni{};
    ni.channel = 11;
    ni.initialized = 1;
    std::memcpy(ni.oui_value, kNintendoOui, sizeof(kNintendoOui));
    ni.oui_type = 21;
    StoreBE32(ni.wlan_comm_id_be, 0x00197110);
    ni.id = 0;
    StoreBE16(ni.attributes_be, 0x8000);
    StoreBE32(ni.network_id_be, 0x12345678);
    ni.max_nodes = 4;
    ni.total_nodes = 1;
    ni.application_data_size = 200;
    StoreLE32(ni.application_data + 8, 1);
    StoreLE32(ni.application_data + 0x1C, 1);
    StoreLE32(ni.application_data + 0x20, 1);
    std::memcpy(ni.application_data + 52, "MHXX Hall", 9);
    if (engine->BeginHostingNetwork(reinterpret_cast<const u8*>(&ni), sizeof(ni)) != 0) {
        std::printf("BeginHostingNetwork failed\n");
        return 4;
    }

    // Drive the engine: it beacons the hall, the bridge turns that into LDN.
    u16 guest_id = 0;
    const bool injected = WaitFor(
        [&] {
            engine->Tick(platform::NowMs());
            const ConnectionStatus status = engine->GetConnectionStatus();
            if (status.total_nodes >= 2) {
                for (u16 id = 2; id <= 16 && guest_id == 0; ++id) {
                    if (status.node_bitmask & (1u << (id - 1))) guest_id = id;
                }
            }
            return guest_id != 0;
        },
        15000);
    if (!injected) {
        std::printf("guest was not injected into the MHXX host\n");
        return 5;
    }
    std::printf("guest injected as UDS node %u\n", guest_id);

    u32 bind_event = 0;
    if (engine->Bind(2, 0x5F4, 1, kBroadcastNetworkNodeId, &bind_event) != 0) {
        std::printf("Bind failed\n");
        return 6;
    }

    u16 src = 0;
    bool ping_seen = false;
    WaitFor(
        [&] {
            engine->Tick(platform::NowMs());
            const std::string text = PullText(engine.get(), 2, &src);
            if (text == "PING") {
                ping_seen = true;
                return true;
            }
            return false;
        },
        15000);
    if (!ping_seen) {
        std::printf("guest PING did not reach the MHXX host\n");
        return 7;
    }
    std::printf("host received PING from node %u\n", src);
    if (src != guest_id) {
        std::printf("wrong source node\n");
        return 8;
    }

    bool pong_seen = false;
    const u8 pong[] = "PONG";
    engine->SendTo(guest_id, 1, 4, 0, pong, 4);
    auto last_send = std::chrono::steady_clock::now();
    const auto pong_until = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (std::chrono::steady_clock::now() < pong_until && !pong_seen) {
        engine->Tick(platform::NowMs());
        const std::string text = PullText(engine.get(), 2, &src);
        if (text == "PONG") {
            pong_seen = true;
        } else if (!text.empty()) {
            std::printf("pulled '%s'\n", text.c_str());
        }
        if (std::chrono::steady_clock::now() - last_send > std::chrono::seconds(1)) {
            engine->SendTo(guest_id, 1, 4, 0, pong, 4);
            last_send = std::chrono::steady_clock::now();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    if (!pong_seen) {
        std::printf("guest PONG did not come back\n");
        return 9;
    }
    std::printf("host received PONG from node %u\n", src);

    engine->Shutdown();
    room.Stop();
    std::printf("mhgu_host_test PASS\n");
    return 0;
}
