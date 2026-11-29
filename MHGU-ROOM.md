# MHGU room mode (3DS-Link fork)

A second room backend beside the Azahar/Citra room. **Scope: Monster Hunter XX <-> Monster Hunter
Generations Ultimate only.** The game's UDS traffic is translated to the LDN / socket-proxy shapes MHGU
speaks; no other title has that translation, and the plugin refuses the mode for every other title.

The existing Azahar room (`azl::RoomClient`, Citra v4) is unchanged and remains the default
(`room_kind=azahar`).

## Status

Both roles are implemented and pass PC end-to-end tests.

**Guest** (a real MHXX console joins a GU hall):

```
UdsEngine (MHXX guest) -> MhguRoomClient -> MhguBridge -> mhgu-roomsrv <- fake GU host
```

Covers v1 join, LDN Scan/ScanResponse, MHXX beacon synthesis, Authentication / AssociationResponse /
EAPoL-Logoff, ConnectedAsClient, and a Proxy round trip (`PING` echoed by the fake host).

**Host** (the console creates the MHXX hall, GU players join):

```
UdsEngine (MHXX host) -> MhguRoomClient -> MhguBridge -> mhgu-roomsrv <- fake GU guest
```

Covers the MHXX beacon -> LDN hall (ScanResponse / SyncNetwork), GU Connect -> injected
Authentication SEQ1 / EAPoL-Start, the guest's node id from the host's EAPoL-Logoff, PING from the guest
to the game, and PONG from the game back to the guest. MHXX's 4-player hall is the limit (host + 3);
the LDN room carries 8 nodes.

## Components

| File | Purpose |
|---|---|
| `Includes/azl/ldn_wire.hpp` + `Sources/azl/ldn_wire.cpp` | LDN bodies (0x40 NodeInfo, 0x480 NetworkInfo), 8 nodes |
| `Includes/azl/zstd_frame.hpp` + `Sources/azl/zstd_frame.cpp` | Zstd frame: raw-block encoder, bounded decoder |
| `Includes/azl/room_v1.hpp` + `Sources/azl/room_v1.cpp` | Yuzu/suyu v1 ENet client |
| `Includes/azl/uds_guest.hpp` + `Sources/azl/uds_guest.cpp` | LDN hall -> MHXX UDS host frames |
| `Includes/azl/mhgu_bridge.hpp` + `Sources/azl/mhgu_bridge.cpp` | guest state machine (UDS <-> LDN/proxy) |
| `Includes/azl/room_link.hpp` | backend-neutral `IRoomClient` |
| `Includes/azl/mhgu_room.hpp` + `Sources/azl/mhgu_room.cpp` | `MhguRoomClient`, MHXX title gate |
| `ConfigApp/source/pages_config.cpp` | *MHGU room (Monster Hunter XX only)* switch |

Protocol references: `xxgu-gateway/PROTOCOL.md`, `citra-control/src/ldn_ctrl.cpp`,
`citra-control/src/uds_frames.cpp`, `citra-gateway/src/control.cpp`, `citra-gateway/src/main.cpp`
(`--uds-profile mhxx`).

## Build (3DS)

Requires devkitPro with the 3DS portlibs that provide `<zstd.h>` (`-lzstd`):

```bash
pacman -S 3ds-zstd      # devkitPro pacman (3ds portlibs)
cd MHGULink
make -j8                # MHGULink.3gx
```

The plugin links `-lzstd` (`Makefile` `LIBS`). Only `Sources/azl/*.cpp` are added; the Makefile picks
them up automatically.

## PC tests

Run from `MHGULink/` with g++ (see `Tests/run.sh` for the full suite):

```bash
g++ -std=c++17 -O1 -IIncludes -pthread Tests/ldn_wire_test.cpp Sources/azl/ldn_wire.cpp -o /tmp/ldn_wire_test
g++ -std=c++17 -O1 -IIncludes -pthread Tests/zstd_frame_test.cpp Sources/azl/zstd_frame.cpp -lzstd -o /tmp/zstd_frame_test
g++ -std=c++17 -O1 -IIncludes -pthread Tests/room_v1_test.cpp Sources/azl/room_v1.cpp Sources/azl/ldn_wire.cpp Sources/azl/platform.cpp /tmp/enet_*.o -lzstd -o /tmp/room_v1_test
g++ -std=c++17 -O1 -IIncludes -pthread Tests/uds_guest_test.cpp Sources/azl/uds_guest.cpp Sources/azl/uds_frames.cpp Sources/azl/crypto.cpp Sources/azl/ldn_wire.cpp -o /tmp/uds_guest_test
```

End-to-end guest (`Tests/mhgu_bridge_test.cpp`) needs the gateway's v1 room server and the fake GU host:

```bash
# terminal 1
~/Project/MHGU-Relink/target/release/mhgu-roomsrv -port 24973 -name MHGU -password ""

# terminal 2 (build with the gateway objects; see Tests/run.sh)
/tmp/mhgu_fake_host -port 24973 -seconds 40

# terminal 3
/tmp/mhgu_bridge_test
```

End-to-end host (`Tests/mhgu_host_test.cpp`) needs the same room server and `Tests/mhgu_fake_guest.cpp`:

```bash
~/Project/MHGU-Relink/target/release/mhgu-roomsrv -port 24974 -name MHGU -password "" &
/tmp/mhgu_fake_guest -port 24974 -seconds 30 &
/tmp/mhgu_host_test
```

`mhgu_fake_guest` builds with the gateway's v1 objects (C++20), like `mhgu_fake_host`.

`Tests/policy_check.sh` passes (ini key count 19, new tests registered in `Tests/run.sh` and
`Tests/lane.sh`).

## User-facing behaviour

- `Settings → MHGU room (Monster Hunter XX only)` writes `room_kind=mhgu`; the room address is the GU
  host's `mhgu-roomsrv` (24872 by default).
- The plugin checks the running application id: not MHXX -> notification
  *MHGU room: Monster Hunter XX only*, no join. The Azahar room keeps working for other titles.
- The MHGU room's member list is projected into the plugin's existing room model; the MAC of an
  upstream member is `02:55:` + its fake IPv4, the same derivation the control-plane frames use.

## Known limits

- Real-console acceptance (mission load, area change, quest end, long sessions) has not been done; the
  PC end-to-end test covers the handshake and a data round trip.
- `zstd` must come from the 3DS portlibs; without it the plugin does not link.
- The MHGU room has 8 LDN nodes (the room's ceiling), not the 16 an UDS network can carry.
