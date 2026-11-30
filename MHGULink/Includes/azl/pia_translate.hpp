// MHGU-Link - Pia payload translation between the MHXX (3DS) and MHGU (Switch) dialects.
//
// MHGU reads Pia Proxy payloads only in its own wire layout, so the MHXX guest, the MHXX host and MHGU cannot exchange
// them byte for byte. This module rewrites the five families whose layouts differ, in either direction, and rescales the
// XX keepalive tick for the forward direction:
//
//   join request   112 -> 120 (forward; the GU-only requester endpoint/short is inserted after the body head)
//   join accept    112 -> 120 (forward; the requester fields come from the GU join request stashed by the reverse pass)
//   session blob   268 -> 828 (forward; UTF-16LE name to UTF-8, GU subcode 04)
//   member table   176 -> 140 (forward; 12 slots to 8, identity words to fake IPv4)
//   keepalive       48        (forward; 268123.48 Hz 3DS tick to 19200 Hz Switch tick)
// and the reverse pass shrinks the GU forms back (120->112, 828->268, 140->176).
//
// The converters are pure: they never log, never allocate beyond the output buffer, and touch a packet only when every
// byte of its shape gate matches, so a caller can hand them anything the room delivers. Identity words are the 4-byte
// BE application endpoints MHXX derives from a NodeInfo friend_code_seed; a word is mapped to local_ip when it equals
// local_word, to host_ip when it equals host_word, and to the reverse in the other direction. Members outside those two
// words are resolved through the caller's station table: forward by the XX node id a slot repeats at +7, reverse by the
// fake endpoint a slot carries. All-zero words and addresses are the empty markers of the member table and are never
// rewritten.
#pragma once

#include <array>
#include <cstdint>
#include <vector>

namespace azl::mhgu::pia {

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

/// One member beyond the host and the local guest, as the caller's identity map knows it. `fake_ip` is the GU endpoint
/// the member answers on, `uds_node_id` the 1-based UDS node id the XX member table repeats in a slot's +7 byte, and
/// `word` its XX identity word (all-zero when the caller has none).
struct Station {
    std::array<u8, 4> fake_ip{};
    u16 uds_node_id = 0;
    std::array<u8, 4> word{};
};

/// Per-peer translation state. `host_ip`/`host_word` name the GU host and `local_ip`/`local_word` the local MHXX
/// participant (the XX guest in the forward direction); the stores are whatever the caller's identity map says.
/// `stations` names the remaining members for the member-table conversions.
struct Context {
    std::array<u8, 4> host_ip{}, local_ip{};
    std::array<u8, 4> host_word{}, local_word{}; ///< MH identity words, BE
    u16 host_short = 0;
    bool have_host_short = false;
    /// GU session-blob 8-byte host id at 0x25 (control.cpp:680-681, V333:689-690). When every byte is zero the blob
    /// keeps kGuHostIdBytes; the guest hall's advertise_data[0x14..0x1b] overrides it when known (control.cpp:3769-3770,
    /// V333:3848).
    std::array<u8, 8> host_id{};
    /// The local guest's short id, the pair the GU join accept names at +42/+43; gates that accept when set
    /// (control.cpp:3437-3438, V333:3506-3521).
    std::array<u8, 2> guest_short{};
    bool have_guest_short = false;
    std::array<Station, 8> stations{};
    u8 station_count = 0;
    std::array<u8, 6> return_gu_endpoint{}; ///< stashed from the GU join request
    std::array<u8, 2> return_gu_short{};
    bool have_return = false;
    u32 gu_announce_counter = 0, xx_announce_counter = 0;
    bool keepalive_seen = false;
    u32 last_xx_tick = 0;
    u64 gu_tick = 0;
};

/// The 4-byte MH identity word a NodeInfo friend_code_seed produces, in wire (big-endian) order. Port of
/// mhxx_identity_word_from_seed (citra-gateway/include/citra_gateway/identity.hpp:55): CRC-32/ISO-HDLC over the eight
/// little-endian seed bytes; golden seed 0 -> 65 22 df 69.
std::array<u8, 4> IdentityWordFromSeed(u64 seed) noexcept;

// Each returns true when the packet was recognised and rewritten in place.

/// 112 <-> 120 family-01. body[35] 0 is the join request (forward insert), 1 the join accept (forward insert of the
/// stashed GU requester fields).
bool XxToGuJoinRequest(std::vector<u8>* p, Context* c); ///< 112 -> 120, len@14 86
/// 120 <-> 112 family-01. body[35] 0 is the GU join request (restructured and stashed for the accept expansion), 1 the
/// GU join accept (the GU-only requester field is dropped).
bool GuToXxJoinAccept(std::vector<u8>* p, Context* c); ///< 120 -> 112, len@14 78

/// 268 -> 828 family-02 session blob, GU subcode 04.
bool XxToGuBlob(std::vector<u8>* p, Context* c); ///< 268 -> 828, subcode 04, len@14 796
/// 828 -> 268 family-02 session blob, XX subcode 02.
bool GuToXxBlob(std::vector<u8>* p, Context* c); ///< 828 -> 268, subcode 02, len@14 235

/// 176 -> 140 member table (12 slots -> 8, count clamped).
bool XxToGuMemberTable(std::vector<u8>* p, Context* c); ///< 176 -> 140, len@14 105
/// 140 -> 176 member table (8 slots -> 12).
bool GuToXxMemberTable(std::vector<u8>* p, Context* c); ///< 140 -> 176, len@14 141

/// 48 B keepalive on route 06000000: the XX tick at +44 advances at 268123.48 Hz, MHGU expects 19200 Hz.
bool RescaleKeepalive(std::vector<u8>* p, Context* c); ///< 48 B, route 0x06000000, tick@44

/// One dispatcher for each direction over the families above. True when a family was recognised and handled; a
/// keepalive or 40 B ACK whose word map matched nothing is still a recognised frame and returns true untouched.
bool XxToGu(std::vector<u8>* p, Context* c);
bool GuToXx(std::vector<u8>* p, Context* c);

} // namespace azl::mhgu::pia
