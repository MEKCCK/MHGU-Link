// MHGU-Link - Pia payload translation (see azl/pia_translate.hpp for the family list and the shape gates).
//
// Every converter below follows citra-gateway/src/control.cpp byte for byte. The word map is the caller's two identity
// words plus its station table: the forward member table resolves an unmapped slot by the XX node id at +7
// (control.cpp:809-826), the reverse table resolves it by the fake endpoint the slot carries. The 8-byte GU host id is
// the caller's (the guest hall's advertise_data), falling back to the gateway's constant. Nothing is logged; a packet
// that fails a gate is left exactly as it came in.

#include "azl/pia_translate.hpp"

#include <cstring>

namespace azl::mhgu::pia {

namespace {

constexpr u32 kRouteSession = 0x01000000u;  // join request/accept, session blob, ACK
constexpr u32 kRouteMember = 0x03003039u;   // member table
constexpr u32 kRouteKeepalive = 0x06000000u; // keepalive

// The GU-side 8-byte host identifier carried by the GU session blob at 0x25 (control.cpp:689-690).
constexpr std::array<u8, 8> kGuHostIdBytes = {0xc6, 0x23, 0xab, 0x25, 0x3e, 0x0e, 0xe0, 0xa6};

constexpr u8 kPortLow = 0x30;
constexpr u8 kPortHigh = 0x39;

// citra_control::kUdsMaxNodes (citra-control/include/citra_control/uds_frames.hpp:42): the 1-based node-id ceiling the
// member-table fallback accepts.
constexpr u8 kUdsMaxNodes = 16;

bool HasMagic(const std::vector<u8>& b) {
    return b.size() >= 32 && b[0] == 0x32 && b[1] == 0xab && b[2] == 0x98 && b[3] == 0x64 && b[4] == 1;
}

u16 Load16Be(const u8* p) { return static_cast<u16>(static_cast<u16>(p[0]) << 8 | p[1]); }

u32 Load32Be(const u8* p) {
    return static_cast<u32>(p[0]) << 24 | static_cast<u32>(p[1]) << 16 | static_cast<u32>(p[2]) << 8 | p[3];
}

u32 Load32Le(const u8* p) {
    return static_cast<u32>(p[0]) | static_cast<u32>(p[1]) << 8 | static_cast<u32>(p[2]) << 16 |
           static_cast<u32>(p[3]) << 24;
}

void Store32Be(std::vector<u8>& b, std::size_t off, u32 v) {
    b[off] = static_cast<u8>(v >> 24);
    b[off + 1] = static_cast<u8>(v >> 16);
    b[off + 2] = static_cast<u8>(v >> 8);
    b[off + 3] = static_cast<u8>(v);
}

void Store32Le(std::vector<u8>& b, std::size_t off, u32 v) {
    b[off] = static_cast<u8>(v);
    b[off + 1] = static_cast<u8>(v >> 8);
    b[off + 2] = static_cast<u8>(v >> 16);
    b[off + 3] = static_cast<u8>(v >> 24);
}

bool WordIsZero(const std::array<u8, 4>& w) { return (w[0] | w[1] | w[2] | w[3]) == 0; }

bool IpIsZero(const std::array<u8, 4>& ip) { return (ip[0] | ip[1] | ip[2] | ip[3]) == 0; }

bool AnyByteNonZero(const std::array<u8, 8>& a) {
    return (a[0] | a[1] | a[2] | a[3] | a[4] | a[5] | a[6] | a[7]) != 0;
}

/// The caller's station for an XX node id (the value a member-table slot repeats at +7). Returns null unless the station
/// has a non-zero fake endpoint, like the gateway's `!ip_is_zero(station.fake_ip)` in control.cpp:813-821.
const Station* StationByNodeId(const Context& c, u8 node_id) {
    const std::size_t n = c.station_count < c.stations.size() ? c.station_count : c.stations.size();
    for (std::size_t i = 0; i < n; ++i) {
        const Station& s = c.stations[i];
        if (s.uds_node_id == node_id && !IpIsZero(s.fake_ip)) return &s;
    }
    return nullptr;
}

/// The caller's station for a GU fake endpoint, used to recover an identity word the gateway would authenticate against
/// its live SyncNetwork (control.cpp:4274-4294). A station without a word cannot source one.
const Station* StationByIp(const Context& c, const u8* ip) {
    const std::size_t n = c.station_count < c.stations.size() ? c.station_count : c.stations.size();
    for (std::size_t i = 0; i < n; ++i) {
        const Station& s = c.stations[i];
        if (!IpIsZero(s.fake_ip) && std::memcmp(s.fake_ip.data(), ip, 4) == 0 && !WordIsZero(s.word)) return &s;
    }
    return nullptr;
}

bool WordAt(const std::vector<u8>& b, std::size_t off, const std::array<u8, 4>& w) {
    return off + 4 <= b.size() && b[off] == w[0] && b[off + 1] == w[1] && b[off + 2] == w[2] &&
           b[off + 3] == w[3];
}

bool IpAt(const std::vector<u8>& b, std::size_t off, const std::array<u8, 4>& ip) {
    return off + 4 <= b.size() && b[off] == ip[0] && b[off + 1] == ip[1] && b[off + 2] == ip[2] &&
           b[off + 3] == ip[3];
}

bool SameAt(const std::vector<u8>& b, std::size_t x, std::size_t y, std::size_t n) {
    return x + n <= b.size() && y + n <= b.size() && std::memcmp(b.data() + x, b.data() + y, n) == 0;
}

void StoreWord(std::vector<u8>& b, std::size_t off, const std::array<u8, 4>& w) {
    std::memcpy(b.data() + off, w.data(), w.size());
}

/// A gate on an endpoint the caller knows: an unconfigured (all-zero) address never rejects a packet, because the
/// packet cannot know it either; a configured one must match.
bool GateIp(const std::vector<u8>& b, std::size_t off, const std::array<u8, 4>& ip) {
    return IpIsZero(ip) || IpAt(b, off, ip);
}

/// XX dialect -> GU dialect: an identity word at `off` becomes the endpoint it names. The empty member-table slot
/// (all-zero word) is never rewritten.
bool MapXxWord(std::vector<u8>& b, std::size_t off, const Context& c) {
    if (off + 4 > b.size()) return false;
    if (!WordIsZero(c.local_word) && !IpIsZero(c.local_ip) && WordAt(b, off, c.local_word)) {
        StoreWord(b, off, c.local_ip);
        return true;
    }
    if (!WordIsZero(c.host_word) && !IpIsZero(c.host_ip) && WordAt(b, off, c.host_word)) {
        StoreWord(b, off, c.host_ip);
        return true;
    }
    return false;
}

/// GU dialect -> XX dialect: a fake endpoint at `off` becomes the identity word it names.
bool MapGuIp(std::vector<u8>& b, std::size_t off, const Context& c) {
    if (off + 4 > b.size()) return false;
    if (!IpIsZero(c.local_ip) && !WordIsZero(c.local_word) && IpAt(b, off, c.local_ip)) {
        StoreWord(b, off, c.local_word);
        return true;
    }
    if (!IpIsZero(c.host_ip) && !WordIsZero(c.host_word) && IpAt(b, off, c.host_ip)) {
        StoreWord(b, off, c.host_word);
        return true;
    }
    return false;
}

/// Scans the body from `from` the way the gateway does: four bytes consumed on a hit, one byte otherwise.
std::size_t ScanXxWords(std::vector<u8>& b, std::size_t from, const Context& c) {
    std::size_t mapped = 0;
    for (std::size_t pos = from; pos + 4 <= b.size();) {
        if (MapXxWord(b, pos, c)) {
            ++mapped;
            pos += 4;
        } else {
            ++pos;
        }
    }
    return mapped;
}

std::size_t ScanGuIps(std::vector<u8>& b, std::size_t from, const Context& c) {
    std::size_t mapped = 0;
    for (std::size_t pos = from; pos + 4 <= b.size();) {
        if (MapGuIp(b, pos, c)) {
            ++mapped;
            pos += 4;
        } else {
            ++pos;
        }
    }
    return mapped;
}

// V-279: UTF-16LE name slot (0-terminated) to UTF-8, BMP only; unpaired surrogates become '?' (control.cpp:706-731).
std::vector<u8> Utf16leSlotToUtf8(const u8* begin, std::size_t capacity) {
    std::vector<u8> out;
    for (std::size_t i = 0; i + 1 < capacity; i += 2) {
        const u32 unit = static_cast<u32>(begin[i]) | static_cast<u32>(begin[i + 1]) << 8;
        if (unit == 0) break;
        if (unit >= 0xD800 && unit <= 0xDFFF) {
            out.push_back(static_cast<u8>('?'));
            continue;
        }
        if (unit < 0x80) {
            out.push_back(static_cast<u8>(unit));
        } else if (unit < 0x800) {
            out.push_back(static_cast<u8>(0xC0 | unit >> 6));
            out.push_back(static_cast<u8>(0x80 | (unit & 0x3F)));
        } else {
            out.push_back(static_cast<u8>(0xE0 | unit >> 12));
            out.push_back(static_cast<u8>(0x80 | (unit >> 6 & 0x3F)));
            out.push_back(static_cast<u8>(0x80 | (unit & 0x3F)));
        }
    }
    return out;
}

// V-281: UTF-8 text to a UTF-16LE slot body (no terminator), invalid sequences become '?' (control.cpp:736-770).
std::vector<u8> Utf8ToUtf16le(const u8* begin, std::size_t size) {
    std::vector<u8> out;
    for (std::size_t i = 0; i < size;) {
        u32 unit = 0x3F; // '?' for invalid sequences
        const u8 lead = begin[i];
        if (lead == 0x00) break; // NUL terminator: the rest of the slot is zero padding
        if (lead < 0x80) {
            unit = lead;
            i += 1;
        } else if (lead >> 5 == 0x6 && i + 1 < size && begin[i + 1] >> 6 == 0x2) {
            unit = static_cast<u32>(lead & 0x1F) << 6 | (begin[i + 1] & 0x3F);
            i += 2;
        } else if (lead >> 4 == 0xE && i + 2 < size && begin[i + 1] >> 6 == 0x2 && begin[i + 2] >> 6 == 0x2) {
            unit = static_cast<u32>(lead & 0x0F) << 12 | static_cast<u32>(begin[i + 1] & 0x3F) << 6 |
                   (begin[i + 2] & 0x3F);
            i += 3;
        } else {
            i += 1;
        }
        out.push_back(static_cast<u8>(unit & 0xFF));
        out.push_back(static_cast<u8>(unit >> 8));
    }
    return out;
}

// 112 -> 120 join request (control.cpp:3856-3867): the GU-only host endpoint/short is inserted after the 4-byte body
// head, then the requester fields keep their XX words for the dispatcher's scan.
bool ExpandXxJoinRequest(std::vector<u8>* p, Context* c) {
    std::vector<u8>& b = *p;
    if (b[5] != 1 || !c->have_host_short) return false;
    // Do not require the three words to equal the friend-code derivation: on the console the Pia
    // identity word can differ from it, and refusing the whole packet there leaves the guest in
    // the XX 112-byte shape forever. Size/route/tag/ports already identify the family; the word
    // sites are mapped where they match and left alone otherwise.
    if (b[40] != kPortLow || b[41] != kPortHigh || b[46] != kPortLow || b[47] != kPortHigh) return false;

    std::vector<u8> out(b.begin(), b.begin() + 36);
    out.insert(out.end(), c->host_ip.begin(), c->host_ip.end());
    out.push_back(kPortLow);
    out.push_back(kPortHigh);
    out.push_back(static_cast<u8>(c->host_short >> 8));
    out.push_back(static_cast<u8>(c->host_short));
    out.insert(out.end(), b.begin() + 36, b.end());
    out[15] = 86;
    // The 8-byte requester descriptors now sit eight bytes later; the explicit sites plus the dispatcher's scan map
    // every occurrence of the guest word.
    for (const std::size_t off : {44u, 50u, 62u, 73u, 79u, 97u, 108u}) MapXxWord(out, off, *c);
    *p = std::move(out);
    return true;
}

// 112 -> 120 join accept (control.cpp:3450-3471): rebuild with the GU requester endpoint/short learned from the GU
// join request. Without that stash the XX accept cannot satisfy AnalyzeJoinResponse, so it is left alone.
bool ExpandXxJoinAccept(std::vector<u8>* p, Context* c) {
    std::vector<u8>& b = *p;
    if (b[5] != 0 || !c->have_return) return false;

    std::vector<u8> out(b.begin(), b.begin() + 36);
    out.insert(out.end(), c->return_gu_endpoint.begin(), c->return_gu_endpoint.end());
    out.insert(out.end(), c->return_gu_short.begin(), c->return_gu_short.end());
    out.insert(out.end(), b.begin() + 36, b.begin() + 58);
    out.insert(out.end(), 48, 0x00);
    out.insert(out.end(), b.begin() + 106, b.begin() + 110);
    out.push_back(0x00);
    out.push_back(0x00);
    out[14] = 0x00;
    out[15] = 86;
    *p = std::move(out);
    return true;
}

// 120 -> 112 join request (control.cpp:3394-3441): the self descriptor moves to +36, the requester id is repeated at
// +42/+77 and the embedded words at +54/+89. The GU endpoint/short are stashed for the later XX accept.
bool RestructureGuJoinRequest(std::vector<u8>* p, Context* c) {
    std::vector<u8>& b = *p;
    if (b[5] != 1) return false;
    if (!SameAt(b, 44, 50, 4) || !SameAt(b, 44, 62, 4) || SameAt(b, 44, 36, 4)) return false;

    std::memcpy(c->return_gu_endpoint.data(), b.data() + 44, c->return_gu_endpoint.size());
    std::memcpy(c->return_gu_short.data(), b.data() + 56, c->return_gu_short.size());
    c->have_return = true;

    std::vector<u8> out(b.begin(), b.begin() + 36);
    out.insert(out.end(), b.begin() + 44, b.begin() + 50);
    out.resize(106, 0x00);
    std::array<u8, 8> identity{};
    std::memcpy(identity.data(), b.data() + 44, 6);
    std::memcpy(identity.data() + 6, b.data() + 56, 2);
    for (const std::size_t endpoint : {36u, 65u, 71u, 100u})
        std::memcpy(out.data() + endpoint, b.data() + 44, 6);
    for (const std::size_t id : {42u, 77u}) std::memcpy(out.data() + id, identity.data(), identity.size());
    for (const std::size_t embedded : {54u, 89u}) std::memcpy(out.data() + embedded, b.data() + 44, 4);
    out.insert(out.end(), b.begin() + 114, b.begin() + 118);
    out.push_back(0x00);
    out.push_back(0x00);
    out[14] = 0x00;
    out[15] = 78;
    *p = std::move(out);
    return true;
}

// 120 -> 112 join accept (control.cpp:3506-3537): drop the GU-only requester endpoint/short in front of the host
// descriptor, map the host endpoint back to its XX word, clear the kind.
bool ShrinkGuJoinAccept(std::vector<u8>* p, Context* c) {
    std::vector<u8>& b = *p;
    if (b[5] != 0 && b[5] != 1) return false;
    if (!GateIp(b, 36, c->local_ip)) return false;
    if (b[40] != kPortLow || b[41] != kPortHigh) return false;
    // The requester short the GU accept names at +42/+43 must be this guest's (control.cpp:3437-3438,
    // V333:3506-3521); an unconfigured guest id never rejects.
    if (c->have_guest_short && (b[42] != c->guest_short[0] || b[43] != c->guest_short[1])) return false;

    std::vector<u8> out(b.begin(), b.begin() + 36);
    out.insert(out.end(), b.begin() + 44, b.end());
    out[15] = 78;
    out[5] = 0;
    MapGuIp(out, 20, *c);
    for (const std::size_t off : {36u, 42u, 54u, 65u, 71u, 89u, 100u}) MapGuIp(out, off, *c);
    *p = std::move(out);
    return true;
}

} // namespace

std::array<u8, 4> IdentityWordFromSeed(u64 seed) noexcept {
    // CRC-32/ISO-HDLC (reflected, polynomial 0xEDB88320, init/final 0xFFFFFFFF) over the eight little-endian seed
    // bytes, emitted in wire (big-endian) order.
    u8 bytes[8];
    for (std::size_t i = 0; i < 8; ++i) bytes[i] = static_cast<u8>(seed >> (8 * i));
    u32 crc = 0xFFFFFFFFu;
    for (const u8 byte : bytes) {
        crc ^= byte;
        for (int bit = 0; bit < 8; ++bit) {
            const u32 mask = 0u - (crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    crc ^= 0xFFFFFFFFu;
    return {static_cast<u8>(crc >> 24), static_cast<u8>(crc >> 16), static_cast<u8>(crc >> 8),
            static_cast<u8>(crc)};
}

bool XxToGuJoinRequest(std::vector<u8>* p, Context* c) {
    if (p == nullptr || c == nullptr) return false;
    std::vector<u8>& b = *p;
    if (!HasMagic(b) || b.size() != 112) return false;
    if (Load32Be(b.data() + 24) != kRouteSession) return false;
    if (Load16Be(b.data() + 14) != 78) return false;
    if (b[32] != 0x01 || b[34] != 0x07) return false;
    if (b[35] == 0) return ExpandXxJoinRequest(p, c);
    if (b[35] == 1) return ExpandXxJoinAccept(p, c);
    return false;
}

bool GuToXxJoinAccept(std::vector<u8>* p, Context* c) {
    if (p == nullptr || c == nullptr) return false;
    std::vector<u8>& b = *p;
    if (!HasMagic(b) || b.size() != 120) return false;
    if (Load32Be(b.data() + 24) != kRouteSession) return false;
    if (Load16Be(b.data() + 14) != 86) return false;
    if (b[32] != 0x01 || b[34] != 0x07) return false;
    if (b[35] == 0) return RestructureGuJoinRequest(p, c);
    if (b[35] == 1) return ShrinkGuJoinAccept(p, c);
    return false;
}

bool XxToGuBlob(std::vector<u8>* p, Context* c) {
    if (p == nullptr || c == nullptr) return false;
    std::vector<u8>& b = *p;
    if (!HasMagic(b) || b.size() != 268) return false;
    if (b[5] != 0) return false;
    if (Load32Be(b.data() + 24) != kRouteSession) return false;
    if (b[32] != 0x02 || b[33] != 0x00 || b[34] != 0x07 || b[35] != 0x02) return false;
    if (Load16Be(b.data() + 14) != 235) return false;

    std::vector<u8> out(828, 0x00);
    std::memcpy(out.data(), b.data(), 32);
    out[14] = 0x03;
    out[15] = 0x1c; // 796 = 828 - 32
    out[32] = 0x02;
    out[33] = 0x00;
    out[34] = 0x07;
    out[35] = 0x04; // GU subcode
    // GU-only 8B host id @0x25: the guest hall's advertise_data when the caller learned it (control.cpp:3769-3770),
    // otherwise the gateway's constant (control.cpp:680-681).
    if (AnyByteNonZero(c->host_id)) {
        std::memcpy(out.data() + 0x25, c->host_id.data(), c->host_id.size());
    } else {
        std::memcpy(out.data() + 0x25, kGuHostIdBytes.data(), kGuHostIdBytes.size());
    }
    std::memcpy(out.data() + 0x45, b.data() + 0x45, 4); // session id is already the BE form
    out[0x49] = 0x01;
    out[0x4a] = 0x01;
    out[0x4b] = 0x01;
    const std::vector<u8> name = Utf16leSlotToUtf8(b.data() + 0x4d, 0x9c - 0x4d);
    if (!name.empty() && name.size() <= 0x4f) {
        std::memcpy(out.data() + 0x4c, name.data(), name.size());
        out[0x4c + name.size()] = 0x00;
    }
    out[0x9c] = 0x01; // width flag
    if (!name.empty() && name.size() <= 0x27) {
        std::memcpy(out.data() + 0x9d, name.data(), name.size());
        out[0x9d + name.size()] = 0x00;
    }
    out[0xc5] = 0x01;
    out[0xc6] = 0x01;
    // Tail counter: the receiver's current counter. The XX blob already carries it at 0x107; fall back to the newest
    // GU announce counter when the XX tail is zero (control.cpp:894-902).
    if ((b[0x107] | b[0x108] | b[0x109] | b[0x10a]) == 0) {
        Store32Be(out, 0x338, c->gu_announce_counter);
    } else {
        std::memcpy(out.data() + 0x338, b.data() + 0x107, 4);
    }
    out[5] = 1; // GU dialect on the wire (the guest path sets this after the layout conversion)
    *p = std::move(out);
    return true;
}

bool GuToXxBlob(std::vector<u8>* p, Context* /*c*/) {
    if (p == nullptr) return false;
    std::vector<u8>& b = *p;
    if (!HasMagic(b) || b.size() != 828) return false;
    if (b[5] != 0 && b[5] != 1) return false;
    if (Load32Be(b.data() + 24) != kRouteSession) return false;
    if (b[32] != 0x02 || b[33] != 0x00 || b[34] != 0x07 || b[35] != 0x04) return false;
    if (Load16Be(b.data() + 14) != 796) return false;

    std::vector<u8> out(268, 0x00);
    std::memcpy(out.data(), b.data(), 32);
    out[14] = 0x00;
    out[15] = 235;
    out[32] = 0x02;
    out[33] = 0x00;
    out[34] = 0x07;
    out[35] = 0x02; // XX subcode
    // 0x25 stays zero: XX never fills the 8-byte host id there.
    std::memcpy(out.data() + 0x45, b.data() + 0x45, 4);
    out[0x49] = 0x01;
    out[0x4a] = 0x01;
    out[0x4b] = 0x01;
    out[0x4c] = 0x00; // UTF-16LE name follows
    {
        const std::vector<u8> name = Utf8ToUtf16le(b.data() + 0x4c, 0x9c - 0x4c);
        if (!name.empty() && name.size() <= 0x9c - 0x4d) std::memcpy(out.data() + 0x4d, name.data(), name.size());
    }
    out[0x9c] = 0x02;
    out[0x9d] = 0x00;
    {
        const std::vector<u8> name = Utf8ToUtf16le(b.data() + 0x4c, 0x9c - 0x4c);
        if (!name.empty() && name.size() <= 0xc5 - 0x9e) std::memcpy(out.data() + 0x9e, name.data(), name.size());
    }
    out[0xc5] = 0x02;
    out[0xc6] = 0x01;
    // V-292: keep the GU token at 0x338 as the XX tail; the binding to the opposite side's announce series is the
    // protocol's, not something to substitute here.
    std::memcpy(out.data() + 0x107, b.data() + 0x338, 4);
    out[5] = 0; // XX dialect on the wire (the host path clears it after the layout conversion)
    *p = std::move(out);
    return true;
}

bool XxToGuMemberTable(std::vector<u8>* p, Context* c) {
    if (p == nullptr || c == nullptr) return false;
    std::vector<u8>& b = *p;
    if (!HasMagic(b) || b.size() != 176) return false;
    if (Load32Be(b.data() + 24) != kRouteMember) return false;
    if (b[32] != 0x01 || b[33] != 0x11) return false;
    if (Load16Be(b.data() + 14) != 141) return false;

    std::vector<u8> out(140, 0x00);
    std::memcpy(out.data(), b.data(), 32);
    out[14] = 0x00;
    out[15] = 105; // 8*9+33
    std::memcpy(out.data() + 32, b.data() + 32, 12);
    out[34] = 73; // 8*9+1
    const u32 count = Load32Le(b.data() + 44);
    Store32Le(out, 44, count > 8 ? 8 : count);
    std::memcpy(out.data() + 48, b.data() + 48, 16);
    for (std::size_t k = 0; k < 8; ++k) {
        const u8* src = b.data() + 64 + 9 * k;
        u8* dst = out.data() + 64 + 9 * k;
        const bool occupied = (src[0] | src[1] | src[2] | src[3]) != 0;
        if (!occupied) {
            std::memcpy(dst, src, 9); // 00*8 + ff, identical on both sides
            continue;
        }
        if (!WordIsZero(c->local_word) && !IpIsZero(c->local_ip) &&
            std::memcmp(src, c->local_word.data(), 4) == 0) {
            std::memcpy(dst, c->local_ip.data(), 4);
        } else if (!WordIsZero(c->host_word) && !IpIsZero(c->host_ip) &&
                   std::memcmp(src, c->host_word.data(), 4) == 0) {
            std::memcpy(dst, c->host_ip.data(), 4);
        } else if (const Station* station =
                       src[7] >= 2 && src[7] <= kUdsMaxNodes ? StationByNodeId(*c, src[7]) : nullptr) {
            // Positional rule (control.cpp:809-826, V333:803-844): slot k lists node k+1 and repeats that node id at
            // +7, so an unmapped word still claims the station that reports that node id.
            std::memcpy(dst, station->fake_ip.data(), 4);
        } else {
            std::memcpy(dst, src, 4); // unknown member: keep the word
        }
        dst[4] = src[4];
        dst[5] = src[5]; // port 3039, same encoding both sides
        dst[6] = 0x00;
        dst[7] = 0x00; // GU native
        dst[8] = static_cast<u8>(k);
    }
    std::memcpy(out.data() + 136, b.data() + 172, 4);
    *p = std::move(out);
    return true;
}

bool GuToXxMemberTable(std::vector<u8>* p, Context* c) {
    if (p == nullptr || c == nullptr) return false;
    std::vector<u8>& b = *p;
    if (!HasMagic(b) || b.size() != 140) return false;
    if (b[5] != 0) return false;
    if (Load16Be(b.data() + 14) != 105) return false;
    if (Load32Be(b.data() + 24) != kRouteMember) return false;
    if (b[32] != 0x01 || b[33] != 0x11 || b[34] != 73 || b[35] != 0x00) return false;

    std::vector<u8> out(176, 0x00);
    std::memcpy(out.data(), b.data(), 64); // 32-byte header + 32-byte body head (offset 44 is opaque metadata)
    out[15] = 141;
    out[34] = 109;
    std::memcpy(out.data() + 20, c->host_word.data(), c->host_word.size());
    for (std::size_t i = 0; i < 12; ++i) {
        u8* dst = out.data() + 64 + 9 * i;
        if (i >= 8) {
            dst[8] = 0xff; // XX table has four more slots, all empty
            continue;
        }
        const u8* src = b.data() + 64 + 9 * i;
        const bool occupied = (src[0] | src[1] | src[2] | src[3]) != 0;
        if (!occupied) {
            if ((src[0] | src[1] | src[2] | src[3] | src[4] | src[5] | src[6] | src[7]) != 0 || src[8] != 0xff)
                return false;
            dst[8] = 0xff;
            continue;
        }
        if (src[4] != kPortLow || src[5] != kPortHigh || src[6] != 0x00 || src[7] != 0x00 ||
            src[8] != static_cast<u8>(i))
            return false;
        // Word source order mirrors control.cpp:4267-4294: slot 0 may name the hall's source endpoint (host), any slot
        // may name the local guest's session endpoint, and every other occupant must resolve through the caller's
        // station table by its fake endpoint. A slot without a source is never given an invented word.
        const std::array<u8, 4>* word = nullptr;
        if (i == 0 && !IpIsZero(c->host_ip) && std::memcmp(src, c->host_ip.data(), 4) == 0) {
            word = &c->host_word;
        } else if (!IpIsZero(c->local_ip) && std::memcmp(src, c->local_ip.data(), 4) == 0) {
            word = &c->local_word;
        } else if (const Station* station = StationByIp(*c, src)) {
            word = &station->word;
        }
        if (word == nullptr || WordIsZero(*word)) {
            // The gateway rejects a slot it cannot authenticate against its hall; the station table is this module's
            // only source, so an unsourceable occupant becomes the XX empty slot (00*8 + ff) instead of passing the
            // endpoint through as an identity word.
            dst[8] = 0xff;
            continue;
        }
        std::memcpy(dst, src, 9);
        std::memcpy(dst, word->data(), 4);
        dst[7] = static_cast<u8>(i + 1); // XX node id is 1-based
    }
    std::memcpy(out.data() + 172, b.data() + 136, 4);
    *p = std::move(out);
    return true;
}

bool RescaleKeepalive(std::vector<u8>* p, Context* c) {
    if (p == nullptr || c == nullptr) return false;
    std::vector<u8>& b = *p;
    if (!HasMagic(b) || b.size() != 48) return false;
    if (Load32Be(b.data() + 24) != kRouteKeepalive) return false;

    const u32 xx_tail = Load32Be(b.data() + 44);
    if (!c->keepalive_seen) {
        c->gu_tick = 0;
    } else {
        const u32 dt_xx = xx_tail - c->last_xx_tick; // natural u32 wrap
        const double dt_ms = static_cast<double>(dt_xx) / 268123.48;
        c->gu_tick += static_cast<u64>(dt_ms * 19200.0);
    }
    c->last_xx_tick = xx_tail;
    c->keepalive_seen = true;
    Store32Be(b, 44, static_cast<u32>(c->gu_tick));
    return true;
}

bool XxToGu(std::vector<u8>* p, Context* c) {
    if (p == nullptr || c == nullptr || !HasMagic(*p)) return false;
    const u32 route = Load32Be(p->data() + 24);
    if (!XxToGuJoinRequest(p, c) && !XxToGuBlob(p, c)) {
        if (XxToGuMemberTable(p, c)) {
            return true; // every slot was mapped by the converter; the gateway never scans this family
        }
        const bool keepalive = p->size() == 48 && route == kRouteKeepalive;
        const bool ack = p->size() == 40 && (*p)[5] == 0 && route == kRouteSession &&
                         Load16Be(p->data() + 14) == 8 && (*p)[32] == 0x05 && (*p)[33] == 0x00 &&
                         (*p)[34] == 0x00 && (*p)[35] == 0x00;
        if (ack) {
            c->xx_announce_counter = Load32Be(p->data() + 36); // V-281: the XX host's newest counter
        } else if (!keepalive) {
            return false;
        } else if (!RescaleKeepalive(p, c)) {
            return false;
        }
    }
    MapXxWord(*p, 20, *c); // sender word (the gateway's body-only scan intentionally skipped it)
    ScanXxWords(*p, 32, *c);
    return true;
}

bool GuToXx(std::vector<u8>* p, Context* c) {
    if (p == nullptr || c == nullptr || !HasMagic(*p)) return false;
    const u32 route = Load32Be(p->data() + 24);
    if (!GuToXxJoinAccept(p, c) && !GuToXxBlob(p, c)) {
        if (GuToXxMemberTable(p, c)) {
            return true; // member-table endpoints belong to the dedicated pass, never the generic scan
        }
        const bool keepalive = p->size() == 48 && route == kRouteKeepalive && Load16Be(p->data() + 14) == 16;
        const bool ack = p->size() == 40 && (*p)[5] <= 1 && route == kRouteSession &&
                         Load16Be(p->data() + 14) == 8 && (*p)[32] == 0x05 && (*p)[33] == 0x00 &&
                         (*p)[34] == 0x00 && (*p)[35] == 0x00;
        if (!keepalive && !ack) return false;
        // GU keepalive: the Switch tick is native to MHXX's peer and is not rescaled, only the sender word moves.
        // 40 B ACK: passes through untouched apart from the word map; its counter feeds the blob tail fallback.
        if (ack && (*p)[5] == 1) c->gu_announce_counter = Load32Be(p->data() + 36);
    }
    MapGuIp(*p, 20, *c);
    ScanGuIps(*p, 32, *c);
    return true;
}

} // namespace azl::mhgu::pia
