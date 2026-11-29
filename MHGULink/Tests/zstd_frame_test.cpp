// Host test of azl/zstd_frame.hpp: the one-raw-block encoder and the bounded
// single-frame decoder, against libzstd itself.
#include <cstdio>
#include <cstring>
#include <vector>

#include <zstd.h>

#include "azl/zstd_frame.hpp"

using namespace azl;
using namespace azl::mhgu;

static int g_checks = 0;
static int g_failures = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        ++g_checks;                                                                                \
        if (!(cond)) {                                                                             \
            ++g_failures;                                                                          \
            std::fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                 \
        }                                                                                          \
    } while (0)

static std::vector<u8> MakeData(std::size_t size) {
    std::vector<u8> data(size);
    for (std::size_t i = 0; i < size; ++i) {
        data[i] = static_cast<u8>((i * 37u + (i >> 8) * 11u) & 0xFFu);
    }
    return data;
}

static std::vector<u8> Compress(const std::vector<u8>& data, int level) {
    std::vector<u8> out(ZSTD_compressBound(data.size()));
    const std::size_t n = ZSTD_compress(out.data(), out.size(), data.data(), data.size(), level);
    if (ZSTD_isError(n)) {
        out.clear();
        return out;
    }
    out.resize(n);
    return out;
}

// A libzstd frame whose header leaves Frame_Content_Size out (the streaming form).
static std::vector<u8> CompressUnknownSize(const std::vector<u8>& data) {
    ZSTD_CCtx* cctx = ZSTD_createCCtx();
    if (cctx == nullptr) {
        return {};
    }
    bool ok = !ZSTD_isError(ZSTD_CCtx_setParameter(cctx, ZSTD_c_contentSizeFlag, 0));
    std::vector<u8> out(ZSTD_compressBound(data.size()));
    std::size_t n = 0;
    if (ok) {
        n = ZSTD_compress2(cctx, out.data(), out.size(), data.data(), data.size());
        ok = !ZSTD_isError(n);
    }
    ZSTD_freeCCtx(cctx);
    if (!ok) {
        return {};
    }
    out.resize(n);
    return out;
}

static bool SameBytes(const std::vector<u8>& a, const std::vector<u8>& b) {
    return a.size() == b.size() && (a.empty() || std::memcmp(a.data(), b.data(), a.size()) == 0);
}

static void TestRawFrame(const std::vector<u8>& data) {
    std::vector<u8> frame;
    CHECK(ZstdRawEncode(data, &frame));
    CHECK(frame.size() >= data.size());
    const std::size_t overhead = frame.size() - data.size();
    // 4 magic + 1 descriptor + 1 or 2 content size + 3 block header.
    CHECK(overhead == (data.size() < 256 ? 9u : 10u));
    CHECK(overhead <= 16);
    CHECK(frame.size() >= 9);
    CHECK(frame[0] == 0x28 && frame[1] == 0xB5 && frame[2] == 0x2F && frame[3] == 0xFD);
    CHECK((frame[4] & 0x20) != 0);  // single segment
    CHECK((frame[4] & 0x03) == 0);  // no dictionary
    CHECK((frame[4] & 0x04) == 0);  // no checksum
    // 60000 bytes is still one block: the last-block bit is set.
    CHECK((frame[4 + 1 + (data.size() < 256 ? 1u : 2u)] & 1u) != 0);

    // Deterministic: the same input gives the same frame.
    std::vector<u8> again;
    CHECK(ZstdRawEncode(data, &again));
    CHECK(SameBytes(frame, again));

    // libzstd agrees on the declared size and accepts the frame.
    CHECK(ZSTD_getFrameContentSize(frame.data(), frame.size()) ==
          static_cast<unsigned long long>(data.size()));
    std::vector<u8> plain(data.size() + 1);  // extra capacity must stay untouched
    const std::size_t n =
        ZSTD_decompress(plain.data(), plain.size(), frame.data(), frame.size());
    CHECK(!ZSTD_isError(n));
    CHECK(n == data.size());
    plain.resize(n);
    CHECK(SameBytes(plain, data));

    // And our decoder accepts it, with max_out exactly the content size.
    std::vector<u8> decoded;
    CHECK(ZstdDecode(frame.data(), frame.size(), data.size(), &decoded));
    CHECK(SameBytes(decoded, data));
}

static void TestRawEncodeRoundTrip() {
    const std::size_t sizes[] = {0, 1, 2, 255, 256, 257, 4096, 60000};
    for (std::size_t size : sizes) {
        TestRawFrame(MakeData(size));
    }
    // The vector overload matches the pointer overload.
    const std::vector<u8> small = {0x00, 0x11, 0x22, 0x33};
    std::vector<u8> from_vector;
    std::vector<u8> from_pointer;
    CHECK(ZstdRawEncode(small, &from_vector));
    CHECK(ZstdRawEncode(small.data(), small.size(), &from_pointer));
    CHECK(SameBytes(from_vector, from_pointer));
}

static void TestLibzstdInflate() {
    const std::vector<u8> data =
        MakeData(5000);  // repetitive enough to really compress
    std::vector<u8> compressed = Compress(data, 3);
    CHECK(!compressed.empty());
    CHECK(compressed.size() < data.size());
    CHECK(ZSTD_getFrameContentSize(compressed.data(), compressed.size()) ==
          static_cast<unsigned long long>(data.size()));

    std::vector<u8> decoded;
    CHECK(ZstdDecode(compressed.data(), compressed.size(), data.size(), &decoded));
    CHECK(SameBytes(decoded, data));

    // A larger bound is fine too.
    CHECK(ZstdDecode(compressed.data(), compressed.size(), kZstdMaxOutput, &decoded));
    CHECK(SameBytes(decoded, data));

    // Compression level does not matter to the decoder.
    std::vector<u8> high = Compress(data, 19);
    CHECK(!high.empty());
    CHECK(ZstdDecode(high.data(), high.size(), data.size(), &decoded));
    CHECK(SameBytes(decoded, data));
}

static void TestRejects() {
    std::vector<u8> frame;
    CHECK(ZstdRawEncode(MakeData(64), &frame));
    CHECK(!frame.empty());

    std::vector<u8> out(123, 0xAA);

    // Empty input.
    CHECK(!ZstdDecode(nullptr, 0, kZstdMaxOutput, &out));
    CHECK(out.empty());
    CHECK(!ZstdDecode(frame.data(), 0, kZstdMaxOutput, &out));

    // Truncated: the last payload byte, and a cut inside the header.
    CHECK(!ZstdDecode(frame.data(), frame.size() - 1, kZstdMaxOutput, &out));
    CHECK(out.empty());
    CHECK(!ZstdDecode(frame.data(), 5, kZstdMaxOutput, &out));

    // Trailing bytes: exactly one frame is required.
    std::vector<u8> trailing = frame;
    trailing.push_back(0x00);
    CHECK(!ZstdDecode(trailing.data(), trailing.size(), kZstdMaxOutput, &out));

    // Corrupt magic.
    std::vector<u8> bad_magic = frame;
    bad_magic[0] ^= 0xFF;
    CHECK(!ZstdDecode(bad_magic.data(), bad_magic.size(), kZstdMaxOutput, &out));

    // Content size above max_out (64 bytes needs at least 64).
    CHECK(!ZstdDecode(frame.data(), frame.size(), 63, &out));
    CHECK(out.empty());
    CHECK(ZstdDecode(frame.data(), frame.size(), 64, &out));
    CHECK(out.size() == 64);
    // A frame whose declared content size is beyond the room cap.
    CHECK(!ZstdDecode(frame.data(), frame.size(), 0, &out));

    // Empty frame is a valid 0-byte frame only when max_out allows 0 bytes.
    std::vector<u8> empty_frame;
    CHECK(ZstdRawEncode(nullptr, 0, &empty_frame));
    CHECK(ZstdDecode(empty_frame.data(), empty_frame.size(), 0, &out));
    CHECK(out.empty());

    // A well-formed libzstd frame without a content size is refused.
    const std::vector<u8> data = MakeData(1000);
    std::vector<u8> unknown = CompressUnknownSize(data);
    CHECK(!unknown.empty());
    CHECK(ZSTD_getFrameContentSize(unknown.data(), unknown.size()) == ZSTD_CONTENTSIZE_UNKNOWN);
    CHECK(!ZstdDecode(unknown.data(), unknown.size(), kZstdMaxOutput, &out));
    CHECK(out.empty());
}

static void TestEncodeLimits() {
    std::vector<u8> out;
    std::vector<u8> big(kZstdMaxInput + 1, 0x5A);
    CHECK(!ZstdRawEncode(big, &out));
    CHECK(out.empty());
    CHECK(!ZstdRawEncode(nullptr, 1, &out));
    CHECK(!ZstdRawEncode(nullptr, 0, nullptr));
    std::vector<u8> empty;
    CHECK(!ZstdDecode(nullptr, 0, 0, nullptr));
}

int main() {
    TestRawEncodeRoundTrip();
    TestLibzstdInflate();
    TestRejects();
    TestEncodeLimits();
    std::printf("%s (%d checks)\n", g_failures ? "FAILED" : "all checks passed", g_checks);
    return g_failures != 0;
}
