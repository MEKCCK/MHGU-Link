// Zstd frame codec for the MHGU room's ProxyPacket: see azl/zstd_frame.hpp.
#include "azl/zstd_frame.hpp"

#include <cstring>
#include <limits>

#include <zstd.h>

namespace azl {
namespace mhgu {
namespace {

constexpr u32 kZstdMagic = 0xFD2FB528u;  // frame magic, stored little-endian

// Frame_Header_Descriptor layout: bits 7-6 the content size field width, bit 5
// single segment, bit 2 the content checksum, bits 1-0 the dictionary id width.
// A single-segment frame needs no Window_Descriptor: the window is the content
// size, which is also the bound a decoder applies to a raw block.
constexpr u8 kFhdSingleSegment = 0x20;

// 2-byte content sizes are stored as size - 256 (RFC 8878 3.1.1.1.4).
constexpr std::size_t kTwoByteFcsBias = 256;
constexpr std::size_t kMaxTwoByteFcs = 0xFFFF + kTwoByteFcsBias;

struct FrameLayout {
    u8 fcs_flag;
    std::size_t fcs_bytes;
};

FrameLayout LayoutFor(std::size_t size) {
    if (size < kTwoByteFcsBias) {
        return {0, 1};
    }
    if (size <= kMaxTwoByteFcs) {
        return {1, 2};
    }
    if (size <= 0xFFFFFFFFu) {
        return {2, 4};
    }
    return {3, 8};
}

void PutFcs(u8* p, const FrameLayout& layout, std::size_t size) {
    switch (layout.fcs_bytes) {
    case 1:
        p[0] = static_cast<u8>(size);
        break;
    case 2:
        StoreLE16(p, static_cast<u16>(size - kTwoByteFcsBias));
        break;
    case 4:
        StoreLE32(p, static_cast<u32>(size));
        break;
    default:
        StoreLE64(p, static_cast<u64>(size));
        break;
    }
}

// A Block_Header is 3 little-endian bytes: bit 0 last block, bits 1-2 block
// type (0 = raw), bits 3-23 the block size.  A raw block still has to fit a
// Zstd block (128 KiB), which kZstdMaxInput already guarantees.
constexpr std::size_t kMaxBlockSize = 128 * 1024;
constexpr u32 kBlockLast = 1u;
constexpr u32 kBlockTypeRaw = 0u;

}  // namespace

bool ZstdRawEncode(const u8* data, std::size_t size, std::vector<u8>* out) {
    if (out == nullptr || size > kZstdMaxInput || size > kMaxBlockSize) {
        return false;
    }
    if (size != 0 && data == nullptr) {
        return false;
    }

    const FrameLayout fcs = LayoutFor(size);
    // magic + frame header descriptor + content size + block header + block
    const std::size_t frame_size = 4 + 1 + fcs.fcs_bytes + 3 + size;
    out->resize(frame_size);
    u8* p = out->data();

    StoreLE32(p, kZstdMagic);
    p += 4;
    *p++ = static_cast<u8>(kFhdSingleSegment | static_cast<u8>(fcs.fcs_flag << 6));
    PutFcs(p, fcs, size);
    p += fcs.fcs_bytes;

    const u32 block_header =
        kBlockLast | (kBlockTypeRaw << 1) | (static_cast<u32>(size) << 3);
    p[0] = static_cast<u8>(block_header);
    p[1] = static_cast<u8>(block_header >> 8);
    p[2] = static_cast<u8>(block_header >> 16);
    p += 3;

    if (size != 0) {
        std::memcpy(p, data, size);
    }
    return true;
}

bool ZstdRawEncode(const std::vector<u8>& data, std::vector<u8>* out) {
    return ZstdRawEncode(data.data(), data.size(), out);
}

bool ZstdDecode(const u8* data, std::size_t size, std::size_t max_out,
                std::vector<u8>* out) {
    if (out == nullptr) {
        return false;
    }
    out->clear();
    if (data == nullptr || size == 0) {
        return false;
    }

    // Exactly one whole frame: this rejects a truncated frame (the size is
    // unknown or short) and any bytes after it.
    const std::size_t frame_size = ZSTD_findFrameCompressedSize(data, size);
    if (ZSTD_isError(frame_size) || frame_size != size) {
        return false;
    }

    // Always trust the declared size, never grow to whatever the frame holds.
    const unsigned long long content = ZSTD_getFrameContentSize(data, size);
    if (content == ZSTD_CONTENTSIZE_UNKNOWN || content == ZSTD_CONTENTSIZE_ERROR) {
        return false;
    }
    if (content > max_out || content > std::numeric_limits<std::size_t>::max()) {
        return false;
    }

    const std::size_t content_size = static_cast<std::size_t>(content);
    out->resize(content_size);
    u8 empty = 0;  // ZSTD_decompress must get a non-null dst even for 0 bytes
    void* dst = content_size == 0 ? static_cast<void*>(&empty)
                                  : static_cast<void*>(out->data());
    const std::size_t got = ZSTD_decompress(dst, content_size, data, size);
    if (ZSTD_isError(got) || got != content_size) {
        out->clear();
        return false;
    }
    return true;
}

}  // namespace mhgu
}  // namespace azl
