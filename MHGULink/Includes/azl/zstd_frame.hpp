// Zstd frame codec for the MHGU room's ProxyPacket.
//
// The Yuzu/suyu v1 room carries socket payloads as one complete Zstd frame
// (ProxyPacket.data).  MHGU compresses its frames; the 3DS sends frames made of
// raw (stored) blocks, which every Zstd decoder accepts, so no compressor is
// needed on the console.  Inbound frames must be decoded in full.
//
// Only MHXX <-> MHGU uses this: there is no generic translation for other
// games in this mode.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "azl/common.hpp"

namespace azl {
namespace mhgu {

// One Zstd frame with the given bytes as a single raw block.  Always succeeds
// for size <= kZstdMaxInput; `out` is replaced.
bool ZstdRawEncode(const u8* data, std::size_t size, std::vector<u8>* out);
bool ZstdRawEncode(const std::vector<u8>& data, std::vector<u8>* out);

// Decodes exactly one Zstd frame.  `max_out` bounds the decoded size (the room
// protocol caps it at 64 KiB).  Returns false on a truncated/corrupt frame, a
// frame without a known content size, or output past max_out.
bool ZstdDecode(const u8* data, std::size_t size, std::size_t max_out, std::vector<u8>* out);

constexpr std::size_t kZstdMaxInput = 60 * 1000;   // room data_bytes
constexpr std::size_t kZstdMaxOutput = 64 * 1024;  // room compressed cap

}  // namespace mhgu
}  // namespace azl
