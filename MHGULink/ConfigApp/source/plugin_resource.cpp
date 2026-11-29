#include "plugin_resource.hpp"

#include <cstring>
#include <string>

#include "MHGULink_3gx.h" // the resource that data/MHGULink.3gx is linked in as (devkitPro's bin2o)
#include "settings.hpp"

namespace setup {

const std::uint8_t* EmbeddedPluginData() {
    return MHGULink_3gx;
}

std::size_t EmbeddedPluginSize() {
    return MHGULink_3gx_size;
}

std::uint32_t EmbeddedPluginVersionWord() {
    if (MHGULink_3gx_size < 12 || std::memcmp(MHGULink_3gx, "3GX$", 4) != 0) {
        return 0;
    }
    std::uint32_t word = 0;
    std::memcpy(&word, MHGULink_3gx + 8, 4);
    return word;
}

bool EmbeddedPluginUsable() {
    const std::uint32_t word = EmbeddedPluginVersionWord();
    return word != 0 && PluginVersionText(word) == kVersion;
}

} // namespace setup
