#pragma once
// Order of files for `migrate`: each app's state/CN after everything else, so a destination that
// reacts to a state publish (LuaCloud snapshots a backup then) already holds every blob it references.

#include <algorithm>
#include <cstring>
#include <string>

namespace MigrateOrder {

inline bool CopyLast(const std::string& path) {
    auto endsWith = [&](const char* suffix) {
        size_t n = std::strlen(suffix);
        return path.size() >= n && path.compare(path.size() - n, n, suffix) == 0;
    };
    return endsWith("/state.cloudredirect") || endsWith("/cn.cloudredirect");
}

// Stable: keeps the source's order within each group.
template <typename It, typename PathOf>
void Sort(It begin, It end, PathOf pathOf) {
    std::stable_partition(begin, end, [&](const auto& f) { return !CopyLast(pathOf(f)); });
}

} // namespace MigrateOrder
