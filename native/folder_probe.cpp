// FolderProbe: experimental LSPosed (libxposed API 102) native module that patches the
// HyperOS 4 launcher's Flutter AOT image (libapp.so) to change folder grid columns.
//
// Loaded via META-INF/xposed/native_init.list. LSPosed calls native_init() at process
// specialization and invokes the returned callback for every library load; the folder
// patches must be applied when libapp.so is loaded (before the Flutter engine runs Dart),
// exactly like the 米客 (Pengeek) library does.
//
// Everything is heavily logged with tag "FolderProbe" so the patch result can be verified
// from logcat without touching the UI.

#include <android/log.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

extern "C" {
#include "xz/xz.h"
}

#define TAG "FolderProbe"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

namespace {

// GridController.folderGridViewCol returns the folder column count as a Dart Smi:
//   cset x0, ne ; sub x0, x0, #1 ; and x0, x0, #2 ; add x0, x0, #6  -> 6 (3 cols) or 8 (4 cols)
// The last instruction (symbol + 0x6c) is replaced with `movz x0, #(2*cols)`.
constexpr uint32_t kFolderColSiteOffset = 0x6c;
constexpr uint32_t kFolderColOriginalWord = 0x91001800u;  // add x0, x0, #6

struct NativeApiEntries {
    uint32_t version;
    void *hook_func;
    void *unhook_func;
};
using NativeOnModuleLoaded = void (*)(const char *name, void *handle);

bool ends_with(const char *s, const char *suffix) {
    if (s == nullptr || suffix == nullptr) return false;
    const size_t a = strlen(s), b = strlen(suffix);
    return a >= b && memcmp(s + a - b, suffix, b) == 0;
}

int prop_int(const char *name, int def) {
    char buf[PROP_VALUE_MAX] = {};
    if (__system_property_get(name, buf) <= 0 || buf[0] == '\0') return def;
    return atoi(buf);
}

// ---------------------------------------------------------------------------
// ZIP (APK) central directory lookup: find one entry's data offset and size.
// ---------------------------------------------------------------------------
struct ZipEntry {
    uint64_t data_offset = 0;
    uint64_t size = 0;
    uint32_t method = 0;
    bool ok = false;
};

uint16_t rd16(const uint8_t *p) { return uint16_t(p[0]) | (uint16_t(p[1]) << 8); }
uint32_t rd32(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

bool find_zip_entry(int fd, const char *name, ZipEntry *out) {
    struct stat st {};
    if (fstat(fd, &st) != 0 || st.st_size <= 0) return false;
    const uint64_t file_size = uint64_t(st.st_size);
    const size_t tail_len = size_t(file_size < 70000 ? file_size : 70000);
    std::vector<uint8_t> tail(tail_len);
    if (pread(fd, tail.data(), tail_len, off_t(file_size - tail_len)) != ssize_t(tail_len)) return false;

    // End of central directory record: signature 0x06054b50, comment length at +20.
    int64_t eocd = -1;
    for (int64_t i = int64_t(tail_len) - 22; i >= 0; --i) {
        if (tail[size_t(i)] == 0x50 && tail[size_t(i) + 1] == 0x4b &&
            tail[size_t(i) + 2] == 0x05 && tail[size_t(i) + 3] == 0x06) {
            eocd = i;
            break;
        }
    }
    if (eocd < 0) return false;
    const uint8_t *e = tail.data() + eocd;
    const uint32_t cd_size = rd32(e + 12);
    const uint32_t cd_offset = rd32(e + 16);
    LOGI("zip: eocd@%lld cd_offset=%u cd_size=%u", (long long)eocd, cd_offset, cd_size);
    if (cd_size == 0 || cd_size > (64u << 20)) return false;

    std::vector<uint8_t> cd(cd_size);
    if (pread(fd, cd.data(), cd_size, off_t(cd_offset)) != ssize_t(cd_size)) return false;

    size_t pos = 0;
    while (pos + 46 <= cd.size()) {
        const uint8_t *p = cd.data() + pos;
        if (rd32(p) != 0x02014b50u) break;
        const uint32_t method = rd16(p + 10);
        const uint32_t comp_size = rd32(p + 20);
        const uint32_t uncomp_size = rd32(p + 24);
        const uint16_t name_len = rd16(p + 28);
        const uint16_t extra_len = rd16(p + 30);
        const uint16_t comment_len = rd16(p + 32);
        const uint32_t local_off = rd32(p + 42);
        if (pos + 46 + name_len > cd.size()) break;
        const std::string entry_name(reinterpret_cast<const char *>(p + 46), name_len);
        if (entry_name == name) {
            // Local file header gives the real data offset.
            uint8_t lh[30] {};
            if (pread(fd, lh, 30, off_t(local_off)) != 30 || rd32(lh) != 0x04034b50u) return false;
            const uint16_t l_name = rd16(lh + 26);
            const uint16_t l_extra = rd16(lh + 28);
            out->data_offset = uint64_t(local_off) + 30 + l_name + l_extra;
            out->size = comp_size ? comp_size : uncomp_size;
            out->method = method;
            out->ok = true;
            LOGI("zip: entry %s method=%u size=%llu data_off=%llu", name, method,
                 (unsigned long long)out->size, (unsigned long long)out->data_offset);
            return true;
        }
        pos += 46 + name_len + extra_len + comment_len;
    }
    LOGE("zip: entry %s not found", name);
    return false;
}

// ---------------------------------------------------------------------------
// ELF section read from a file at `base_off`.
// ---------------------------------------------------------------------------
bool read_elf_section(int fd, uint64_t base_off, const char *want, std::vector<uint8_t> *out) {
    Elf64_Ehdr eh {};
    if (pread(fd, &eh, sizeof(eh), off_t(base_off)) != ssize_t(sizeof(eh))) return false;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_machine != EM_AARCH64 || eh.e_shnum == 0 || eh.e_shnum > 4096) {
        LOGE("elf: bad header");
        return false;
    }
    std::vector<Elf64_Shdr> sh(eh.e_shnum);
    if (pread(fd, sh.data(), eh.e_shnum * sizeof(Elf64_Shdr), off_t(base_off + eh.e_shoff)) !=
        ssize_t(eh.e_shnum * sizeof(Elf64_Shdr))) return false;
    if (eh.e_shstrndx >= eh.e_shnum) return false;
    const Elf64_Shdr &shstr = sh[eh.e_shstrndx];
    if (shstr.sh_size == 0 || shstr.sh_size > (1u << 20)) return false;
    std::vector<char> names(shstr.sh_size + 1, '\0');
    if (pread(fd, names.data(), shstr.sh_size, off_t(base_off + shstr.sh_offset)) !=
        ssize_t(shstr.sh_size)) return false;
    for (uint32_t i = 0; i < eh.e_shnum; ++i) {
        const char *n = names.data() + sh[i].sh_name;
        if (strcmp(n, want) == 0) {
            if (sh[i].sh_size == 0 || sh[i].sh_size > (64u << 20)) return false;
            out->resize(size_t(sh[i].sh_size));
            if (pread(fd, out->data(), sh[i].sh_size, off_t(base_off + sh[i].sh_offset)) !=
                ssize_t(sh[i].sh_size)) return false;
            LOGI("elf: section %s off=%llu size=%llu", want,
                 (unsigned long long)sh[i].sh_offset, (unsigned long long)sh[i].sh_size);
            return true;
        }
    }
    LOGE("elf: section %s missing", want);
    return false;
}

bool xz_decompress(const std::vector<uint8_t> &in, std::vector<uint8_t> *out) {
    xz_crc32_init();
    struct xz_dec *dec = xz_dec_init(XZ_DYNALLOC, 64u << 20);
    if (dec == nullptr) return false;
    std::vector<uint8_t> buf(16u << 20);
    struct xz_buf b {};
    b.in = in.data();
    b.in_size = in.size();
    b.out = buf.data();
    b.out_size = buf.size();
    enum xz_ret ret = XZ_OK;
    for (int round = 0; round < 8192; ++round) {
        ret = xz_dec_run(dec, &b);
        if (ret == XZ_UNSUPPORTED_CHECK) continue;  // check type unknown; keep decoding
        if (ret != XZ_OK) break;
    }
    xz_dec_end(dec);
    if (ret != XZ_STREAM_END) {
        LOGE("xz: decompress failed ret=%d in=%zu out_pos=%zu", int(ret), in.size(), b.out_pos);
        return false;
    }
    out->assign(buf.begin(), buf.begin() + long(b.out_pos));
    LOGI("xz: decompressed %zu -> %zu bytes", in.size(), out->size());
    return true;
}

bool find_symbol(const std::vector<uint8_t> &elf, const char *name, uint32_t *out_va,
                 uint32_t *out_size) {
    if (elf.size() < sizeof(Elf64_Ehdr)) return false;
    Elf64_Ehdr eh {};
    memcpy(&eh, elf.data(), sizeof(eh));
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_machine != EM_AARCH64 || eh.e_shnum == 0 || eh.e_shnum > 4096) return false;
    if (uint64_t(eh.e_shoff) + uint64_t(eh.e_shnum) * sizeof(Elf64_Shdr) > elf.size()) return false;
    const Elf64_Shdr *sh = reinterpret_cast<const Elf64_Shdr *>(elf.data() + eh.e_shoff);
    const Elf64_Shdr *symtab = nullptr;
    const Elf64_Shdr *strtab = nullptr;
    for (uint32_t i = 0; i < eh.e_shnum; ++i) {
        if (sh[i].sh_type != SHT_SYMTAB || sh[i].sh_entsize != sizeof(Elf64_Sym)) continue;
        if (sh[i].sh_link >= eh.e_shnum) continue;
        symtab = &sh[i];
        strtab = &sh[sh[i].sh_link];
        break;
    }
    if (symtab == nullptr || strtab == nullptr) return false;
    if (symtab->sh_offset + symtab->sh_size > elf.size()) return false;
    if (strtab->sh_offset + strtab->sh_size > elf.size()) return false;
    const uint32_t count = uint32_t(symtab->sh_size / sizeof(Elf64_Sym));
    LOGI("symtab: %u entries", count);
    const char *names = reinterpret_cast<const char *>(elf.data() + strtab->sh_offset);
    for (uint32_t i = 0; i < count; ++i) {
        Elf64_Sym sym {};
        memcpy(&sym, elf.data() + symtab->sh_offset + uint64_t(i) * sizeof(sym), sizeof(sym));
        if (sym.st_name == 0 || sym.st_name >= strtab->sh_size) continue;
        const char *n = names + sym.st_name;
        if (strcmp(n, name) != 0) continue;
        if (sym.st_value == 0 || sym.st_value > 0xffffffffull) continue;
        *out_va = uint32_t(sym.st_value);
        if (out_size != nullptr) *out_size = uint32_t(sym.st_size);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Locate libapp.so base address and the launcher APK path.
// ---------------------------------------------------------------------------
uintptr_t g_libapp_base = 0;
std::string g_libapp_name;

int phdr_callback(struct dl_phdr_info *info, size_t, void *) {
    const char *n = info->dlpi_name;
    if (n != nullptr && (strstr(n, "libapp") != nullptr || strstr(n, "flutter") != nullptr)) {
        LOGI("phdr: name=%s base=%p phnum=%d", n, reinterpret_cast<void *>(info->dlpi_addr),
             info->dlpi_phnum);
        if (ends_with(n, "libapp.so") && !ends_with(n, "libapp_launcher.so")) {
            g_libapp_base = uintptr_t(info->dlpi_addr);
            g_libapp_name = n;
        }
    }
    return 0;
}

std::string find_launcher_apk() {
    FILE *f = fopen("/proc/self/maps", "r");
    if (f == nullptr) return {};
    char line[1024];
    std::string found;
    while (fgets(line, sizeof(line), f) != nullptr) {
        if (strstr(line, "/com.miui.home") == nullptr || strstr(line, ".apk") == nullptr) continue;
        char *p = strchr(line, '/');
        if (p == nullptr) continue;
        char *nl = strchr(p, '\n');
        if (nl != nullptr) *nl = '\0';
        if (ends_with(p, ".apk")) {
            found = p;
            break;
        }
    }
    fclose(f);
    return found;
}

void dump_words(uintptr_t base, uint32_t va, int count) {
    for (int i = 0; i < count; i += 8) {
        char buf[256];
        int off = 0;
        for (int j = 0; j < 8 && i + j < count; ++j) {
            const uint32_t w = *reinterpret_cast<const uint32_t *>(base + va + uint32_t((i + j) * 4));
            off += snprintf(buf + off, sizeof(buf) - size_t(off), " %08x", w);
        }
        LOGI("words +%03x:%s", unsigned(i * 4), buf);
    }
}

struct MapRow {
    uintptr_t start = 0;
    uint64_t offset = 0;
};

// Map rows of `path` from /proc/self/maps (file offsets are APK-relative).
std::vector<MapRow> map_rows_for(const std::string &path) {
    std::vector<MapRow> rows;
    FILE *f = fopen("/proc/self/maps", "r");
    if (f == nullptr) return rows;
    char line[1024];
    while (fgets(line, sizeof(line), f) != nullptr) {
        unsigned long long start = 0, end = 0, offset = 0, inode = 0;
        unsigned maj = 0, min = 0;
        char perms[8] = {};
        int at = 0;
        if (sscanf(line, "%llx-%llx %7s %llx %x:%x %llu %n", &start, &end, perms, &offset, &maj,
                   &min, &inode, &at) != 7 || at <= 0) continue;
        char *p = line + at;
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        if (path == p) rows.push_back({uintptr_t(start), uint64_t(offset)});
    }
    fclose(f);
    return rows;
}

// Compute libapp.so load bias from APK-relative file offsets: ELF vaddr == file offset for
// the first LOAD segment (p_vaddr 0 / p_offset 0), so bias = map_start - (map_offset - entry).
uintptr_t bias_from_maps(const std::string &apk, uint64_t entry_offset, uint64_t entry_size) {
    uintptr_t best_start = 0;
    uint64_t best_delta = UINT64_MAX;
    for (const auto &row : map_rows_for(apk)) {
        if (row.offset < entry_offset || row.offset >= entry_offset + entry_size) continue;
        const uint64_t delta = row.offset - entry_offset;
        if (delta < best_delta) {
            best_delta = delta;
            best_start = row.start;
        }
    }
    if (best_start == 0 || best_delta == UINT64_MAX) return 0;
    const uintptr_t bias = best_start - uintptr_t(best_delta);
    LOGI("bias_from_maps: row_start=%p delta=%llu bias=%p", reinterpret_cast<void *>(best_start),
         (unsigned long long)best_delta, reinterpret_cast<void *>(bias));
    return bias;
}

bool elf_magic_at(uintptr_t addr) {
    if (addr == 0) return false;
    const uint32_t magic = *reinterpret_cast<const uint32_t *>(addr);
    return magic == 0x464c457fu;  // 0x7f 'E' 'L' 'F'
}

// ---------------------------------------------------------------------------
// Main work: patch GridController.folderGridViewCol to a fixed column count.
// ---------------------------------------------------------------------------
void apply_folder_patches(const char *loaded_name) {
    const int cols = [] {
        int v = prop_int("debug.folderprobe.columns", 4);
        return (v < 3 || v > 6) ? 4 : v;
    }();
    const bool enable = prop_int("debug.folderprobe.enable", 1) != 0;
    LOGI("apply: loaded=%s cols=%d enable=%d", loaded_name ? loaded_name : "(null)", cols,
         enable ? 1 : 0);
    if (!enable) return;

    dl_iterate_phdr(phdr_callback, nullptr);
    LOGI("apply: libapp base=%p name=%s", reinterpret_cast<void *>(g_libapp_base),
         g_libapp_name.empty() ? "(not in phdr)" : g_libapp_name.c_str());

    const std::string apk = find_launcher_apk();
    if (apk.empty()) {
        LOGE("apply: launcher apk not found in maps");
        return;
    }
    LOGI("apply: launcher apk=%s", apk.c_str());

    const int fd = open(apk.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        LOGE("apply: open apk failed errno=%d", errno);
        return;
    }
    ZipEntry entry;
    std::vector<uint8_t> compressed;
    if (!find_zip_entry(fd, "lib/arm64-v8a/libapp.so", &entry) || entry.method != 0) {
        LOGE("apply: libapp.so entry missing or compressed method=%u", entry.method);
        close(fd);
        return;
    }
    if (!read_elf_section(fd, entry.data_offset, ".gnu_debugdata", &compressed)) {
        close(fd);
        return;
    }
    close(fd);

    std::vector<uint8_t> debug;
    if (!xz_decompress(compressed, &debug)) return;

    uint32_t col_va = 0, col_size = 0;
    if (!find_symbol(debug, "GridController.folderGridViewCol", &col_va, &col_size)) {
        LOGE("apply: symbol GridController.folderGridViewCol not found");
        return;
    }
    LOGI("apply: GridController.folderGridViewCol va=%#x size=%u", col_va, col_size);

    if (g_libapp_base == 0 || !elf_magic_at(g_libapp_base)) {
        LOGW("apply: phdr base invalid (%p), trying maps",
             reinterpret_cast<void *>(g_libapp_base));
        g_libapp_base = bias_from_maps(apk, entry.data_offset, entry.size);
    }
    if (!elf_magic_at(g_libapp_base)) {
        LOGE("apply: libapp base unknown; cannot patch");
        return;
    }
    const uintptr_t site = g_libapp_base + col_va + kFolderColSiteOffset;
    const uint32_t orig = *reinterpret_cast<const uint32_t *>(site);
    LOGI("apply: columns site=%p orig=%08x", reinterpret_cast<void *>(site), orig);
    dump_words(g_libapp_base, col_va, 32);

    if (orig != kFolderColOriginalWord) {
        LOGW("apply: columns site unexpected word %08x (want %08x); skip", orig,
             kFolderColOriginalWord);
        return;
    }
    const uint32_t patched = 0xd2800000u | (uint32_t(cols * 2) << 5);  // movz x0, #(cols*2)
    const uintptr_t page = site & ~uintptr_t(4095);
    if (mprotect(reinterpret_cast<void *>(page), 4096, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("apply: mprotect failed errno=%d", errno);
        return;
    }
    *reinterpret_cast<uint32_t *>(site) = patched;
    __builtin___clear_cache(reinterpret_cast<char *>(site), reinterpret_cast<char *>(site) + 4);
    LOGI("apply: patched columns %08x -> %08x (%d cols)", orig, patched, cols);
}

void on_library_loaded(const char *name, void *handle) {
    LOGI("on_library_loaded: name=%s handle=%p", name ? name : "(null)", handle);
    if (name != nullptr && ends_with(name, "libapp.so") && !ends_with(name, "libapp_launcher.so")) {
        apply_folder_patches(name);
    }
}

}  // namespace

extern "C" __attribute__((visibility("default"))) NativeOnModuleLoaded native_init(
    const NativeApiEntries *entries) {
    LOGI("native_init: entries=%p version=%u hook=%p unhook=%p", reinterpret_cast<const void *>(entries),
         entries ? entries->version : 0, entries ? entries->hook_func : nullptr,
         entries ? entries->unhook_func : nullptr);
    return on_library_loaded;
}
