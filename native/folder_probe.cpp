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
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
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
constexpr char kProbeConfigPath[] = "/storage/emulated/0/Android/media/com.keweiya.folderprobe/config.txt";
// Tunables (also settable from the module's own SettingsActivity via config file;
// fall back to system properties when no file is readable).
std::atomic<int> g_cols{4};
std::atomic<int> g_rows{6};
std::atomic<int> g_widthmode{2};
std::atomic<int> g_hpad{0};     // horizontal padding in dp; 0 = disabled
std::atomic<int> g_rowgap{0};   // extra cell height in dp; 0 = disabled
std::atomic<double> g_folderheight{624.765};  // fixed 6-row folder grid height (measured)
std::atomic<double> g_cell_h{0.0};
std::atomic<double> g_row_spacing{0.0};
std::atomic<double> g_h6_last{0.0};
std::atomic<long long> g_restart{0};  // app-set nonce: when it changes, restart launcher
uintptr_t g_col_site = 0;
bool g_col_patched = false;
bool g_rows_patched = false;
uint32_t g_rows_base_va = 0;
int g_cols_last = -1;
int g_rows_last = -1;
int g_widthmode_last = -1;

uint64_t g_width_cave_va = 0;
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


// ---------------------------------------------------------------------------
// Width hook: trampoline for FolderConfigHandler.handle+0x32c (cell width load)
// ---------------------------------------------------------------------------
// Generated from stub.S (AArch64): saves volatile regs, calls folder_width_handler(x29),
// restores, then replays the original `ldur d0, [x29, #-0x40]` and branches back.
constexpr uint32_t kWidthStubWords[44] = { 0xa9bf7bfdu, 0xd10483ffu, 0xa90007e0u, 0xa9010fe2u, 0xa90217e4u, 0xa9031fe6u, 0xa90427e8u, 0xa9052feau, 0xa90637ecu, 0xa9073feeu, 0xa90847f0u, 0xf9004bf2u, 0xad0507e0u, 0xad060fe2u, 0xad0717e4u, 0xad081fe6u, 0xaa1d03e0u, 0xaa1c03e1u, 0xaa1b03e2u, 0x580002b0u, 0xd63f0200u, 0xad481fe6u, 0xad4717e4u, 0xad460fe2u, 0xad4507e0u, 0xf9404bf2u, 0xa94847f0u, 0xa9473feeu, 0xa94637ecu, 0xa9452feau, 0xa94427e8u, 0xa9431fe6u, 0xa94217e4u, 0xa9410fe2u, 0xa94007e0u, 0x910483ffu, 0xa8c17bfdu, 0xfc5c03a0u, 0x58000090u, 0xd61f0200u, 0x11111111u, 0x11111111u, 0x22222222u, 0x22222222u };
constexpr size_t kWidthStubSize = sizeof(kWidthStubWords);
constexpr size_t kWidthStubLitHandler = 0xa0;
constexpr size_t kWidthStubLitReturn = 0xa8;

extern "C" void folder_width_handler(uintptr_t fp, uintptr_t x28, uintptr_t x27) {
    static std::atomic<int> hits{0};
    const int n = hits.fetch_add(1, std::memory_order_relaxed);
    const double width = *reinterpret_cast<const double *>(fp - 0x40);
    const double height = *reinterpret_cast<const double *>(fp - 0x48);
    const uintptr_t config = *reinterpret_cast<const uintptr_t *>(fp - 0x18);
    double limit = 0, f2b = 0;
    uint64_t f1b = 0;
    uint32_t w7 = 0, w9 = 0, w12 = 0;
    if (config > 0x10000) {
        memcpy(&limit, reinterpret_cast<const void *>(config + 0xb), 8);
        memcpy(&f2b, reinterpret_cast<const void *>(config + 0x2b), 8);
        memcpy(&f1b, reinterpret_cast<const void *>(config + 0x1b), 8);
        memcpy(&w7, reinterpret_cast<const void *>(config + 7), 4);
        const uintptr_t x12 = (uintptr_t(w7) | (x28 << 32));
        if (x12 > 0x10000 && x12 < 0x800000000000ull) {
            memcpy(&w9, reinterpret_cast<const void *>(x12 + 0x2f), 4);
            memcpy(&w12, reinterpret_cast<const void *>(x12 + 0x17), 4);
        }
    }
    if (n < 40) LOGI("width_hook hit=%d limit=%.3f width=%.3f height=%.3f f1b=%llu f2b=%.3f w7=%u w9=%u w12=%u x28=%p",
                     n, limit, width, height, (unsigned long long)f1b, f2b, w7, w9, w12,
                     reinterpret_cast<void *>(x28));
    const int mode = g_widthmode.load();
    const int cols = g_cols.load();
    if (mode > 0 && cols >= 3 && limit > 50) {
        const double margin = (mode == 1) ? 4.0 : 12.0;
        double gap = 0.0;
        if (mode == 2) gap = 8.0;
        else if (mode == 3) gap = 32.0;
        const double avail = limit - 20.0 - 2.0 * margin;
        const double value = (avail - gap * double(cols - 1)) / double(cols);
        if (std::isfinite(value) && value > 10.0 && value < 400.0) {
            memcpy(reinterpret_cast<void *>(fp - 0x40), &value, 8);
            if (n < 40) LOGI("width_override mode=%d margin=%.1f gap=%.1f -> %.3f", mode, margin, gap, value);
        }
    }
}

uint64_t find_exec_cave(int fd, uint64_t base_off) {
    Elf64_Ehdr eh {};
    if (pread(fd, &eh, sizeof(eh), off_t(base_off)) != ssize_t(sizeof(eh))) return 0;
    if (eh.e_phnum == 0 || eh.e_phnum > 32) return 0;
    std::vector<Elf64_Phdr> ph(eh.e_phnum);
    if (pread(fd, ph.data(), eh.e_phnum * sizeof(Elf64_Phdr), off_t(base_off + eh.e_phoff)) !=
        ssize_t(eh.e_phnum * sizeof(Elf64_Phdr))) return 0;
    for (const auto &p : ph) {
        if (p.p_type != PT_LOAD || !(p.p_flags & PF_X)) continue;
        const uint64_t end = p.p_vaddr + p.p_filesz;
        const uint64_t aligned = (end + 15) & ~uint64_t(15);
        const uint64_t page_end = (end + 4095) & ~uint64_t(4095);
        if (page_end - aligned < kWidthStubSize + 16) continue;
        std::vector<uint8_t> buf(kWidthStubSize);
        if (pread(fd, buf.data(), buf.size(), off_t(base_off + aligned)) != ssize_t(buf.size()))
            continue;
        bool zero = true;
        for (uint8_t c : buf) if (c != 0) { zero = false; break; }
        if (!zero) continue;
        LOGI("cave: exec seg vaddr=%#llx filesz=%#llx end=%#llx cave_va=%#llx slack=%llu",
             (unsigned long long)p.p_vaddr, (unsigned long long)p.p_filesz,
             (unsigned long long)end, (unsigned long long)aligned,
             (unsigned long long)(page_end - aligned));
        return aligned;
    }
    return 0;
}

bool install_width_hook(uintptr_t base, uintptr_t site, uint64_t cave_va) {
    const uintptr_t cave = base + uintptr_t(cave_va);
    const uintptr_t cave_page = cave & ~uintptr_t(4095);
    if (mprotect(reinterpret_cast<void *>(cave_page), 4096, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("width hook: mprotect cave failed errno=%d", errno);
        return false;
    }
    memcpy(reinterpret_cast<void *>(cave), kWidthStubWords, kWidthStubSize);
    const uint64_t handler = reinterpret_cast<uint64_t>(reinterpret_cast<uintptr_t>(&folder_width_handler));
    const uint64_t ret = uint64_t(site + 4);
    memcpy(reinterpret_cast<void *>(cave + kWidthStubLitHandler), &handler, 8);
    memcpy(reinterpret_cast<void *>(cave + kWidthStubLitReturn), &ret, 8);
    __builtin___clear_cache(reinterpret_cast<char *>(cave), reinterpret_cast<char *>(cave) + kWidthStubSize);

    const int64_t delta = int64_t(cave) - int64_t(site);
    if ((delta & 3) != 0 || delta > 0x7fffffc || delta < -0x8000000) {
        LOGE("width hook: branch out of range site=%p cave=%p delta=%lld",
             reinterpret_cast<void *>(site), reinterpret_cast<void *>(cave), (long long)delta);
        return false;
    }
    const uint32_t branch = 0x14000000u | (uint32_t((delta >> 2) & 0x03ffffff));
    const uintptr_t site_page = site & ~uintptr_t(4095);
    if (mprotect(reinterpret_cast<void *>(site_page), 4096, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("width hook: mprotect site failed errno=%d", errno);
        return false;
    }
    *reinterpret_cast<uint32_t *>(site) = branch;
    __builtin___clear_cache(reinterpret_cast<char *>(site), reinterpret_cast<char *>(site) + 4);
    LOGI("width hook installed site=%p -> cave=%p branch=%08x handler=%p ret=%p",
         reinterpret_cast<void *>(site), reinterpret_cast<void *>(cave), branch,
         reinterpret_cast<void *>(handler), reinterpret_cast<void *>(ret));
    return true;
}


// ---------------------------------------------------------------------------
// Viewport height clamp bypass: calGridViewportHeight+0x98 b.ne -> nop.
// Returns the computed grid height directly (no fmin with the clamp field),
// so a 4-column folder can show all of its rows.
// ---------------------------------------------------------------------------
void bypass_viewport_clamp(const std::vector<uint8_t> &debug) {
    uint32_t va = 0, size = 0;
    if (!find_symbol(debug, "FolderGridViewGetxController.calGridViewportHeight", &va, &size)) {
        LOGW("viewport: symbol not found");
        return;
    }
    LOGI("viewport: va=%#x size=%u", va, size);
    if (size <= 0x98) { LOGW("viewport: function too small (%u)", size); return; }
    const uintptr_t site = g_libapp_base + va + 0x98;
    const uint32_t orig = *reinterpret_cast<const uint32_t *>(site);
    LOGI("viewport: clamp branch site=%p orig=%08x", reinterpret_cast<void *>(site), orig);
    if (orig != 0x540000a1u) {
        LOGW("viewport: unexpected branch word %08x; skip", orig);
        return;
    }
    if (mprotect(reinterpret_cast<void *>(site & ~uintptr_t(4095)), 4096,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("viewport: mprotect failed errno=%d", errno);
        return;
    }
    *reinterpret_cast<uint32_t *>(site) = 0xd503201fu;  // nop
    __builtin___clear_cache(reinterpret_cast<char *>(site), reinterpret_cast<char *>(site) + 4);
    LOGI("viewport: clamp branch patched to nop");
}


// ---------------------------------------------------------------------------
// Row cap: calGridHeight hard-codes 4/5 rows on phones. Lift the caps to
// debug.folderprobe.rows (default 6) by rewriting the immediate constants.
// ---------------------------------------------------------------------------
struct WordPatch { uint32_t off; uint32_t expect; uint32_t value; const char *what; };

uint32_t mov_imm_word(uint32_t reg, uint32_t imm) {
    return 0xd2800000u | ((imm & 0xfff) << 5) | (reg & 0x1f);
}

void patch_row_caps(const std::vector<uint8_t> &debug) {
    const int rows = g_rows.load();
    uint32_t va = 0, size = 0;
    if (!find_symbol(debug, "FolderGridViewGetxController.calGridHeight", &va, &size)) {
        LOGW("rowcap: calGridHeight symbol not found");
        return;
    }
    LOGI("rowcap: calGridHeight va=%#x size=%u rows=%d", va, size, rows);
    g_rows_base_va = va;
    g_rows_patched = true;
    g_rows_last = rows;
    // fmov d1, #N.0 encodings for N=3..8 (assembled with GNU as).
    static const uint32_t kFmovRows[6] = {
        0x1e611001u, 0x1e621001u, 0x1e629001u, 0x1e631001u, 0x1e639001u, 0x1e641001u};
    const uint32_t fmov_rows = kFmovRows[rows - 3];
    // Source offsets verified against libapp 8.11.02 (Hex-Rays/objdump):
    //  +0x558 mov x3, #8      (Smi 4: min clamp)
    //  +0x574 mov x0, #4      (path row count)
    //  +0x774 fmov d1, #5.0   (height-of-N-rows comparison)
    //  +0x7a0 mov x0, #4      (insufficient space)
    //  +0x7a8 mov x0, #5      (enough space)
    //  +0x7b8 mov x0, #5      (4th path)
    struct { uint32_t off; uint32_t expect; uint32_t value; const char *what; } patches[] = {
        {0x558, 0xd2800103u, mov_imm_word(3, uint32_t(rows * 2)), "min clamp Smi"},
        {0x574, 0xd2800080u, mov_imm_word(0, uint32_t(rows)), "rows path A"},
        {0x774, 0x1e629001u, fmov_rows, "fmov rows compare"},
        {0x7a0, 0xd2800080u, mov_imm_word(0, uint32_t(rows)), "rows path B"},
        {0x7a8, 0xd28000a0u, mov_imm_word(0, uint32_t(rows)), "rows path C"},
        {0x7b8, 0xd28000a0u, mov_imm_word(0, uint32_t(rows)), "rows path D"},
    };
    for (auto &pt : patches) {
        const uintptr_t site = g_libapp_base + va + pt.off;
        const uint32_t cur = *reinterpret_cast<const uint32_t *>(site);
        if (cur != pt.expect) {
            LOGW("rowcap: %s @ +%#x unexpected %08x (want %08x); skip", pt.what, pt.off, cur, pt.expect);
            continue;
        }
        if (mprotect(reinterpret_cast<void *>(site & ~uintptr_t(4095)), 4096,
                     PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
            LOGE("rowcap: mprotect failed errno=%d", errno);
            continue;
        }
        *reinterpret_cast<uint32_t *>(site) = pt.value;
        __builtin___clear_cache(reinterpret_cast<char *>(site), reinterpret_cast<char *>(site) + 4);
        LOGI("rowcap: %s +%#x %08x -> %08x", pt.what, pt.off, cur, pt.value);
    }
}


int clamp_int(int v, int lo, int hi, int def) { return (v < lo || v > hi) ? def : v; }

// Parse "key=value" lines from the UI config file; returns false when unreadable.
bool read_ui_config() {
    FILE *f = fopen(kProbeConfigPath, "r");
    if (f == nullptr) return false;
    char buf[512] = {};
    const size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0) return false;
    int cols = -1, rows = -1, wm = -1, hp = -1, rg = -999;
    long long restart = -1;
    double fheight = -1.0;
    std::string text(buf, n);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        std::string line = text.substr(pos, eol - pos);
        pos = eol + 1;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = line.substr(0, eq), val = line.substr(eq + 1);
        if (!val.empty() && val.back() == '\r') val.pop_back();
        if (key == "columns") cols = atoi(val.c_str());
        else if (key == "rows") rows = atoi(val.c_str());
        else if (key == "widthmode") wm = atoi(val.c_str());
        else if (key == "hpad") hp = atoi(val.c_str());
        else if (key == "rowgap") rg = atoi(val.c_str());
        else if (key == "restart") restart = atoll(val.c_str());
        else if (key == "folderheight") fheight = atof(val.c_str());
    }
    LOGI("uiconfig: parsed columns=%d rows=%d widthmode=%d", cols, rows, wm);
    if (cols > 0) g_cols.store(clamp_int(cols, 3, 6, 4));
    // rows fixed at 6 (folder height fixed to the 6-row height in the screenshot)
    (void) rows;
    if (wm > 0) g_widthmode.store(clamp_int(wm, 0, 4, 2));
    if (hp >= 0) g_hpad.store(clamp_int(hp, 0, 50, 0));
    if (rg != -999) g_rowgap.store(clamp_int(rg, -60, 60, 0));
    if (restart >= 0) g_restart.store(restart);
    if (fheight >= 0.0) g_folderheight.store(fheight);
    return true;
}

void load_tunables() {
    if (read_ui_config()) return;
    g_cols.store(clamp_int(prop_int("debug.folderprobe.columns", 4), 3, 6, 4));
    g_rows.store(6);
    g_widthmode.store(clamp_int(prop_int("debug.folderprobe.widthmode", 2), 0, 4, 2));
    g_hpad.store(clamp_int(prop_int("debug.folderprobe.hpad", 0), 0, 50, 0));
    g_rowgap.store(clamp_int(prop_int("debug.folderprobe.rowgap", 0), -60, 60, 0));
    LOGI("uiconfig: missing; props columns=%d rows=%d widthmode=%d", g_cols.load(), g_rows.load(),
         g_widthmode.load());
}

void write_patch_word(uintptr_t site, uint32_t value) {
    if (mprotect(reinterpret_cast<void *>(site & ~uintptr_t(4095)), 4096,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return;
    *reinterpret_cast<uint32_t *>(site) = value;
    __builtin___clear_cache(reinterpret_cast<char *>(site), reinterpret_cast<char *>(site) + 4);
}

// Re-apply the runtime values to already-located patch sites (called from the watcher).
void reapply_tunables() {
    const int cols = g_cols.load(), rows = g_rows.load();
    if (g_col_patched && cols != g_cols_last) {
        write_patch_word(g_col_site, 0xd2800000u | (uint32_t(cols * 2) << 5));
        g_cols_last = cols;
        LOGI("uiwatch: columns -> %d", cols);
    }
    if (g_rows_patched && rows != g_rows_last) {
        static const uint32_t kFmovRows[6] = {
            0x1e611001u, 0x1e621001u, 0x1e629001u, 0x1e631001u, 0x1e639001u, 0x1e641001u};
        const uint32_t base = g_rows_base_va;
        write_patch_word(g_libapp_base + base + 0x558, mov_imm_word(3, uint32_t(rows * 2)));
        write_patch_word(g_libapp_base + base + 0x574, mov_imm_word(0, uint32_t(rows)));
        write_patch_word(g_libapp_base + base + 0x774, kFmovRows[rows - 3]);
        write_patch_word(g_libapp_base + base + 0x7a0, mov_imm_word(0, uint32_t(rows)));
        write_patch_word(g_libapp_base + base + 0x7a8, mov_imm_word(0, uint32_t(rows)));
        write_patch_word(g_libapp_base + base + 0x7b8, mov_imm_word(0, uint32_t(rows)));
        g_rows_last = rows;
        LOGI("uiwatch: rows -> %d", rows);
    }
    if (g_widthmode_last != -1 && g_widthmode.load() != g_widthmode_last) {
        g_widthmode_last = g_widthmode.load();
        LOGI("uiwatch: widthmode -> %d", g_widthmode_last);
    }
}

void start_ui_watcher() {
    std::thread([] {
        long long restart_seen = -1;
        bool primed = false;
        for (;;) {
            sleep(1);
            if (g_col_patched || g_rows_patched) {
                read_ui_config();
                reapply_tunables();
                const long long r = g_restart.load();
                if (!primed) { primed = true; restart_seen = r; continue; }
                if (r != restart_seen) {
                    restart_seen = r;
                    LOGI("uiwatch: restart nonce %lld -> restarting launcher", r);
                    kill(getpid(), SIGTERM);
                    return;
                }
            }
        }
    }).detach();
}


// ---------------------------------------------------------------------------
// Horizontal padding hook (folderGridOuterHorizontalPadding / folderGridPaddingLeft)
// and row spacing hook (folderCellHeight): light trampolines that call a C
// handler for the returned double.
// ---------------------------------------------------------------------------
constexpr uint32_t kPadStubWords[16] = {0xd10083ffu, 0xa9007befu, 0xf9000be0u, 0x58000130u, 0xd63f0200u, 0xf9400be0u, 0xa9407befu, 0x910083ffu, 0xfc007000u, 0x580000b0u, 0xd61f0200u, 0xd503201fu, 0x11111111u, 0x11111111u, 0x22222222u, 0x22222222u};
constexpr uint32_t kCellHStubWords[14] = {0xd10083ffu, 0xa9007befu, 0xfc407020u, 0xaa0103e0u, 0x580000d0u, 0xd63f0200u, 0xa9407befu, 0x910083ffu, 0x58000090u, 0xd61f0200u, 0x11111111u, 0x11111111u, 0x22222222u, 0x22222222u};
constexpr uint32_t kSturD0X0Off7 = 0xfc007000u;
constexpr uint32_t kLdurD0X1Off7 = 0xfc407020u;

extern "C" double pad_hook_handler(void *obj, double orig) {
    static std::atomic<int> hits{0};
    const int hp = g_hpad.load();
    if (hp <= 0) return orig;
    const int n = hits.fetch_add(1, std::memory_order_relaxed);
    if (n < 8) LOGI("pad_hook hit=%d orig=%.3f -> %d", n, orig, hp);
    return double(hp);
}

extern "C" double cellh_hook_handler(void *obj, double orig) {
    g_cell_h.store(orig);
    return orig;
}

bool install_word_stub(uintptr_t site, uint32_t expect, const uint32_t *words, size_t nwords,
                       size_t lit_handler_off, size_t lit_ret_off, uintptr_t handler,
                       uintptr_t cave) {
    const uint32_t cur = *reinterpret_cast<const uint32_t *>(site);
    if (cur != expect) {
        LOGW("stub: site=%p unexpected %08x (want %08x); skip",
             reinterpret_cast<void *>(site), cur, expect);
        return false;
    }
    if (mprotect(reinterpret_cast<void *>(cave & ~uintptr_t(4095)), 4096,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("stub: mprotect cave failed errno=%d", errno);
        return false;
    }
    memcpy(reinterpret_cast<void *>(cave), words, nwords * 4);
    const uint64_t h = uint64_t(handler);
    const uint64_t r = uint64_t(site + 4);
    memcpy(reinterpret_cast<void *>(cave + lit_handler_off), &h, 8);
    memcpy(reinterpret_cast<void *>(cave + lit_ret_off), &r, 8);
    __builtin___clear_cache(reinterpret_cast<char *>(cave), reinterpret_cast<char *>(cave) + nwords * 4);
    const int64_t delta = int64_t(cave) - int64_t(site);
    if ((delta & 3) != 0 || delta > 0x7fffffc || delta < -0x8000000) {
        LOGE("stub: branch out of range"); return false;
    }
    const uint32_t branch = 0x14000000u | uint32_t((delta >> 2) & 0x03ffffff);
    if (mprotect(reinterpret_cast<void *>(site & ~uintptr_t(4095)), 4096,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("stub: mprotect site failed errno=%d", errno); return false;
    }
    *reinterpret_cast<uint32_t *>(site) = branch;
    __builtin___clear_cache(reinterpret_cast<char *>(site), reinterpret_cast<char *>(site) + 4);
    LOGI("stub: hooked site=%p -> cave=%p handler=%p", reinterpret_cast<void *>(site),
         reinterpret_cast<void *>(cave), reinterpret_cast<void *>(handler));
    return true;
}


// ---------------------------------------------------------------------------
// Row spacing: hook the three stores of the row-spacing field (+0x3b) in
// FolderGridViewGetxController.calItemSpacing. Both layout and the open/close
// animation read this field, so a consistent delta keeps them aligned.
// ---------------------------------------------------------------------------
constexpr uint32_t kRowSp0Words[16] = {0xd10083ffu, 0xa9007befu, 0xf9000be0u, 0x58000130u, 0xd63f0200u, 0xf9400be0u, 0xa9407befu, 0x910083ffu, 0xfc03b000u, 0x580000b0u, 0xd61f0200u, 0xd503201fu, 0x11111111u, 0x11111111u, 0x22222222u, 0x22222222u};
constexpr uint32_t kRowSp1Words[16] = {0xd10083ffu, 0xa9007befu, 0xf9000be1u, 0xaa0103e0u, 0x58000110u, 0xd63f0200u, 0xf9400be1u, 0xa9407befu, 0x910083ffu, 0xfc03b020u, 0x58000090u, 0xd61f0200u, 0x11111111u, 0x11111111u, 0x22222222u, 0x22222222u};

extern "C" double rowsp_hook_handler(void *base, double orig) {
    const int rg = g_rowgap.load();
    if (rg == 0) return orig;
    double v = orig + double(rg);
    if (v < 0.0) v = 0.0;
    g_row_spacing.store(v);
    static std::atomic<int> hits{0};
    const int n = hits.fetch_add(1, std::memory_order_relaxed);
    if (n < 8) LOGI("rowsp hit=%d orig=%.3f -> %.3f (delta %d)", n, orig, v, rg);
    return v;
}

void install_row_spacing_hooks(const std::vector<uint8_t> &debug) {
    if (g_width_cave_va == 0) return;
    uint32_t va = 0, sz = 0;
    if (!find_symbol(debug, "FolderGridViewGetxController.calItemSpacing", &va, &sz)) {
        LOGW("rowsp: calItemSpacing symbol not found");
        return;
    }
    LOGI("rowsp: calItemSpacing va=%#x size=%u", va, sz);
    const uintptr_t cave0 = g_libapp_base + g_width_cave_va;
    struct { uint32_t off; uint32_t expect; bool x1; } sites[] = {
        {0xdc, 0xfc03b000u, false},   // stur d0, [x0, #0x3b]
        {0x100, 0xfc03b020u, true},   // stur d0, [x1, #0x3b]
        {0x118, 0xfc03b020u, true},   // stur d0, [x1, #0x3b]
    };
    int slot = 0;
    for (auto &st : sites) {
        const uintptr_t site = g_libapp_base + va + st.off;
        const uintptr_t cave = cave0 + 0x300 + uintptr_t(slot) * 0x80;
        bool ok = st.x1
            ? install_word_stub(site, st.expect, kRowSp1Words, 16, 0x30, 0x38,
                                reinterpret_cast<uintptr_t>(&rowsp_hook_handler), cave)
            : install_word_stub(site, st.expect, kRowSp0Words, 16, 0x30, 0x38,
                                reinterpret_cast<uintptr_t>(&rowsp_hook_handler), cave);
        if (ok) LOGI("rowsp: hooked store at +%#x", st.off);
        ++slot;
    }
}

void install_padding_and_rowgap_hooks(const std::vector<uint8_t> &debug, bool with_rowgap) {
    if (g_width_cave_va == 0) { LOGW("pad/rowgap: no cave"); return; }
    const uintptr_t cave0 = g_libapp_base + g_width_cave_va;
    struct { const char *sym; uint32_t expect; } pads[] = {
        {"FolderGridViewGetxController.folderGridOuterHorizontalPadding", kSturD0X0Off7},
        {"FolderGridViewGetxController.folderGridPaddingLeft", kSturD0X0Off7},
    };
    int slot = 0;
    for (auto &pd : pads) {
        uint32_t va = 0, sz = 0;
        if (!find_symbol(debug, pd.sym, &va, &sz)) { LOGW("pad: %s missing", pd.sym); continue; }
        const uintptr_t site = g_libapp_base + va + 0x90;
        uintptr_t cave = cave0 + 0x200 + uintptr_t(slot) * 0x80;
        if (install_word_stub(site, pd.expect, kPadStubWords, 16, 0x30, 0x38,
                              reinterpret_cast<uintptr_t>(&pad_hook_handler), cave)) {
            LOGI("pad: %s hooked (site +0x90)", pd.sym);
        }
        ++slot;
    }
    uint32_t va = 0, sz = 0;
    if (!with_rowgap) return;
    if (!find_symbol(debug, "FolderGridViewGetxController.folderCellHeight", &va, &sz)) {
        LOGW("rowgap: folderCellHeight missing");
        return;
    }
    const uintptr_t site = g_libapp_base + va + 0x64;
    const uintptr_t cave = cave0 + 0x200 + 0x80 * 2;
    if (install_word_stub(site, kLdurD0X1Off7, kCellHStubWords, 14, 0x28, 0x30,
                          reinterpret_cast<uintptr_t>(&cellh_hook_handler), cave)) {
        LOGI("rowgap: folderCellHeight hooked (site +0x64)");
    }
}


// ---------------------------------------------------------------------------
// Fixed folder grid height: override the double returned by
// FolderGridViewGetxController.calGridHeight (>0 in config, dp). The hook
// replaces both ret instructions with a trampoline that calls the C handler.
// ---------------------------------------------------------------------------
constexpr uint32_t kGridHeightStubWords[10] = {0xd10083ffu, 0xa9007befu, 0x580000d0u, 0xd63f0200u, 0xa9407befu, 0x910083ffu, 0xd65f03c0u, 0xd503201fu, 0x11111111u, 0x11111111u};

extern "C" double gridheight_handler(double orig) {
    static std::atomic<int> hits{0};
    static std::atomic<double> frozen{-1.0};
    const int n = hits.fetch_add(1, std::memory_order_relaxed);
    if (orig > 1.0) g_h6_last.store(orig);
    double fixed = g_folderheight.load();
    if (fixed <= 1.0) {
        // No explicit value: freeze the very first computed height (the current
        // default look) so later row-spacing changes cannot alter folder height.
        double cur = frozen.load();
        if (cur <= 1.0 && orig > 1.0) {
            frozen.store(orig);
            cur = orig;
            LOGI("gridheight: frozen default folder height = %.3f", orig);
        }
        fixed = cur;
    }
    if (n < 12) LOGI("gridheight hit=%d orig=%.3f fixed=%.3f", n, orig, fixed);
    return fixed > 1.0 ? fixed : orig;
}

void install_grid_height_override(const std::vector<uint8_t> &debug) {
    if (g_width_cave_va == 0) return;
    uint32_t va = 0, sz = 0;
    if (!find_symbol(debug, "FolderGridViewGetxController.calGridHeight", &va, &sz)) return;
    const uint32_t offs[] = {0x8ed1bc - 0x8ec828, 0x8ed424 - 0x8ec828};
    int slot = 0;
    for (uint32_t off : offs) {
        const uintptr_t site = g_libapp_base + va + off;
        const uint32_t cur = *reinterpret_cast<const uint32_t *>(site);
        if (cur != 0xd65f03c0u) { LOGW("gridheight: ret site +%#x word %08x unexpected", off, cur); continue; }
        const uintptr_t cave = g_libapp_base + g_width_cave_va + 0x600 + uintptr_t(slot) * 0x60;
        if (mprotect(reinterpret_cast<void *>(cave & ~uintptr_t(4095)), 4096,
                     PROT_READ | PROT_WRITE | PROT_EXEC) != 0) continue;
        memcpy(reinterpret_cast<void *>(cave), kGridHeightStubWords, sizeof(kGridHeightStubWords));
        const uint64_t h = uint64_t(reinterpret_cast<uintptr_t>(&gridheight_handler));
        memcpy(reinterpret_cast<void *>(cave + 0x20), &h, 8);
        __builtin___clear_cache(reinterpret_cast<char *>(cave), reinterpret_cast<char *>(cave) + sizeof(kGridHeightStubWords));
        const int64_t delta = int64_t(cave) - int64_t(site);
        if ((delta & 3) != 0 || delta > 0x7fffffc || delta < -0x8000000) continue;
        const uint32_t br = 0x14000000u | uint32_t((delta >> 2) & 0x03ffffff);
        if (mprotect(reinterpret_cast<void *>(site & ~uintptr_t(4095)), 4096,
                     PROT_READ | PROT_WRITE | PROT_EXEC) != 0) continue;
        *reinterpret_cast<uint32_t *>(site) = br;
        __builtin___clear_cache(reinterpret_cast<char *>(site), reinterpret_cast<char *>(site) + 4);
        LOGI("gridheight: hooked ret +%#x -> fixed height override", off);
        ++slot;
    }
}


// ---------------------------------------------------------------------------
// Keep the folder at exactly 6 visible rows even when the row spacing is
// negative: in FolderGridView._buildScrollableGrid the BL to
// FolderInfoModel.getCount is replaced by a trampoline that clamps the count
// to 24 (6 rows * 4 columns). Only the grid builder is affected; the folder
// model (and tap-to-close logic) still uses the real count.
// ---------------------------------------------------------------------------
constexpr uint32_t kGcDynStubWords[14] = {0xd10083ffu, 0xa9007befu, 0x58000110u, 0xd63f0200u, 0x58000110u, 0xd63f0200u, 0xa9407befu, 0x910083ffu, 0xd65f03c0u, 0xd503201fu, 0x11111111u, 0x11111111u, 0x22222222u, 0x22222222u};

extern "C" long gridcount_clamp(long count) {
    const double h = g_cell_h.load();
    const double sp = g_row_spacing.load();
    double h6 = g_h6_last.load();
    const double H = g_folderheight.load();
    int rows = 6;
    if (h > 1.0 && sp >= 0.0 && h6 > 1.0) {
        const double pitch = h + sp;
        if (pitch > 1.0) {
            const int fit = 6 + int((H - h6) / pitch);
            rows = fit < 3 ? 3 : (fit > 8 ? 8 : fit);
        }
    }
    const long limit = long(rows) * long(g_cols.load());
    static std::atomic<int> hits{0};
    const int n = hits.fetch_add(1, std::memory_order_relaxed);
    if (n < 8) LOGI("gridcount: count=%ld h=%.3f sp=%.3f h6=%.3f -> rows=%d limit=%ld", count, h, sp, h6, rows, limit);
    return count > limit ? limit : count;
}

void install_grid_count_clamp(const std::vector<uint8_t> &debug) {
    if (g_width_cave_va == 0) return;
    uint32_t va = 0, sz = 0;
    if (!find_symbol(debug, "FolderGridView._buildScrollableGrid", &va, &sz)) {
        LOGW("gridcount: _buildScrollableGrid missing");
        return;
    }
    const uintptr_t site = g_libapp_base + va + (0x146fe10 - 0x146fbd8);
    const uint32_t cur = *reinterpret_cast<const uint32_t *>(site);
    if (cur != 0x97d1dd56u) { LOGW("gridcount: unexpected word %08x; skip", cur); return; }
    const uintptr_t cave = g_libapp_base + g_width_cave_va + 0x500;
    if (mprotect(reinterpret_cast<void *>(cave & ~uintptr_t(4095)), 4096,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return;
    memcpy(reinterpret_cast<void *>(cave), kGcDynStubWords, sizeof(kGcDynStubWords));
    const uint64_t getcount = uint64_t(g_libapp_base + 0x8e7368);
    const uint64_t clamp_fn = uint64_t(reinterpret_cast<uintptr_t>(&gridcount_clamp));
    memcpy(reinterpret_cast<void *>(cave + 0x28), &getcount, 8);
    memcpy(reinterpret_cast<void *>(cave + 0x30), &clamp_fn, 8);
    __builtin___clear_cache(reinterpret_cast<char *>(cave), reinterpret_cast<char *>(cave) + sizeof(kGcDynStubWords));
    const int64_t delta = int64_t(cave) - int64_t(site);
    if ((delta & 3) != 0 || delta > 0x7fffffc || delta < -0x8000000) return;
    const uint32_t bl = 0x94000000u | uint32_t((delta >> 2) & 0x03ffffff);
    if (mprotect(reinterpret_cast<void *>(site & ~uintptr_t(4095)), 4096,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return;
    *reinterpret_cast<uint32_t *>(site) = bl;
    __builtin___clear_cache(reinterpret_cast<char *>(site), reinterpret_cast<char *>(site) + 4);
    LOGI("gridcount: hooked getCount call -> dynamic rows-fit clamp");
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
    load_tunables();
    const int cols = g_cols.load();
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
    if (g_width_cave_va == 0) g_width_cave_va = find_exec_cave(fd, entry.data_offset);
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
    g_col_site = site;
    g_col_patched = true;
    g_cols_last = cols;
    LOGI("apply: patched columns %08x -> %08x (%d cols)", orig, patched, cols);

    // Second patch: cell-width hook at FolderConfigHandler.handle+0x32c.
    uint32_t width_va = 0, width_size = 0;
    if (!find_symbol(debug, "FolderConfigHandler.handle", &width_va, &width_size)) {
        LOGW("apply: FolderConfigHandler.handle symbol not found; width hook skipped");
        return;
    }
    LOGI("apply: FolderConfigHandler.handle va=%#x size=%u", width_va, width_size);
    const uintptr_t width_site = g_libapp_base + width_va + 0x32c;
    const uint32_t width_orig = *reinterpret_cast<const uint32_t *>(width_site);
    LOGI("apply: width site=%p orig=%08x", reinterpret_cast<void *>(width_site), width_orig);
    if (width_orig != 0xfc5c03a0u) {
        LOGW("apply: width site unexpected word %08x; skip", width_orig);
        return;
    }
    if (g_width_cave_va != 0) {
        install_width_hook(g_libapp_base, width_site, g_width_cave_va);
    } else {
        LOGW("apply: no exec cave found; width hook skipped");
    }

    // Show all folder rows: bypass the viewport height clamp and lift row caps.
    bypass_viewport_clamp(debug);
    patch_row_caps(debug);
    install_padding_and_rowgap_hooks(debug, /*with_rowgap=*/true);
    // Row spacing is user adjustable again via the 0x3b field hook.
    install_row_spacing_hooks(debug);
    install_grid_height_override(debug);
    install_grid_count_clamp(debug);
    static std::atomic<bool> watcher_started{false};
    if (!watcher_started.exchange(true)) start_ui_watcher();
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
