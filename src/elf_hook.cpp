#include "elf_hook.hpp"
#include "log.hpp"

#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace elfhook {
namespace {

#if defined(__LP64__)
#define ELF_R_SYM(i) ELF64_R_SYM(i)
#define ELF_R_TYPE(i) ELF64_R_TYPE(i)
constexpr unsigned char kClass = ELFCLASS64;
#else
#define ELF_R_SYM(i) ELF32_R_SYM(i)
#define ELF_R_TYPE(i) ELF32_R_TYPE(i)
constexpr unsigned char kClass = ELFCLASS32;
#endif

#if defined(__aarch64__)
constexpr unsigned kGlobDat = 1025, kJumpSlot = 1026;
#elif defined(__arm__)
constexpr unsigned kGlobDat = 21, kJumpSlot = 22;
#elif defined(__x86_64__) || defined(__i386__)
constexpr unsigned kGlobDat = 6, kJumpSlot = 7;
#else
#error "arsitektur tidak didukung"
#endif

constexpr int kMaxRetry = 40;

struct Region {
    uintptr_t start, end;
    int prot;
    bool shared;
    std::string path;
};

std::mutex g_mu;
std::set<uintptr_t> g_done;            // base image yang sudah selesai
std::map<uintptr_t, int> g_retries;    // base image -> jumlah percobaan ulang

std::vector<Region> read_maps() {
    std::vector<Region> out;
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return out;
    char line[2048];
    while (fgets(line, sizeof(line), f)) {
        unsigned long s = 0, e = 0, off = 0;
        char perms[8] = {0};
        int pathpos = 0;
        if (sscanf(line, "%lx-%lx %7s %lx %*s %*s %n", &s, &e, perms, &off, &pathpos) < 4) continue;
        Region r;
        r.start = s;
        r.end = e;
        r.prot = (perms[0] == 'r' ? PROT_READ : 0) | (perms[1] == 'w' ? PROT_WRITE : 0) |
                 (perms[2] == 'x' ? PROT_EXEC : 0);
        r.shared = perms[3] == 's';
        if (pathpos > 0) {
            r.path = line + pathpos;
            while (!r.path.empty() && (r.path.back() == '\n' || r.path.back() == ' ')) r.path.pop_back();
        }
        out.push_back(std::move(r));
    }
    fclose(f);
    return out;
}

const Region* find_region(const std::vector<Region>& v, uintptr_t a) {
    for (const auto& r : v)
        if (a >= r.start && a < r.end) return &r;
    return nullptr;
}

bool skip_name(const std::string& path) {
    size_t p = path.rfind('/');
    std::string b = p == std::string::npos ? path : path.substr(p + 1);
    static const char* prefixes[] = {"libc.so", "libdl.so", "libm.so", "linker", "ld-"};
    for (const char* s : prefixes)
        if (b.compare(0, strlen(s), s) == 0) return true;
    return false;
}

bool looks_like_elf(const Region& r) {
    if (!(r.prot & PROT_READ)) return false;
    if (r.end - r.start < sizeof(ElfW(Ehdr))) return false;
    const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(r.start);
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) return false;
    if (eh->e_ident[EI_CLASS] != kClass) return false;
    if (eh->e_type != ET_DYN && eh->e_type != ET_EXEC) return false;
    if (eh->e_phentsize != sizeof(ElfW(Phdr)) || eh->e_phnum == 0) return false;
    uintptr_t phend = static_cast<uintptr_t>(eh->e_phoff) + eh->e_phnum * sizeof(ElfW(Phdr));
    return phend <= r.end - r.start;
}

// Hasil penulisan satu slot: 1 = diubah, 0 = dilewati, -1 = belum siap (coba lagi nanti)
int write_slot(uintptr_t slot, const Target& t, const std::vector<Region>& regs, const std::string& path) {
    const Region* g = find_region(regs, slot);
    if (!g || g->shared || !(g->prot & PROT_READ) || g->path != path) return 0;
    void** p = reinterpret_cast<void**>(slot);
    void* cur = *p;
    if (cur == t.replacement) return 0;
    // Nilai harus sudah berupa alamat kode. Bila belum (linker masih merelokasi image ini), tunda.
    const Region* code = find_region(regs, reinterpret_cast<uintptr_t>(cur));
    if (!code || !(code->prot & PROT_EXEC)) return -1;

    const uintptr_t ps = static_cast<uintptr_t>(sysconf(_SC_PAGESIZE));
    const uintptr_t pg = slot & ~(ps - 1);
    const bool need = !(g->prot & PROT_WRITE);
    if (need && mprotect(reinterpret_cast<void*>(pg), ps, g->prot | PROT_WRITE) != 0) return 0;
    if (t.original && !*t.original) *t.original = cur;
    __atomic_store_n(p, t.replacement, __ATOMIC_RELAXED);
    if (need) mprotect(reinterpret_cast<void*>(pg), ps, g->prot);
    return 1;
}

// Mengembalikan jumlah slot diubah; *retry = true bila ada slot yang perlu dicoba lagi.
int patch_image(const Region& first, const std::vector<Region>& regs, const Target* tg, size_t n,
                bool* retry) {
    const uintptr_t base = first.start;
    const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(base);
    const auto* ph = reinterpret_cast<const ElfW(Phdr)*>(base + eh->e_phoff);
    const uintptr_t page = static_cast<uintptr_t>(sysconf(_SC_PAGESIZE));

    bool haveLoad = false;
    uintptr_t bias = 0;
    const ElfW(Phdr)* dynph = nullptr;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && !haveLoad) {
            bias = base - (ph[i].p_vaddr & ~(page - 1)) + (ph[i].p_offset & ~(page - 1));
            haveLoad = true;
        }
        if (ph[i].p_type == PT_DYNAMIC) dynph = &ph[i];
    }
    if (!haveLoad || !dynph) return 0;

    auto readable_here = [&](uintptr_t a) {
        const Region* r = find_region(regs, a);
        return r && (r->prot & PROT_READ) && r->path == first.path;
    };

    const uintptr_t dynaddr = bias + dynph->p_vaddr;
    if (!readable_here(dynaddr)) return 0;

    uintptr_t strtab = 0, symtab = 0, rela = 0, rel = 0, jmprel = 0;
    size_t relasz = 0, relsz = 0, pltrelsz = 0;
    long pltrel = 0;
    int guard = 0;
    for (const auto* d = reinterpret_cast<const ElfW(Dyn)*>(dynaddr); d->d_tag != DT_NULL && guard < 4096;
         ++d, ++guard) {
        switch (d->d_tag) {
            case DT_STRTAB: strtab = d->d_un.d_ptr; break;
            case DT_SYMTAB: symtab = d->d_un.d_ptr; break;
            case DT_RELA: rela = d->d_un.d_ptr; break;
            case DT_RELASZ: relasz = d->d_un.d_val; break;
            case DT_REL: rel = d->d_un.d_ptr; break;
            case DT_RELSZ: relsz = d->d_un.d_val; break;
            case DT_JMPREL: jmprel = d->d_un.d_ptr; break;
            case DT_PLTRELSZ: pltrelsz = d->d_un.d_val; break;
            case DT_PLTREL: pltrel = static_cast<long>(d->d_un.d_val); break;
            default: break;
        }
    }
    // Android menyimpan offset (vaddr), glibc menulis ulang menjadi alamat absolut: tangani keduanya.
    auto fix = [&](uintptr_t p) { return p >= base ? p : bias + p; };
    if (!strtab || !symtab) return 0;
    strtab = fix(strtab);
    symtab = fix(symtab);
    if (!readable_here(strtab) || !readable_here(symtab)) return 0;

    // Pilih target yang berlaku untuk image ini.
    std::vector<const Target*> active;
    for (size_t i = 0; i < n; i++) {
        if (tg[i].only_in && first.path.find(tg[i].only_in) == std::string::npos) continue;
        active.push_back(&tg[i]);
    }
    if (active.empty()) return 0;

    int changed = 0;
    auto walk = [&](uintptr_t tab, size_t sz, bool isRela) {
        if (!tab || !sz) return;
        tab = fix(tab);
        if (!readable_here(tab)) return;
        const size_t esz = isRela ? sizeof(ElfW(Rela)) : sizeof(ElfW(Rel));
        for (size_t off = 0; off + esz <= sz; off += esz) {
            uintptr_t r_off, info;
            if (isRela) {
                const auto* r = reinterpret_cast<const ElfW(Rela)*>(tab + off);
                if (r->r_addend != 0) continue;
                r_off = r->r_offset;
                info = r->r_info;
            } else {
                const auto* r = reinterpret_cast<const ElfW(Rel)*>(tab + off);
                r_off = r->r_offset;
                info = r->r_info;
            }
            const unsigned type = ELF_R_TYPE(info);
            if (type != kGlobDat && type != kJumpSlot) continue;
            const unsigned symi = ELF_R_SYM(info);
            if (!symi) continue;
            const auto* s = reinterpret_cast<const ElfW(Sym)*>(symtab) + symi;
            if (s->st_shndx != SHN_UNDEF) continue;  // hanya simbol impor
            const char* name = reinterpret_cast<const char*>(strtab) + s->st_name;
            for (const Target* t : active) {
                if (strcmp(name, t->symbol) != 0) continue;
                int w = write_slot(bias + r_off, *t, regs, first.path);
                if (w > 0) changed += w;
                if (w < 0) *retry = true;
                break;
            }
        }
    };

    walk(rela, relasz, true);
    walk(rel, relsz, false);
    walk(jmprel, pltrelsz, pltrel == DT_RELA);
    return changed;
}

}  // namespace

int hook_new_images(const Target* targets, size_t n, uintptr_t skip_base) {
    std::lock_guard<std::mutex> lk(g_mu);
    const std::vector<Region> regs = read_maps();
    int total = 0;
    for (const Region& r : regs) {
        if (r.path.empty() || r.path[0] == '[') continue;
        if (r.start == skip_base || g_done.count(r.start)) continue;
        if (!looks_like_elf(r)) continue;
        if (skip_name(r.path)) {
            g_done.insert(r.start);
            continue;
        }
        bool retry = false;
        total += patch_image(r, regs, targets, n, &retry);
        if (retry && ++g_retries[r.start] < kMaxRetry) continue;  // coba lagi pada pemindaian berikutnya
        g_done.insert(r.start);
    }
    return total;
}

}  // namespace elfhook
