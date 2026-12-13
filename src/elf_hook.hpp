#pragma once
#include <cstddef>
#include <cstdint>

namespace elfhook {

struct Target {
    const char* symbol;       // nama simbol impor yang dialihkan
    void* replacement;        // fungsi pengganti
    void** original;          // diisi dengan nilai slot GOT asli (fungsi tujuan sebenarnya)
    const char* only_in;      // bila tidak null: hanya image yang path-nya memuat substring ini
};

// Memindai /proc/self/maps, lalu untuk setiap image ELF yang sudah termuat dan belum pernah diproses
// mengganti slot GOT (GLOB_DAT / JUMP_SLOT) yang mengimpor simbol target. Image di dalam APK
// (offset != 0) ikut terjangkau karena header ELF dideteksi dari isi memori, bukan dari inode.
// Mengembalikan jumlah slot yang diubah pada pemanggilan ini. Aman dipanggil dari banyak thread.
int hook_new_images(const Target* targets, size_t n, uintptr_t skip_base);

}  // namespace elfhook
