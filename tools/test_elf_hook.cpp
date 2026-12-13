// Uji host (glibc): memastikan GOT hooker bekerja pada PLT executable, termasuk RELRO penuh.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "../src/elf_hook.hpp"

static char* (*orig_getenv)(const char*) = nullptr;
static char* my_getenv(const char* n) {
    if (n && !strcmp(n, "PERAPP_TEST")) return (char*)"spoofed";
    return orig_getenv(n);
}

int main() {
    setenv("PERAPP_TEST", "real", 1);
    printf("sebelum : %s\n", getenv("PERAPP_TEST"));
    elfhook::Target t{"getenv", (void*)my_getenv, (void**)&orig_getenv, nullptr};
    int n = elfhook::hook_new_images(&t, 1, 0);
    printf("slot diubah: %d\n", n);
    printf("sesudah : %s\n", getenv("PERAPP_TEST"));
    printf("lain    : %s\n", getenv("HOME") ? "HOME tetap terbaca" : "HOME hilang!");
    int n2 = elfhook::hook_new_images(&t, 1, 0);
    printf("pemindaian ulang: %d (harus 0)\n", n2);
    return strcmp(getenv("PERAPP_TEST"), "spoofed") == 0 ? 0 : 1;
}
