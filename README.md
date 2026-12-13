# PerApp Spoof (Zygisk, C++)

Port native dari modul LSPosed "PerApp Spoof". Spoof model device dan CPU/GPU **per aplikasi**, kini juga
di jalur native (getprop native, `glGetString` native), tanpa Xposed/LSPosed.

## Cara kerja

1. **Zygisk** memanggil `preAppSpecialize` di setiap fork app. Modul mengambil nama paket dari `nice_name`
   (hanya UID app biasa 10000-19999) lalu bertanya ke **companion** (proses root, `src/module.cpp`).
2. Companion membaca `/data/adb/perapp_spoof/apps.conf` + `profiles.conf` (`src/resolver.cpp`), lalu membalas
   payload nilai final. Paket yang tidak terdaftar: library modul langsung di-`dlclose` (tidak ada jejak).
3. `postAppSpecialize` di proses target:
   - menimpa field `android.os.Build.*` lewat JNI (`SetStaticObjectField`);
   - memasang hook native (`src/hooks.cpp`) dengan **GOT patcher buatan sendiri** (`src/elf_hook.cpp`):
     `__system_property_get/find/read/read_callback` (juga menutup `SystemProperties.get` di Java),
     `glGetString` dan `eglGetProcAddress("glGetString")`.
4. Library yang dimuat belakangan dijangkau lewat dua jalur: hook `dlsym` di `libart.so` (memicu pindai ulang
   tepat sebelum `JNI_OnLoad`) dan thread pemantau (250 ms selama ~100 dtk pertama, lalu tiap 3 dtk).

GOT patcher mendeteksi header ELF dari isi memori, jadi library yang di-map langsung dari `base.apk`
(`extractNativeLibs=false`, offset != 0) tetap terjangkau. API PLT hook bawaan Zygisk tidak bisa itu.

## Build

Butuh Android NDK r25+, cmake, zip.

    export ANDROID_NDK_HOME=/path/ke/ndk
    ./build.sh            # hasil: build/PerAppSpoof-Zygisk.zip (arm64-v8a, armeabi-v7a, x86_64, x86)

Atau GitHub Actions: taruh isi folder ini di root repo, jalankan workflow "Build Zygisk module".

Jika `include/zygisk.hpp` (rekonstruksi) tidak cocok dengan Zygisk perangkatmu, timpa dengan header resmi dari
`topjohnwu/zygisk-module-sample`. Kode lain tidak perlu diubah.

## Pasang & pakai

1. Flash zip lewat Magisk (Zygisk aktif) atau KernelSU/APatch + Zygisk Next / ReZygisk. Reboot.
2. Edit `/data/adb/perapp_spoof/apps.conf`, satu baris per app:

       com.contoh.game device=F5 cpu=sd8gen3 gpu=adreno750

   atau pakai pembantu: `su -c "sh /data/adb/perapp_spoof/spoofctl.sh add com.contoh.game device=F5 gpu=adreno750"`
   (`profiles` menampilkan KEY yang tersedia, `log` menampilkan log companion).
3. Tutup paksa app target, buka lagi. Konfigurasi dibaca setiap app dibuka, tanpa reboot.
4. Profil kustom: tambahkan baris `device|...`, `cpu|...`, `gpu|...` di `profiles.conf` (format ada di header file).
   Jangan masukkan target ke DenyList Magisk, atau Zygisk tidak akan menjalankannya sebagaimana mestinya.

Log: `logcat -s PerAppSpoof` dan `/data/adb/perapp_spoof/spoof.log` (baris MATCH/SKIP dari companion).

## Uji

Pasang app pembaca info device (mis. AIDA64 atau CPU-Z), aktifkan spoof untuk paketnya, lalu buka. Nilai Build,
getprop native dan GPU renderer harus berubah. `adb shell getprop` tetap menampilkan nilai asli (proses shell
tidak di-hook, memang begitu).

## Batasan

- Bagian yang diuji di host Linux: GOT patcher (PLT executable dengan RELRO penuh) dan resolver config.
  Seluruh source lolos syntax-check, tetapi **belum dikompilasi dengan NDK dan belum dijalankan di perangkat Android**.
- Static initializer (`.init_array`) sebuah library yang membaca properti saat `dlopen` berjalan sebelum hook terpasang.
- Pembacaan lewat syscall langsung, `dlsym` manual, `/proc/cpuinfo`, `/proc/self/maps`, dan Vulkan
  (`vkGetPhysicalDeviceProperties`) tidak ditangani.
- Hook GOT bisa dideteksi anti-cheat yang memeriksa integritas GOT/memori.
- Nilai preset diwarisi dari versi LSPosed; yang bertanda `# ~` di `profiles.conf` kurang pasti.
