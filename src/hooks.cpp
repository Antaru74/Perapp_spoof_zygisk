#include "hooks.hpp"

#include <dlfcn.h>
#include <time.h>

#include <cstdint>
#include <cstring>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

#include "elf_hook.hpp"
#include "log.hpp"

namespace spoof {
namespace {

constexpr size_t kPropValueMax = 92;  // PROP_VALUE_MAX
constexpr unsigned kGlVendor = 0x1F00;
constexpr unsigned kGlRenderer = 0x1F01;

HookConfig* g_cfg = nullptr;
uintptr_t g_self = 0;
std::vector<elfhook::Target> g_targets;

using get_fn = int (*)(const char*, char*);
using cb_fn = void (*)(void*, const char*, const char*, uint32_t);
using read_cb_fn = void (*)(const void*, cb_fn, void*);
using find_fn = const void* (*)(const char*);
using read_fn = int (*)(const void*, char*, char*);
using gl_fn = const unsigned char* (*)(unsigned);
using egl_fn = void* (*)(const char*);
using dlsym_fn = void* (*)(void*, const char*);

get_fn o_get = nullptr;
read_cb_fn o_read_cb = nullptr;
find_fn o_find = nullptr;
read_fn o_read = nullptr;
gl_fn o_gl = nullptr;
egl_fn o_egl = nullptr;
dlsym_fn o_dlsym = nullptr;

std::mutex g_pi_mu;
std::unordered_map<const void*, std::string> g_pi;  // prop_info* -> nama (hanya properti yang dipalsukan)

const std::string* fake_prop(const char* name) {
    if (!name) return nullptr;
    auto it = g_cfg->props.find(name);
    return it == g_cfg->props.end() ? nullptr : &it->second;
}

// ---- jalur properti native: __system_property_get / find+read / read_callback ----

int h_property_get(const char* name, char* value) {
    if (const std::string* v = fake_prop(name)) {
        if (value) {
            size_t n = v->size() < kPropValueMax - 1 ? v->size() : kPropValueMax - 1;
            memcpy(value, v->data(), n);
            value[n] = '\0';
        }
        return static_cast<int>(v->size() < kPropValueMax - 1 ? v->size() : kPropValueMax - 1);
    }
    return o_get(name, value);
}

struct CbCtx {
    cb_fn cb;
    void* cookie;
};

void cb_trampoline(void* cookie, const char* name, const char* value, uint32_t serial) {
    auto* c = static_cast<CbCtx*>(cookie);
    if (const std::string* v = fake_prop(name)) {
        c->cb(c->cookie, name, v->c_str(), serial);
        return;
    }
    c->cb(c->cookie, name, value, serial);
}

void h_read_callback(const void* pi, cb_fn cb, void* cookie) {
    CbCtx c{cb, cookie};
    o_read_cb(pi, cb_trampoline, &c);
}

const void* h_find(const char* name) {
    const void* pi = o_find(name);
    if (pi && fake_prop(name)) {
        std::lock_guard<std::mutex> lk(g_pi_mu);
        g_pi[pi] = name;
    }
    return pi;
}

int h_read(const void* pi, char* name, char* value) {
    int r = o_read(pi, name, value);
    std::string key;
    {
        std::lock_guard<std::mutex> lk(g_pi_mu);
        auto it = g_pi.find(pi);
        if (it != g_pi.end()) key = it->second;
    }
    if (key.empty() && name && name[0]) key = name;
    if (!key.empty() && value) {
        if (const std::string* v = fake_prop(key.c_str())) {
            size_t n = v->size() < kPropValueMax - 1 ? v->size() : kPropValueMax - 1;
            memcpy(value, v->data(), n);
            value[n] = '\0';
            return static_cast<int>(n);
        }
    }
    return r;
}

// ---- GL: glGetString (dipanggil langsung, lewat android.opengl, atau lewat eglGetProcAddress) ----

const unsigned char* h_glGetString(unsigned name) {
    if (name == kGlRenderer && !g_cfg->renderer.empty())
        return reinterpret_cast<const unsigned char*>(g_cfg->renderer.c_str());
    if (name == kGlVendor && !g_cfg->vendor.empty())
        return reinterpret_cast<const unsigned char*>(g_cfg->vendor.c_str());
    return o_gl ? o_gl(name) : nullptr;
}

void* h_eglGetProcAddress(const char* name) {
    void* r = o_egl(name);
    if (r && name && strcmp(name, "glGetString") == 0) {
        if (!o_gl) o_gl = reinterpret_cast<gl_fn>(r);
        return reinterpret_cast<void*>(&h_glGetString);
    }
    return r;
}

// ---- pemasangan hook pada library yang dimuat belakangan ----

void rescan() {
    static thread_local bool busy = false;
    if (busy) return;
    busy = true;
    int n = elfhook::hook_new_images(g_targets.data(), g_targets.size(), g_self);
    if (n > 0) LOGI("hook tambahan: %d slot", n);
    busy = false;
}

// ART memanggil dlsym(handle, "JNI_OnLoad") sesaat setelah System.loadLibrary memuat library.
// Image sudah ter-map pada titik ini, jadi hook terpasang sebelum JNI_OnLoad berjalan.
void* h_dlsym(void* handle, const char* name) {
    if (name && name[0] == 'J' && strcmp(name, "JNI_OnLoad") == 0) rescan();
    return o_dlsym(handle, name);
}

void watcher() {
    // Jaring pengaman untuk library yang dimuat lewat dlopen native (mis. engine game).
    for (int i = 0;; i++) {
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = (i < 400 ? 250 : 3000) * 1000L * 1000L;  // 250 ms selama ~100 dtk pertama, lalu 3 dtk
        nanosleep(&ts, nullptr);
        rescan();
    }
}

}  // namespace

void install_native_hooks(HookConfig cfg) {
    g_cfg = new HookConfig(std::move(cfg));  // sengaja tidak pernah dibebaskan

    Dl_info di;
    if (dladdr(reinterpret_cast<void*>(&install_native_hooks), &di)) g_self = reinterpret_cast<uintptr_t>(di.dli_fbase);

    if (!g_cfg->props.empty()) {
        g_targets.push_back({"__system_property_get", (void*)&h_property_get, (void**)&o_get, nullptr});
        g_targets.push_back({"__system_property_read_callback", (void*)&h_read_callback, (void**)&o_read_cb, nullptr});
        g_targets.push_back({"__system_property_find", (void*)&h_find, (void**)&o_find, nullptr});
        g_targets.push_back({"__system_property_read", (void*)&h_read, (void**)&o_read, nullptr});
    }
    if (!g_cfg->renderer.empty() || !g_cfg->vendor.empty()) {
        g_targets.push_back({"glGetString", (void*)&h_glGetString, (void**)&o_gl, nullptr});
        g_targets.push_back({"eglGetProcAddress", (void*)&h_eglGetProcAddress, (void**)&o_egl, nullptr});
    }
    // dlsym hanya dialihkan di libart.so: memicu pemindaian ulang tepat sebelum JNI_OnLoad.
    g_targets.push_back({"dlsym", (void*)&h_dlsym, (void**)&o_dlsym, "libart.so"});

    int n = elfhook::hook_new_images(g_targets.data(), g_targets.size(), g_self);
    LOGI("hook native terpasang: %d slot (%zu target)", n, g_targets.size());

    std::thread(watcher).detach();
}

}  // namespace spoof
