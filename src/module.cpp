#include <jni.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <string>
#include <utility>
#include <vector>

#include "hooks.hpp"
#include "log.hpp"
#include "resolver.hpp"
#include "zygisk.hpp"

#ifndef PERAPP_CONF_DIR
#define PERAPP_CONF_DIR "/data/adb/perapp_spoof"
#endif

using zygisk::Api;
using zygisk::AppSpecializeArgs;
using zygisk::ServerSpecializeArgs;

namespace {

// ---------------------------------------------------------------- IO helper

bool read_full(int fd, void* buf, size_t n) {
    auto* p = static_cast<char*>(buf);
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) return false;
        p += r;
        n -= static_cast<size_t>(r);
    }
    return true;
}

bool write_full(int fd, const void* buf, size_t n) {
    auto* p = static_cast<const char*>(buf);
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return false;
        p += w;
        n -= static_cast<size_t>(w);
    }
    return true;
}

// ---------------------------------------------------------------- companion (berjalan sebagai root)

void append_log(const std::string& line) {
    FILE* f = fopen(PERAPP_CONF_DIR "/spoof.log", "a");
    if (!f) return;
    char ts[32];
    time_t t = time(nullptr);
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tmv);
    fprintf(f, "%s %s\n", ts, line.c_str());
    fclose(f);
}

void companion_handler(int fd) {
    uint32_t len = 0;
    if (!read_full(fd, &len, sizeof(len)) || len == 0 || len > 256) return;
    std::string pkg(len, '\0');
    if (!read_full(fd, &pkg[0], len)) return;

    std::string payload, note;
    bool ok = spoof::resolve(PERAPP_CONF_DIR, pkg, payload, note);
    if (ok) append_log("MATCH pkg=" + pkg + (note.empty() ? "" : " peringatan: " + note));
    else if (!note.empty() && note.find("tidak ada di apps.conf") == std::string::npos)
        append_log("SKIP pkg=" + pkg + " " + note);
    if (!ok) payload.clear();

    uint32_t rl = static_cast<uint32_t>(payload.size());
    write_full(fd, &rl, sizeof(rl));
    if (rl) write_full(fd, payload.data(), rl);
}

// ---------------------------------------------------------------- sisi proses app

std::string to_std(JNIEnv* env, jstring s) {
    if (!s) return "";
    const char* c = env->GetStringUTFChars(s, nullptr);
    std::string r = c ? c : "";
    if (c) env->ReleaseStringUTFChars(s, c);
    return r;
}

bool fetch_payload(Api* api, const std::string& pkg, std::string& out) {
    int fd = api->connectCompanion();
    if (fd < 0) return false;
    uint32_t len = static_cast<uint32_t>(pkg.size()), rl = 0;
    bool ok = write_full(fd, &len, sizeof(len)) && write_full(fd, pkg.data(), len) &&
              read_full(fd, &rl, sizeof(rl)) && rl > 0 && rl <= (1u << 16);
    if (ok) {
        out.assign(rl, '\0');
        ok = read_full(fd, &out[0], rl);
    }
    close(fd);
    return ok;
}

struct Parsed {
    std::vector<std::pair<std::string, std::string>> build;
    spoof::HookConfig hc;
};

void parse_payload(const std::string& payload, Parsed& p) {
    size_t pos = 0;
    while (pos < payload.size()) {
        size_t nl = payload.find('\n', pos);
        if (nl == std::string::npos) nl = payload.size();
        std::string line = payload.substr(pos, nl - pos);
        pos = nl + 1;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq), v = line.substr(eq + 1);
        if (k.rfind("build.", 0) == 0) p.build.emplace_back(k.substr(6), v);
        else if (k.rfind("prop.", 0) == 0) p.hc.props[k.substr(5)] = v;
        else if (k == "gl.renderer") p.hc.renderer = v;
        else if (k == "gl.vendor") p.hc.vendor = v;
    }
}

// Mengubah field static final String milik android.os.Build lewat JNI.
// ART tidak menegakkan "final" pada SetStaticObjectField, jadi tidak butuh reflection.
void apply_build(JNIEnv* env, const std::vector<std::pair<std::string, std::string>>& fields) {
    jclass cls = env->FindClass("android/os/Build");
    if (!cls) {
        env->ExceptionClear();
        return;
    }
    int ok = 0;
    for (const auto& kv : fields) {
        jfieldID f = env->GetStaticFieldID(cls, kv.first.c_str(), "Ljava/lang/String;");
        if (!f) {  // mis. SOC_MODEL pada Android < 12
            env->ExceptionClear();
            continue;
        }
        jstring s = env->NewStringUTF(kv.second.c_str());
        if (!s) {
            env->ExceptionClear();
            continue;
        }
        env->SetStaticObjectField(cls, f, s);
        env->DeleteLocalRef(s);
        ok++;
    }
    env->DeleteLocalRef(cls);
    LOGI("Build.* diterapkan: %d/%zu field", ok, fields.size());
}

class PerAppSpoof : public zygisk::ModuleBase {
public:
    void onLoad(Api* api, JNIEnv* env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(AppSpecializeArgs* args) override {
        active_ = false;
        do {
            if (!args->nice_name) break;
            if (args->is_child_zygote && *args->is_child_zygote) break;
            const int appId = args->uid % 100000;
            if (appId < 10000 || appId > 19999) break;  // hanya app biasa (bukan sistem/isolated)

            std::string pkg = to_std(env_, args->nice_name);
            size_t colon = pkg.find(':');
            if (colon != std::string::npos) pkg.resize(colon);  // proses "pkg:service" -> "pkg"
            if (pkg.empty()) break;

            std::string payload;
            if (!fetch_payload(api_, pkg, payload)) break;
            parse_payload(payload, parsed_);
            pkg_ = pkg;
            active_ = true;
        } while (false);

        // Proses yang tidak ditarget: lepas library dari memori sepenuhnya.
        if (!active_) api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    void postAppSpecialize(const AppSpecializeArgs*) override {
        if (!active_) return;
        LOGI("spoof aktif untuk %s", pkg_.c_str());
        apply_build(env_, parsed_.build);
        if (!parsed_.hc.props.empty() || !parsed_.hc.renderer.empty() || !parsed_.hc.vendor.empty())
            spoof::install_native_hooks(std::move(parsed_.hc));
    }

private:
    Api* api_ = nullptr;
    JNIEnv* env_ = nullptr;
    bool active_ = false;
    std::string pkg_;
    Parsed parsed_;
};

}  // namespace

REGISTER_ZYGISK_MODULE(PerAppSpoof)
REGISTER_ZYGISK_COMPANION(companion_handler)
