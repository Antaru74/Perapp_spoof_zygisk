#include "resolver.hpp"

#include <fstream>
#include <map>
#include <utility>
#include <vector>

namespace spoof {
namespace {

std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::vector<std::string> split(const std::string& s, char d) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == d) {
            out.push_back(cur);
            cur.clear();
        } else {
            cur += c;
        }
    }
    out.push_back(cur);
    return out;
}

std::string clean(std::string v) {
    for (char& c : v)
        if (c == '\n' || c == '\r') c = ' ';
    return trim(v);
}

bool read_lines(const std::string& path, std::vector<std::string>& out) {
    std::ifstream in(path);
    if (!in) return false;
    std::string l;
    while (std::getline(in, l)) out.push_back(l);
    return true;
}

struct Device { std::string key, label, brand, manufacturer, device, model, product, fingerprint; };
struct Cpu { std::string key, label, socManufacturer, socModel, hardware, platform; };
struct Gpu { std::string key, label, renderer, vendor; };
struct Profiles { std::vector<Device> devices; std::vector<Cpu> cpus; std::vector<Gpu> gpus; };

void load_profiles(const std::string& path, Profiles& p) {
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) return;
    for (const auto& raw : lines) {
        std::string t = trim(raw);
        if (t.empty() || t[0] == '#') continue;
        auto f = split(t, '|');
        for (auto& x : f) x = trim(x);
        if (f[0] == "device" && f.size() >= 9) {
            p.devices.push_back({f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8]});
        } else if (f[0] == "cpu" && f.size() >= 7) {
            p.cpus.push_back({f[1], f[2], f[3], f[4], f[5], f[6]});
        } else if (f[0] == "gpu" && f.size() >= 5) {
            p.gpus.push_back({f[1], f[2], f[3], f[4]});
        }
    }
}

struct App { std::string device, cpu, gpu; };

}  // namespace

bool resolve(const std::string& confDir, const std::string& pkg, std::string& out, std::string& note) {
    out.clear();
    note.clear();

    std::vector<std::string> lines;
    if (!read_lines(confDir + "/apps.conf", lines)) {
        note = "apps.conf tidak terbaca";
        return false;
    }
    bool enabled = true, found = false;
    App app;
    for (const auto& raw : lines) {
        std::string t = trim(raw);
        if (t.empty() || t[0] == '#') continue;
        if (t.rfind("enabled=", 0) == 0) {
            enabled = trim(t.substr(8)) != "0";
            continue;
        }
        std::vector<std::string> tok;
        std::string cur;
        for (char c : t) {
            if (c == ' ' || c == '\t') {
                if (!cur.empty()) tok.push_back(cur);
                cur.clear();
            } else {
                cur += c;
            }
        }
        if (!cur.empty()) tok.push_back(cur);
        if (tok.empty() || tok[0] != pkg) continue;
        found = true;
        app = App();
        for (size_t i = 1; i < tok.size(); i++) {
            size_t eq = tok[i].find('=');
            if (eq == std::string::npos) continue;
            std::string k = tok[i].substr(0, eq), v = tok[i].substr(eq + 1);
            if (k == "device") app.device = v;
            else if (k == "cpu") app.cpu = v;
            else if (k == "gpu") app.gpu = v;
        }
    }
    if (!enabled) { note = "dimatikan (enabled=0)"; return false; }
    if (!found) { note = "paket tidak ada di apps.conf"; return false; }

    Profiles pr;
    load_profiles(confDir + "/profiles.conf", pr);

    std::vector<std::pair<std::string, std::string>> build;
    std::map<std::string, std::string> props;
    std::string renderer, vendor;
    auto putb = [&](const char* k, const std::string& v) { if (!v.empty()) build.emplace_back(k, clean(v)); };
    auto putp = [&](const std::string& k, const std::string& v) { if (!v.empty()) props[k] = clean(v); };

    if (!app.device.empty()) {
        const Device* d = nullptr;
        for (const auto& x : pr.devices) if (x.key == app.device) d = &x;
        if (!d) {
            note += "device '" + app.device + "' tidak ditemukan; ";
        } else {
            putb("BRAND", d->brand);
            putb("MANUFACTURER", d->manufacturer);
            putb("DEVICE", d->device);
            putb("MODEL", d->model);
            putb("PRODUCT", d->product);
            putb("FINGERPRINT", d->fingerprint);
            static const char* parts[] = {"ro.product", "ro.product.system", "ro.product.vendor",
                                          "ro.product.odm", "ro.product.product", "ro.product.system_ext"};
            for (const char* p : parts) {
                std::string s = p;
                putp(s + ".brand", d->brand);
                putp(s + ".manufacturer", d->manufacturer);
                putp(s + ".device", d->device);
                putp(s + ".model", d->model);
                putp(s + ".name", d->product);
            }
            putp("ro.build.product", d->device);
            putp("ro.build.fingerprint", d->fingerprint);
        }
    }
    if (!app.cpu.empty()) {
        const Cpu* c = nullptr;
        for (const auto& x : pr.cpus) if (x.key == app.cpu) c = &x;
        if (!c) {
            note += "cpu '" + app.cpu + "' tidak ditemukan; ";
        } else {
            putb("SOC_MANUFACTURER", c->socManufacturer);  // dilewati otomatis bila field tidak ada (SDK < 31)
            putb("SOC_MODEL", c->socModel);
            putb("HARDWARE", c->hardware);
            putb("BOARD", c->platform);
            putp("ro.soc.manufacturer", c->socManufacturer);
            putp("ro.soc.model", c->socModel);
            putp("ro.hardware", c->hardware);
            putp("ro.boot.hardware", c->hardware);
            putp("ro.hardware.chipname", c->socModel);
            putp("ro.board.platform", c->platform);
            putp("ro.product.board", c->platform);
        }
    }
    if (!app.gpu.empty()) {
        const Gpu* g = nullptr;
        for (const auto& x : pr.gpus) if (x.key == app.gpu) g = &x;
        if (!g) {
            note += "gpu '" + app.gpu + "' tidak ditemukan; ";
        } else {
            renderer = clean(g->renderer);
            vendor = clean(g->vendor);
        }
    }

    for (const auto& kv : build) out += "build." + kv.first + "=" + kv.second + "\n";
    for (const auto& kv : props) out += "prop." + kv.first + "=" + kv.second + "\n";
    if (!renderer.empty()) out += "gl.renderer=" + renderer + "\n";
    if (!vendor.empty()) out += "gl.vendor=" + vendor + "\n";
    if (out.empty() && note.empty()) note = "tidak ada nilai untuk diterapkan";
    return !out.empty();
}

}  // namespace spoof
