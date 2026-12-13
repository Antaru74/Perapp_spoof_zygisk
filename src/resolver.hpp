#pragma once
#include <string>

namespace spoof {

// Membaca <confDir>/apps.conf dan <confDir>/profiles.conf lalu menghasilkan payload teks untuk paket `pkg`:
//   build.<FIELD>=<nilai>      field android.os.Build yang ditimpa
//   prop.<nama.properti>=<nilai>   nilai yang dikembalikan untuk getprop/SystemProperties
//   gl.renderer=<nilai> / gl.vendor=<nilai>
// Mengembalikan false bila paket tidak dikonfigurasi atau modul dimatikan (note berisi alasannya).
bool resolve(const std::string& confDir, const std::string& pkg, std::string& out, std::string& note);

}  // namespace spoof
