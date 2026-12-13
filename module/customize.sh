#!/system/bin/sh
# Dijalankan oleh installer Magisk / KernelSU.
CONF=/data/adb/perapp_spoof

ui_print "- PerApp Spoof (Zygisk)"
ui_print "- Pastikan Zygisk aktif (Magisk) atau Zygisk Next/ReZygisk terpasang (KernelSU)."

mkdir -p "$CONF"
[ -f "$CONF/profiles.conf" ] || cp "$MODPATH/defaults/profiles.conf" "$CONF/profiles.conf"
[ -f "$CONF/apps.conf" ] || cp "$MODPATH/defaults/apps.conf" "$CONF/apps.conf"
# Profil bawaan terbaru disimpan berdampingan agar profil kustom Anda tidak tertimpa.
cp -f "$MODPATH/defaults/profiles.conf" "$CONF/profiles.default.conf"
cp -f "$MODPATH/spoofctl.sh" "$CONF/spoofctl.sh"
chmod 755 "$CONF/spoofctl.sh"
chmod 644 "$CONF"/*.conf

ui_print "- Konfigurasi: $CONF"
ui_print "- Edit apps.conf atau pakai: su -c sh $CONF/spoofctl.sh help"
