#!/system/bin/sh
# Pembantu konfigurasi PerApp Spoof. Jalankan sebagai root:  su -c "sh /data/adb/perapp_spoof/spoofctl.sh <perintah>"
CONF=/data/adb/perapp_spoof
APPS=$CONF/apps.conf
PROF=$CONF/profiles.conf

usage() {
  cat <<U
Perintah:
  list                       tampilkan app yang dikonfigurasi
  profiles [device|cpu|gpu]  tampilkan KEY profil yang tersedia
  add <pkg> [device=K] [cpu=K] [gpu=K]   tambah/ganti konfigurasi app (lalu app di-force-stop)
  remove <pkg>               hapus app dari konfigurasi
  enable | disable           saklar utama
  restart <pkg>              force-stop app agar konfigurasi dibaca ulang
  log                        50 baris terakhir log companion
U
}

drop_pkg() {  # hapus baris milik paket $1 dari apps.conf
  tmp=$APPS.tmp; : > "$tmp"
  while IFS= read -r line; do
    first=${line%% *}
    [ "$first" = "$1" ] || printf '%s\n' "$line" >> "$tmp"
  done < "$APPS"
  cat "$tmp" > "$APPS"; rm -f "$tmp"
}

case "$1" in
  list) grep -v '^[[:space:]]*#' "$APPS" | grep -v '^[[:space:]]*$' ;;
  profiles)
    t=${2:-}
    while IFS='|' read -r kind key label rest; do
      case "$kind" in device|cpu|gpu) [ -z "$t" ] || [ "$t" = "$kind" ] || continue; echo "$kind  $key  -  $label" ;; esac
    done < "$PROF" ;;
  add)
    [ -n "$2" ] || { usage; exit 1; }
    pkg=$2; shift 2
    drop_pkg "$pkg"; echo "$pkg $*" >> "$APPS"
    am force-stop "$pkg" 2>/dev/null; echo "OK: $pkg $*" ;;
  remove) [ -n "$2" ] || { usage; exit 1; }; drop_pkg "$2"; am force-stop "$2" 2>/dev/null; echo "OK: dihapus $2" ;;
  enable|disable)
    v=1; [ "$1" = disable ] && v=0
    if grep -q '^enabled=' "$APPS"; then sed -i "s/^enabled=.*/enabled=$v/" "$APPS"; else echo "enabled=$v" >> "$APPS"; fi
    echo "OK: enabled=$v" ;;
  restart) [ -n "$2" ] || { usage; exit 1; }; am force-stop "$2" && echo "OK" ;;
  log) tail -n 50 "$CONF/spoof.log" ;;
  *) usage ;;
esac
