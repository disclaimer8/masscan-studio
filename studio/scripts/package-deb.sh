#!/usr/bin/env bash
# Wraps a finished, verified Linux package directory in a Debian package. The files are copied unchanged,
# so `xtask verify-package /usr/lib/masscan-studio` also accepts the installed copy.
set -euo pipefail

package=${1:?Usage: package-deb.sh PACKAGE_DIR VERSION OUTPUT_DIR}
version=${2:?version}
output=${3:?output directory}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'VERSION must be X.Y.Z' >&2; exit 2; }
test -x "$package/studio-ui" && test -f "$package/manifest.json" || { echo 'Not a Linux Studio package' >&2; exit 2; }
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
umask 022

mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/masscan-studio" "$root/usr/share/applications" \
    "$root/usr/share/icons/hicolor/scalable/apps" "$root/usr/share/doc/masscan-studio"
cp -R "$package/." "$root/usr/lib/masscan-studio/"
# Studio finds its helpers next to the real executable, so a link is enough.
ln -s ../lib/masscan-studio/studio-ui "$root/usr/bin/masscan-studio"
cp "$here/../packaging/masscan-studio.svg" "$root/usr/share/icons/hicolor/scalable/apps/"
cat > "$root/usr/share/applications/masscan-studio.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Masscan Studio
Comment=Scan TCP ports on networks you are authorized to test
Comment[ru]=Сканирование TCP-портов в сетях, которые вам разрешено проверять
Exec=masscan-studio
Icon=masscan-studio
Categories=Network;System;Monitor;
Keywords=masscan;port;scan;network;
Terminal=false
StartupWMClass=masscan-studio
DESKTOP
cat > "$root/usr/share/doc/masscan-studio/copyright" <<'COPYRIGHT'
Masscan Studio is licensed under AGPL-3.0-only.
The licence, the notices of the libraries it uses and the source revision are in
/usr/lib/masscan-studio: LICENSE, NOTICE, NOTICE-rmasscan, THIRD-PARTY-NOTICES.txt,
RUST-STANDARD-LIBRARY-NOTICES.html and SOURCE.txt.
COPYRIGHT
chmod -R u=rwX,go=rX "$root"

# The X11 runtime list is shared with the archive. The helper setup needs readelf (binutils) and pkexec.
runtime=$(grep -v '^$' "$here/ubuntu-24.04-x11-packages.txt" | paste -sd, | sed 's/,/, /g')
cat > "$root/DEBIAN/control" <<CONTROL
Package: masscan-studio
Version: $version
Architecture: amd64
Maintainer: disclaimer8 <disclaimer8@users.noreply.github.com>
Installed-Size: $(du -sk --apparent-size "$root/usr" | cut -f1)
Depends: libc6 (>= 2.39), libgcc-s1, $runtime, binutils, pkexec, polkitd
Recommends: libegl1, libgl1
Section: net
Priority: optional
Homepage: https://github.com/disclaimer8/masscan-studio
Description: desktop application for the rmasscan TCP port scanner
 Scans IPv4 addresses and TCP ports through the local network adapter, with
 pause and resume, saved history and JSON or CSV export. A simulation mode
 sends no network packets.
CONTROL
dpkg-deb --root-owner-group -Zxz --build "$root" "$output/masscan-studio_${version}_amd64.deb"
