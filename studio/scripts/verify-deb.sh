#!/usr/bin/env bash
# Run as root in a disposable, clean Ubuntu container: install, launch as an ordinary user, remove. No packets.
set -euo pipefail
deb=${1:?Usage: verify-deb.sh FILE.deb}
test -f /.dockerenv || { echo 'This installs and removes packages: run it only in a container' >&2; exit 2; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# Without recommended packages, so a missing dependency shows here.
apt-get install -y --no-install-recommends "$deb" >/dev/null
apt-get install -y --no-install-recommends xvfb xauth desktop-file-utils >/dev/null
desktop-file-validate /usr/share/applications/masscan-studio.desktop
test "$(readlink -f /usr/bin/masscan-studio)" = /usr/lib/masscan-studio/studio-ui
test -x /usr/bin/pkexec && test -x /usr/bin/readelf
if find /usr/lib/masscan-studio ! -user root -o -perm /022 | grep .; then echo 'Unsafe owner or mode' >&2; exit 1; fi
id tester >/dev/null 2>&1 || useradd --create-home tester
for mode in smoke smoke-pause smoke-stop-race; do
    runuser -u tester -- env STUDIO_DATA_DIR="/tmp/studio-$mode" SLINT_BACKEND=winit-software \
        timeout 75s xvfb-run -a masscan-studio "--$mode"
    echo "PASS $mode"
done
apt-get remove -y masscan-studio >/dev/null
test ! -e /usr/lib/masscan-studio && test ! -e /usr/bin/masscan-studio
echo "PASS install and remove on $(. /etc/os-release; echo "$PRETTY_NAME")"
