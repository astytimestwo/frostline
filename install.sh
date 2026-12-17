#!/bin/sh
# Install or upgrade Frostline. Run as root from this folder: sudo sh install.sh
# Safe to run again. It does NOT hand over sudo; that is a separate step you choose (sudo frost handoff).
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -e
[ "$(id -u)" = 0 ] || { echo "run as root: sudo sh install.sh"; exit 1; }
D=$(cd "$(dirname "$0")" && pwd)
for f in lib/core.py lib/wire.py lib/daemon.py lib/cli.py bin/frostd bin/frost valve.sh frostline.service frostline-valve.service frostline-valve.timer deny-packages; do
	[ -f "$D/$f" ] || { echo "missing $D/$f"; exit 1; }
done
for t in python3 nft curl setpriv visudo gpasswd; do command -v "$t" >/dev/null || { echo "missing program: $t"; exit 1; }; done
python3 -I -c 'import ast,sys
for f in sys.argv[1:]: ast.parse(open(f).read(), f)' "$D"/lib/*.py
sh -n "$D/valve.sh"

install -d -o root -g root -m 755 /usr/local/lib/frostline /var/lib/frostline
install -o root -g root -m 644 "$D"/lib/core.py "$D"/lib/wire.py "$D"/lib/daemon.py "$D"/lib/cli.py /usr/local/lib/frostline/
install -o root -g root -m 755 "$D/valve.sh" /usr/local/lib/frostline/valve.sh
install -o root -g root -m 755 "$D/bin/frostd" /usr/local/sbin/frostd
install -o root -g root -m 755 "$D/bin/frost" /usr/local/bin/frost
install -o root -g root -m 644 "$D/frostline.service" "$D/frostline-valve.service" "$D/frostline-valve.timer" /etc/systemd/system/
if [ -d /etc/zen-sudo ]; then
	install -o root -g root -m 644 "$D/deny-packages" /etc/zen-sudo/deny-packages
	printf 'frostline*\n' > /etc/zen-sudo/protected-units
	chmod 644 /etc/zen-sudo/protected-units
fi
rm -f /var/lib/frostline/DISARMED
systemctl daemon-reload
systemctl enable frostline.service frostline-valve.timer >/dev/null 2>&1
if systemctl is-active --quiet frostline.service; then
	systemctl kill frostline.service      # it restarts by itself with the new code
else
	systemctl start frostline.service
fi
systemctl start frostline-valve.timer
i=0; while [ $i -lt 40 ] && [ ! -S /run/frostline/ctl.sock ]; do i=$((i + 1)); sleep 0.25; done
sleep 3
echo "Frostline installed."
/usr/local/bin/frost status | head -n 6
