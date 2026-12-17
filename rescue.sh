#!/bin/sh
# Emergency off switch for the trial period (BEFORE the handoff): the web stops being filtered and no apps
# are closed until you run: sudo frost arm.   Run as root: sudo sh rescue.sh
# After the handoff this file does nothing; use: frost request sudo
PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$(id -u)" = 0 ] || { echo "run as root: sudo sh rescue.sh"; exit 1; }
mkdir -p /var/lib/frostline && : > /var/lib/frostline/DISARMED
nft delete table inet frostline 2>/dev/null
echo "Frostline's filter rules are removed. If the daemon is running it stays switched off until: sudo frost arm"
