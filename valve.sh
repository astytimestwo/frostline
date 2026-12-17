#!/bin/sh
# Frostline safety valve. After a handoff nobody has sudo, so a daemon that never comes back (a bug, a
# broken update) would leave the laptop without an administrator. If the daemon has been down for longer
# than the root delay, this gives sudo back. It can't be used as a shortcut: stopping the daemon needs
# root in the first place, and the wait is the same as asking for a sudo window.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
S=/var/lib/frostline
now=$(date +%s)
if systemctl is-active --quiet frostline.service; then
	echo "$now" > "$S/valve-healthy"
	exit 0
fi
[ -f "$S/handoff-user" ] || exit 0
[ -f "$S/valve-healthy" ] || echo "$now" > "$S/valve-healthy"
last=$(cat "$S/valve-healthy")
delay=$(cat "$S/valve-delay-min" 2>/dev/null || echo 1440)
case "$last$delay" in *[!0-9]*) exit 0 ;; esac
[ $((now - last)) -ge $((delay * 60)) ] || exit 0
u=$(cat "$S/handoff-user")
id "$u" >/dev/null 2>&1 || exit 0
T=/etc/sudoers.d/.frostline-valve.tmp
printf '# Frostline safety valve: the daemon was down for longer than the root delay\n%s ALL=(ALL:ALL) ALL\n' "$u" > "$T"
chmod 440 "$T"
if visudo -cf "$T" >/dev/null 2>&1; then mv "$T" /etc/sudoers.d/frostline-valve; logger -t frostline "safety valve opened: sudo given back to $u"; else rm -f "$T"; fi
