# Frostline: a Cold Turkey-style blocker for Linux that you can't talk your way out of

A blocker for sites and apps that is built so its owner can't get around it in a weak moment. Version 0.1: no window, a root daemon and the `frost` command.

Written for and tested on Ubuntu 26.10 (GNOME, Wayland, systemd 261, nftables, Python 3.14). It should work on any recent systemd distribution with nftables and Python 3.9 or newer, but only Ubuntu has been tried. Not affiliated with Cold Turkey; it can import a Cold Turkey block list export (`.ctbbl`).

Two borrowed ideas:

- **From Cold Turkey:** blocks made of sites, URL patterns and apps; schedules; daily or hourly time allowances; each block has its own lock.
- **From Pluckeye:** tightening is immediate, loosening waits. Nothing is impossible, it is only slow. And root goes the same way: you give up sudo, and from then on a sudo window is a request that opens after the wait.

## How the blocking works

Cold Turkey relies on a browser extension, so every other browser has to be hunted down by name. Frostline has one choke point instead:

1. A firewall rule (nftables) sends **every TCP connection to port 80 or 443 made by a normal user account** to the Frostline daemon. It matches on the account, not on the program, so it covers every browser, a browser downloaded into the home folder, curl, Electron apps, Android emulators, anything.
2. The daemon reads the site name from the first bytes of the connection (the TLS server name, or the HTTP Host header) and decides. Refused connections are reset. Allowed ones are relayed to the address the program was really going to.
3. So the usual tricks do nothing: another DNS server, DNS-over-HTTPS, a hosts-style override, a VPN (the filter sits before the VPN), a new browser.
4. QUIC (UDP 443) is refused, so programs fall back to TCP. Anything on port 443 that isn't TLS, or on port 80 that isn't plain HTTP, is dropped. Proxy-style requests on port 80 are dropped.

On top of your own lists:

- **Family filter** (on): each new site name is also checked against Cloudflare's family resolver, over HTTPS so the answer can't be faked. Adult and malware sites are refused even when they are on no list. Names that don't exist at all are refused too (this is how Tor disguises its connections).
- **Safe search** (on): Google, Bing and DuckDuckGo are connected to their safe-search endpoints, whatever the browser asks for.
- **Strict ports** (off): only common ports may reach the internet. Stops public proxies and Tor on odd ports, but also breaks torrents. Switch on with `frost on strict_ports`.

Apps are blocked by a scan of running programs every few seconds (`name:`, `path:` and `cmd:` rules); a blocked program is closed.

Time allowances count the seconds in which a metered site is really exchanging data, or a metered app is running. When the allowance is used up, open connections to that site are cut at once.

Browsers that read managed policies (Chrome, Chromium, Helium, Brave, Edge, Firefox, Zen) also get: no proxy settings, no proxy or VPN extensions (Chrome family), no hidden site names (ECH), and the URL-level rules. Firefox and Zen can enforce the search-term patterns (`*.*/*q=*word*`); Chrome's policy format can't, so the Chrome family gets safe search instead.

## Locks

- Adding sites, apps or blocks, enabling, lengthening a delay, switching a protection on: **immediate**.
- Removing, disabling, deleting, changing a schedule or allowance, shortening a delay: **a request**. It happens after the block's own wait. `frost pending` shows it, `frost cancel ID` withdraws it.
- Switching a global protection off, a sudo window, uninstalling: a request that waits the **root delay** (24 hours by default).
- A keyword rule can catch an innocent site (`key:proxy` catches `mcp-proxy.anthropic.com`). `frost request except SITE` lets keyword rules skip that exact name; every other rule still applies to it. It waits the root delay or the longest wait of the blocks involved, whichever is longer. `frost unexcept SITE` ends it at once.
- A block can also have a time window: requests only inside it, or only outside it.
- A **screen block** locks the whole computer during its schedule (`frost new NAME --screen --schedule 07:00-08:00,19:15-20:00 [--except ADMIN]`). Every desktop session is locked again within two seconds of being unlocked, and text-console or SSH logins are ended. Users named with `--except` are left alone. It needs a schedule, and removing it waits like any other loosening.
- Waiting time is counted by the daemon, not read from the clock. Time the laptop was off counts only after the clock has been checked against the network, so setting the hardware clock forward gains nothing. Schedules use a fixed timezone from the config, not the system's.

Cold Turkey's "type 5000 random characters" locks became waits of the time the typing would take (150 characters a minute). On a machine with AI agents a typing lock is worthless: an agent types it in a second. Nobody can speed up a wait.

## The handoff

Until you hand over sudo, sudo can undo everything, and `frost status` says so. That is the trial period: `sudo frost ...` applies any change at once, and `sudo sh rescue.sh` switches the filter off.

`sudo frost handoff` removes your account from the admin groups (`sudo`, `lxd`, ...) and locks the root account. After that:

- Everyday root tasks can go through the optional [zen-sudo](https://github.com/astytimestwo/zen-sudo) gatekeeper (packages from the configured sources, services, logs). When it is installed, Frostline makes it refuse to touch Frostline's services and to install other browsers, tunnels, containers or firewall managers (`deny-packages`), and the handoff refuses to run until it does.
- Someone else's administrator account (a partner, a sibling) is the instant way to root; give it a password you don't know.
- Anything else: `frost request sudo 30` opens a 30-minute sudo window after the root delay. Inside a window you can do anything, including `sudo frost handback`.
- **Safety valve:** if the daemon is ever dead for longer than the root delay (a bug, a broken update), a separate timer gives sudo back, so the laptop can't end up without an administrator. It is not a shortcut: stopping the daemon needs root.

## Commands

```
frost status                 frost list / show NAME / log / doctor
frost add NAME ITEM...       frost new NAME [--delay MIN] [--schedule 21:45-09:15[,HH:MM-HH:MM]] [--allow 50/day] [ITEM...]
frost new NAME --screen --schedule HH:MM-HH:MM[,...] [--except USER,...]
frost enable NAME            frost delay NAME MIN      frost on strict_ports      frost root-delay MIN
frost import FILE.ctbbl [--dry-run]
frost request remove NAME ITEM... | disable NAME | delete NAME | set NAME ... | off SETTING | sudo [MIN] | uninstall
frost request except SITE... frost unexcept SITE...       frost exceptions
frost pending                frost cancel ID
sudo frost handoff [USER] [--delay MIN]      sudo frost handback      sudo frost arm | disarm
```

Items: `example.com` (with all subdomains), `*.xxx`, `key:word` (any site name containing it), `instagram.com/reels`, `*.*/*q=*word*`, `name:vlc`, `path:/opt/somebrowser/*`, `cmd:*somegame*`.

## Files

| Path | What |
|---|---|
| `/usr/local/sbin/frostd`, `/usr/local/bin/frost`, `/usr/local/lib/frostline/` | the program (root-owned) |
| `/var/lib/frostline/config.json`, `state.json` | rules; time used, waiting requests, journal |
| `/etc/systemd/system/frostline.service` | the daemon (restarts itself, refuses a manual stop) |
| `frostline-valve.timer` + `valve.sh` | the safety valve |
| `/etc/zen-sudo/deny-packages`, `protected-units` | what the gatekeeper must refuse |
| nftables table `inet frostline` | the redirect; re-created within a minute if anything removes it |

## Install

```sh
git clone https://github.com/astytimestwo/frostline && cd frostline
python3 tests/run.py          # no root needed; must end with "0 failed"
sudo sh install.sh            # install or upgrade; installs zen-sudo's lists too if zen-sudo is present
frost status
```

Start with the trial period: add your blocks, live with them for a while (`sudo sh rescue.sh` switches the filter off if something breaks), and only then run `sudo frost handoff YOURUSER`. Set up the other administrator account first and check that its password works, because after the handoff it is the only fast way to root.

To import a Cold Turkey list: `frost import FILE.ctbbl --dry-run`, then without `--dry-run`. Apps that look like AI coding tools (Claude, Codex, T3 Code and similar) are held back and listed so you decide about them yourself; add them with `frost add`.

Set `FROSTLINE_CTBBL=/path/to/your.ctbbl` before running the tests to also check your own export.

## What 0.1 does not stop

Stated plainly, because a blocker that overpromises is worse than none.

- **Another computer you control used as a relay.** An SSH tunnel or proxy through a phone, a home server or any VPS, used by a program that isn't a managed browser. Closing this needs the same kind of lock on those machines.
- **Booting something else.** A second operating system, a USB stick or the recovery menu gives root. Closing this needs a firmware (BIOS/UEFI) password that someone else holds.
- **Proxies, Tor bridges and tunnels on ports other than 80/443**, unless `strict_ports` is on, and Tor with a renamed program even then if it uses a bridge.
- **Add-ons in Firefox or Zen that tunnel traffic.** Chrome-family browsers refuse such extensions by policy; Firefox has no equivalent setting.
- **Apps are matched by name, path or command line.** A renamed copy of a blocked program runs until you add it. (Its web traffic is still filtered.)
- **URL-level rules** (a path or a search term) work in Firefox and Zen, on plain HTTP everywhere, and as path prefixes in the Chrome family. Over HTTPS the filter itself only sees the site name.
- **Connection sharing between sites on the same servers** (HTTP/2 coalescing, mainly Google's): a browser can sometimes reach a blocked name over a connection it opened for an allowed one.
- A time allowance counts while a tab is exchanging data, also in the background, so it runs a little faster than Cold Turkey's.
- Building your own bypass in code. This raises the cost a lot; it does not make it infinite.

## License

MIT
