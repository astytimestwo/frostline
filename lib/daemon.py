"""frostd: the Frostline daemon. Runs as root.

One choke point: nftables sends every TCP 80/443 connection made by a normal user (uid >= 1000) to this
process. It reads the site name from the first bytes (TLS server name or HTTP Host), decides, and either
resets the connection or relays it to the address the program was really going to. So the rules hold for
every browser and program, whatever DNS, DNS-over-HTTPS or VPN it uses. QUIC (UDP 443) is refused, so
programs fall back to TCP.

Also here: app blocking (process scan), time limits, the request/delay engine, the sudo handoff and the
control socket for the `frost` command.
"""
import asyncio
import concurrent.futures
import grp
import http.client
import ipaddress
import json
import os
import pwd
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

import core
import wire

SO_ORIGINAL_DST = 80
PRIVATE = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
    "::1/128", "fc00::/7", "fe80::/10")]
# Names that only appear as the outer name of an Encrypted Client Hello, which would hide the real site.
ECH_PUBLIC = {"cloudflare-ech.com"}
SAFE_SEARCH = [
    (re.compile(r"^(www\.)?google\.(com|[a-z]{2}|co\.[a-z]{2}|com\.[a-z]{2})$"), "forcesafesearch.google.com"),
    (re.compile(r"^(www\.)?bing\.com$"), "strict.bing.com"),
    (re.compile(r"^(www\.)?duckduckgo\.com$"), "safe.duckduckgo.com"),
]
CHROME_DIRS = ["/etc/opt/chrome/policies/managed", "/etc/chromium/policies/managed", "/etc/chromium-browser/policies/managed",
               "/etc/brave/policies/managed", "/etc/opt/edge/policies/managed"]
FIREFOX_DIRS = ["/etc/firefox/policies", "/etc/firefox-esr/policies", "/etc/zen/policies"]
STRICT_TCP_PORTS = "22, 80, 143, 443, 465, 587, 993, 995, 5222, 5223, 9418"
ADMIN_GROUPS = ("sudo", "admin", "wheel", "lxd", "docker", "libvirt", "disk")

NFT = """table inet frostline
delete table inet frostline
table inet frostline {
  set private4 { type ipv4_addr; flags interval; elements = { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } }
  set private6 { type ipv6_addr; flags interval; elements = { ::1/128, fc00::/7, fe80::/10 } }
  chain nat_out {
    type nat hook output priority -100; policy accept;
    meta skuid < 1000 return
    ip daddr @private4 return
    ip6 daddr @private6 return
    tcp dport 443 redirect to :%(tls)d
    tcp dport 80 redirect to :%(http)d
  }
  chain out {
    type filter hook output priority 0; policy accept;
    meta skuid < 1000 accept
    ip daddr @private4 accept
    ip6 daddr @private6 accept
    udp dport 443 reject
%(strict)s  }
}
"""


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in PRIVATE if n.version == a.version)


def run(cmd, inp=None, timeout=20):
    p = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout + p.stderr).strip()


def system_timezone():
    """The system's zone name, read once when Frostline first starts (UTC if it can't be found)."""
    try:
        name = os.path.realpath("/etc/localtime").split("/zoneinfo/", 1)[1]
        core.zoneinfo.ZoneInfo(name)
        return name
    except Exception:
        return "UTC"


def atomic_write(path, text, mode=0o644):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


class Family:
    """Asks Cloudflare's family resolver (over HTTPS, so it can't be spoofed) whether a name is adult/malware, or doesn't exist."""

    TTL = {"ok": 3600, "blocked": 6 * 3600, "nx": 300}

    def __init__(self, loop):
        self.loop, self.cache, self.inflight = loop, {}, {}
        self.pool = concurrent.futures.ThreadPoolExecutor(6, thread_name_prefix="family")
        self.local = threading.local()
        self.ctx = ssl.create_default_context()
        self.errors, self.streak, self.down_until = 0, 0, 0.0

    def _query(self, host):
        for _ in (0, 1):
            c = getattr(self.local, "c", None)
            try:
                if c is None:
                    c = self.local.c = http.client.HTTPSConnection("family.cloudflare-dns.com", timeout=4, context=self.ctx)
                c.request("GET", "/dns-query?type=A&name=" + urllib.parse.quote(host), headers={"accept": "application/dns-json"})
                r = c.getresponse()
                body = r.read()
                if r.status != 200:
                    raise OSError("status %d" % r.status)
                j = json.loads(body)
                if j.get("Status") == 3:
                    return "nx"
                if any(a.get("type") == 1 and a.get("data") == "0.0.0.0" for a in j.get("Answer", [])):
                    return "blocked"
                return "ok"
            except Exception:
                try:
                    c and c.close()
                except Exception:
                    pass
                self.local.c = None
        return "unknown"

    async def lookup(self, host):
        now = time.monotonic()
        hit = self.cache.get(host)
        if hit and hit[1] > now:
            return hit[0]
        if now < self.down_until:
            return "unknown"
        fut = self.inflight.get(host)
        if fut is None:
            fut = self.inflight[host] = self.loop.run_in_executor(self.pool, self._query, host)
            fut.add_done_callback(lambda f, h=host: self.inflight.pop(h, None))
        try:
            v = await asyncio.wait_for(asyncio.shield(fut), 6)
        except Exception:
            v = "unknown"
        if v in self.TTL:
            self.streak = 0
            self.cache[host] = (v, now + self.TTL[v])
            if len(self.cache) > 20000:
                self.cache = {k: x for k, x in self.cache.items() if x[1] > now}
        else:
            self.errors += 1
            self.streak += 1
            if self.streak >= 4:          # resolver unreachable: stop asking for a minute
                self.down_until, self.streak = time.monotonic() + 60, 0
        return v


def hard_close(w):
    """Reset a connection now, throwing away whatever is still queued for the other side."""
    try:
        w.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except Exception:
        pass
    try:
        w.transport.abort()
    except Exception:
        pass


class Conn:
    __slots__ = ("host", "blocks", "last", "writers")

    def __init__(self, host, blocks, writers):
        self.host, self.blocks, self.writers, self.last = host, blocks, writers, time.monotonic()

    def abort(self):
        for w in self.writers:
            hard_close(w)


class Daemon:
    def __init__(self, test_dir=None):
        self.test = bool(test_dir)
        self.dir = test_dir or "/var/lib/frostline"
        self.rundir = test_dir or "/run/frostline"
        env = os.environ.get if self.test else (lambda k, d=None: d)
        self.tls_port = int(env("FROSTLINE_TLS_PORT", 14430))
        self.http_port = int(env("FROSTLINE_HTTP_PORT", 14080))
        self.scale = float(env("FROSTLINE_CLOCK_SCALE", 1))
        self.cfg, self.state = None, None
        self.index, self.modes, self.conns = None, {}, set()
        self.proc_active = set()
        self.denied = []            # recent refusals, newest last
        self.stats = {"allowed": 0, "denied": 0, "killed": 0}
        self.health = {}
        self.safe_ips = {}
        self.exit_code = 0
        self.credited = self.test

    # ------------------------------------------------------------ storage

    def load(self):
        os.makedirs(self.dir, 0o755, exist_ok=True)
        self.cfg = self._read("config.json") or {}
        if "timezone" not in self.cfg:
            self.cfg["timezone"] = system_timezone()
        for k, v in core.DEFAULTS.items():
            self.cfg.setdefault(k, json.loads(json.dumps(v)))
        self.state = self._read("state.json") or {}
        for k, v in (("tclock", 0.0), ("wall", time.time()), ("usage", {}), ("pending", []), ("handoff", None),
                     ("sudo_until", None), ("armed", True), ("journal", [])):
            self.state.setdefault(k, v)
        self.wall_at_load = self.state["wall"]
        self.start_bt = self.prev_bt = time.clock_gettime(time.CLOCK_BOOTTIME)
        self.index = core.Index(self.cfg)

    def _read(self, name):
        try:
            with open(os.path.join(self.dir, name)) as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def save_cfg(self):
        atomic_write(os.path.join(self.dir, "config.json"), json.dumps(self.cfg, indent=1, sort_keys=True))

    def save_state(self):
        self.state["wall"] = time.time()
        atomic_write(os.path.join(self.dir, "state.json"), json.dumps(self.state))

    def journal(self, text):
        self.state["journal"] = (self.state["journal"] + [[round(time.time()), text]])[-300:]
        print("frostd: " + text, flush=True)

    # ------------------------------------------------------------ the filter

    def orig_dst(self, sock):
        if sock.family == socket.AF_INET:
            d = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
            return socket.inet_ntoa(d[4:8]), struct.unpack_from("!H", d, 2)[0]
        d = sock.getsockopt(socket.IPPROTO_IPV6, SO_ORIGINAL_DST, 28)
        return socket.inet_ntop(socket.AF_INET6, d[8:24]), struct.unpack_from("!H", d, 2)[0]

    def deny(self, what, name, why):
        self.stats["denied"] += 1
        self.denied = (self.denied + [[round(time.time()), what, name, why]])[-200:]

    async def decide(self, kind, host, target, ip):
        """-> (allow?, reason, matching block names, address to connect to instead or None)"""
        if host is None or re.search(r"^[0-9.]+$|:", host):
            return True, "", set(), None          # no name to judge (rare; plain IP addresses)
        blocks = self.index.host_blocks(host)
        if kind == "http" and target:
            blocks |= self.index.url_blocks(host + target)
        for b in sorted(blocks):
            if self.modes.get(b) == "block":
                return False, "block: " + b, blocks, None
        if host in ECH_PUBLIC:
            return False, "hidden site name (ECH)", blocks, None
        if self.cfg["family_filter"] and (ip is None or not is_private(ip)):
            v = await self.family.lookup(host)
            if v == "blocked":
                return False, "family filter", blocks, None
            if v == "nx":
                return False, "name does not exist", blocks, None
        override = None
        if self.cfg["safe_search"]:
            for rx, target_host in SAFE_SEARCH:
                if rx.match(host):
                    override = await self.safe_ip(target_host)
                    break
        return True, "", blocks, override

    async def safe_ip(self, name):
        hit = self.safe_ips.get(name)
        if hit and hit[1] > time.monotonic():
            return hit[0]
        try:
            infos = await asyncio.wait_for(self.loop.getaddrinfo(name, 443, family=socket.AF_INET, type=socket.SOCK_STREAM), 5)
            ip = infos[0][4][0]
        except Exception:
            ip = hit[0] if hit else None
        self.safe_ips[name] = (ip, time.monotonic() + (3600 if ip else 60))
        return ip

    async def on_client(self, reader, writer, kind):
        conn, uw, graceful = None, None, False
        port = 443 if kind == "tls" else 80
        try:
            sock = writer.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            ip = None
            if not self.test:
                ip, port = self.orig_dst(sock)
                if port in (self.tls_port, self.http_port) and is_private(ip):
                    return                     # someone connected to the filter directly
            try:
                if kind == "tls":
                    head, host = await asyncio.wait_for(wire.read_tls_head(reader), 10)
                    target = None
                else:
                    head, host, target = await asyncio.wait_for(wire.read_http_head(reader), 10)
            except wire.Reject as e:
                self.deny(kind, ip or "?", str(e))
                return
            ok, why, blocks, override = await self.decide(kind, host, target, ip)
            if not ok:
                self.deny(kind, host, why)
                if kind == "http":
                    writer.write(("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                                  "Blocked by Frostline (%s): %s\n" % (why, host)).encode())
                    await writer.drain()
                    graceful = True
                return
            if self.test:                      # no redirect in test mode: go where the name points
                ip = (await self.loop.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM))[0][4][0]
            ur, uw = await asyncio.wait_for(asyncio.open_connection(override or ip, port), 20)
            uw.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            self.stats["allowed"] += 1
            conn = Conn(host, blocks, (writer, uw))
            self.conns.add(conn)
            uw.write(head)
            await uw.drain()
            tasks = [asyncio.ensure_future(self.pipe(reader, uw, conn)), asyncio.ensure_future(self.pipe(ur, writer, conn))]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
            for t in pending:
                t.cancel()
            graceful = not pending and not [t for t in done if t.exception()]
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        except Exception as e:                 # never let one connection hurt the daemon
            self.health["last_conn_error"] = repr(e)
        finally:
            if conn:
                self.conns.discard(conn)
            for w in (writer, uw):
                if w is not None:
                    if graceful:      # a clean end flushes what is still buffered; anything else is a reset
                        try:
                            w.close()
                        except Exception:
                            pass
                    else:
                        hard_close(w)

    async def pipe(self, r, w, conn):
        while True:
            data = await r.read(65536)
            if not data:
                if w.can_write_eof():
                    w.write_eof()
                return
            conn.last = time.monotonic()
            w.write(data)
            await w.drain()

    def cut(self):
        """Drop open connections that the rules no longer allow."""
        for c in list(self.conns):
            c.blocks = self.index.host_blocks(c.host) if c.host else set()
            if any(self.modes.get(b) == "block" for b in c.blocks):
                c.abort()

    # ------------------------------------------------------------ apps

    def scan_processes(self):
        active = set()
        if not self.index.apps:
            return active
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            base = "/proc/" + pid
            try:
                if os.stat(base).st_uid < 1000:
                    continue
                with open(base + "/comm") as f:
                    comm = f.read().strip()
                with open(base + "/cmdline", "rb") as f:
                    cmd = f.read(4096).replace(b"\0", b" ").decode("utf-8", "replace").strip()
                try:
                    exe = os.readlink(base + "/exe")
                except OSError:
                    exe = ""
            except OSError:
                continue
            if not cmd or comm == "frost":
                continue
            hits = self.index.proc_blocks(comm, exe, cmd)
            blocking = sorted(b for b in hits if self.modes.get(b) == "block")
            if blocking:
                self.stats["killed"] += 1
                self.deny("app", comm, "block: " + blocking[0])
                if not self.test and self.state["armed"]:
                    try:
                        os.kill(int(pid), signal.SIGKILL)
                    except OSError:
                        pass
            else:
                active |= {b for b in hits if self.modes.get(b) == "meter"}
        return active

    # ------------------------------------------------------------ whole-laptop lock

    def enforce_screen(self):
        """While a screen block is in force, keep every desktop session locked and end text-console logins.
        A user listed in screen_except of every active screen block is left alone (the administrator)."""
        active = [b for name, b in self.cfg["blocks"].items() if b.get("screen") and self.modes.get(name) == "block"]
        was = getattr(self, "screen_on", False)
        self.screen_on = bool(active)
        if self.screen_on != was:
            self.journal("whole-laptop lock " + ("started" if self.screen_on else "ended"))
        if not active or self.test or not self.state["armed"]:
            return
        exempt = set.intersection(*(set(b.get("screen_except", [])) for b in active))
        p = subprocess.run(["loginctl", "list-sessions", "--json=short"], capture_output=True, text=True, timeout=5)
        try:
            sessions = json.loads(p.stdout) if p.returncode == 0 else []
        except ValueError:
            sessions = []
        for se in sessions:
            if int(se.get("uid", 0)) < 1000 or se.get("user") in exempt or se.get("class") not in ("user", "user-early", "user-incomplete"):
                continue
            sid = str(se["session"])
            rc, props = run(["loginctl", "show-session", sid, "-p", "Type", "-p", "LockedHint"], timeout=5)
            p = dict(ln.split("=", 1) for ln in props.splitlines() if "=" in ln)
            if p.get("Type") in ("wayland", "x11", "mir"):
                if p.get("LockedHint") != "yes":
                    run(["loginctl", "lock-session", sid], timeout=5)
                    self.stats["screen_locks"] = self.stats.get("screen_locks", 0) + 1
            else:
                run(["loginctl", "terminate-session", sid], timeout=5)
                self.journal("whole-laptop lock: ended a console login of %s" % se.get("user"))

    # ------------------------------------------------------------ system state

    def apply_nft(self):
        if self.test:
            return True
        if not self.state["armed"]:
            run(["nft", "delete", "table", "inet", "frostline"])
            return True
        strict = "    tcp dport != { %s } reject with tcp reset\n" % STRICT_TCP_PORTS if self.cfg["strict_ports"] else ""
        rc, out = run(["nft", "-f", "-"], NFT % {"tls": self.tls_port, "http": self.http_port, "strict": strict})
        self.health["nft"] = "ok" if rc == 0 else out[-300:]
        self.nft_strict = self.cfg["strict_ports"]
        return rc == 0

    def check_nft(self):
        if self.test or not self.state["armed"]:
            return
        rc, _ = run(["nft", "list", "chain", "inet", "frostline", "nat_out"])
        if rc != 0 or getattr(self, "nft_strict", None) != self.cfg["strict_ports"]:
            self.apply_nft()
            if rc != 0:                # the rules were gone for a while
                self.kill_direct()

    def write_policies(self, remove=False):
        """Managed-browser settings: no proxy, no hidden site names, and the URL rules a browser can enforce itself."""
        if self.test:
            return
        # Firefox reads its policies at start, so it gets the rules that never change. The Chrome family re-reads
        # them while running, so it gets whatever is blocked right now (a schedule or a used-up allowance too).
        always = [b for b in self.cfg["blocks"].values() if b["enabled"] and not b["schedule"] and not b["allowance"]]
        now = [b for n, b in self.cfg["blocks"].items() if self.modes.get(n) == "block"]
        if not self.state["armed"]:        # switched off: the browsers must not keep blocking on their own
            always, now = [], []
        urls = [u for b in always for u in b["urls"]]
        self.policy_for = sorted(n for n in self.cfg["blocks"] if self.modes.get(n) == "block")
        chrome = {"ProxyMode": "direct", "EncryptedClientHelloEnabled": False, "QuicAllowed": False,
                  "URLBlocklist": core.chrome_patterns([u for b in now for u in b["urls"]], [d for b in now for d in b["domains"]]),
                  "ExtensionSettings": {"*": {"blocked_permissions": ["proxy", "vpnProvider"]}}}
        if self.cfg["safe_search"]:
            chrome["ForceGoogleSafeSearch"] = True
        fox = {"Proxy": {"Mode": "none", "Locked": True}, "DisableEncryptedClientHello": True,
               "WebsiteFilter": {"Block": core.firefox_block(urls, [d for b in always for d in b["domains"]])},
               "Preferences": {"network.http.http3.enable": {"Value": False, "Status": "locked"}}}
        try:
            for d in CHROME_DIRS:
                p = os.path.join(d, "frostline.json")
                if remove:
                    if os.path.exists(p):
                        os.unlink(p)
                    continue
                os.makedirs(d, 0o755, exist_ok=True)
                atomic_write(p, json.dumps(chrome, indent=1))
            for d in FIREFOX_DIRS:
                p = os.path.join(d, "policies.json")
                try:
                    with open(p) as f:
                        cur = json.load(f)
                except (OSError, ValueError):
                    cur = {}
                pol = cur.setdefault("policies", {})
                for k, v in fox.items():
                    if remove:
                        pol.pop(k, None)
                    else:
                        pol[k] = v
                if remove and not os.path.exists(p):
                    continue
                os.makedirs(d, 0o755, exist_ok=True)
                atomic_write(p, json.dumps(cur, indent=1))
            self.health["policies"] = "ok"
        except OSError as e:
            self.health["policies"] = str(e)

    def kill_direct(self):
        """Connections opened before the filter existed never passed through it, and a browser can keep one
        open for hours. Reset every web connection of a normal user that is not one of ours."""
        if self.test or not self.state["armed"]:
            return 0
        ours = set()
        _, out = run(["ss", "-Htn", "state", "established", "( sport = :%d or sport = :%d )" % (self.tls_port, self.http_port)])
        for ln in out.splitlines():
            p = ln.split()
            if len(p) >= 4:
                ours.add(p[3])
        n = 0
        _, out = run(["ss", "-Htne", "state", "established", "( dport = :443 or dport = :80 )"])
        for ln in out.splitlines():
            p = ln.split()
            m = re.search(r"\buid:(\d+)", ln)
            if len(p) < 4 or not m or int(m.group(1)) < 1000 or p[2] in ours:
                continue
            ip = p[3].rsplit(":", 1)[0].strip("[]")
            if is_private(ip[7:] if ip.startswith("::ffff:") else ip):
                continue
            run(["ss", "-K", "src", p[2], "dst", p[3]])
            n += 1
        if n:
            self.journal("closed %d web connection(s) that were opened outside the filter" % n)
        return n

    def changed(self):
        """Call after any change to the rules."""
        self.save_cfg()
        self.index = core.Index(self.cfg)
        self.compute_modes()
        self.cut()
        self.write_policies()
        self.check_nft()
        self.save_state()

    async def arming_check(self):
        """Before the handoff only: if the filter breaks the web right after start, switch it off instead of leaving the user stuck."""
        if self.test or self.state["handoff"] or not self.state["armed"]:
            return
        await asyncio.sleep(3)
        probe = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "curl", "-sS", "-m", "8", "-o", "/dev/null", "https://www.cloudflare.com/"]
        for _ in range(3):
            rc, out = await self.loop.run_in_executor(None, lambda: run(probe, timeout=15))
            if rc == 0:
                self.health["arming"] = "ok"
                return
            await asyncio.sleep(2)
        rc2, _ = await self.loop.run_in_executor(None, lambda: run(probe[4:], timeout=15))
        if rc2 == 0:                       # the network works for root but not through the filter
            self.state["armed"] = False
            self.apply_nft()
            self.write_policies()
            self.health["arming"] = "FAILED, filter switched off: " + out[-200:]
            self.journal("self-test failed; the web filter is switched off (run: sudo frost arm)")
            self.save_state()
        else:
            self.health["arming"] = "no network during the self-test"

    # ------------------------------------------------------------ handoff and sudo

    def do_handoff(self, user, delay):
        pw = pwd.getpwnam(user)
        if pw.pw_uid < 1000:
            raise ValueError("%s is not a normal user" % user)
        if delay is not None:
            if not 1 <= int(delay) <= 43200:
                raise ValueError("delay must be 1 minute to 30 days")
            self.cfg["root_delay_min"] = int(delay)
        groups = []
        for g in ADMIN_GROUPS:
            try:
                if user in grp.getgrnam(g).gr_mem:
                    groups.append(g)
            except KeyError:
                pass
        if not self.test:
            if os.path.exists("/usr/local/sbin/zen-sudo"):
                rc, _ = run(["/usr/local/sbin/zen-sudo", "--check", "systemctl", "disable", "frostline.service"])
                if rc == 0:
                    raise ValueError("the zen-sudo gatekeeper would still let anyone disable Frostline; reinstall zen-sudo first (sudo sh .../zen-sudo/install.sh)")
            others = [f for f in os.listdir("/etc/sudoers.d") if f not in ("README", "zen-sudo") and not f.startswith(".")]
            if others:
                raise ValueError("other sudo rules exist in /etc/sudoers.d (%s); remove them first" % ", ".join(others))
            for g in groups:
                rc, out = run(["gpasswd", "-d", user, g])
                if rc != 0:
                    raise ValueError("could not remove %s from %s: %s" % (user, g, out))
            run(["passwd", "-l", "root"])
            for d in ("/run/sudo/ts", "/var/run/sudo-rs/ts", "/run/sudo-rs/ts"):
                run(["rm", "-rf", os.path.join(d, user), os.path.join(d, str(pw.pw_uid))])
            atomic_write(os.path.join(self.dir, "handoff-user"), user + "\n")
        self.state["handoff"] = {"user": user, "groups": groups, "since": round(time.time())}
        self.state["armed"] = True
        self.write_valve()
        self.journal("handoff: %s gave up %s; root now waits %d min" % (user, ", ".join(groups) or "no groups", self.cfg["root_delay_min"]))
        self.changed()
        return groups

    def write_valve(self):
        if not self.test:
            atomic_write(os.path.join(self.dir, "valve-delay-min"), "%d\n" % self.cfg["root_delay_min"])

    def do_handback(self):
        h = self.state["handoff"]
        if not h:
            raise ValueError("there is no handoff to undo")
        if not self.test:
            for g in h["groups"]:
                run(["gpasswd", "-a", h["user"], g])
            for f in ("/etc/sudoers.d/frostline-window", "/etc/sudoers.d/frostline-valve", os.path.join(self.dir, "handoff-user")):
                if os.path.exists(f):
                    os.unlink(f)
        self.state["handoff"], self.state["sudo_until"] = None, None
        self.journal("handback: %s has sudo again" % h["user"])
        self.save_state()

    def open_sudo_window(self, minutes):
        h = self.state["handoff"]
        if not h:
            return
        if not self.test:
            tmp = "/etc/sudoers.d/.frostline-window.tmp"
            atomic_write(tmp, "# Frostline: temporary sudo window, removed automatically\n%s ALL=(ALL:ALL) ALL\n" % h["user"], 0o440)
            rc, out = run(["visudo", "-cf", tmp])
            if rc != 0:
                os.unlink(tmp)
                self.journal("sudo window NOT opened: " + out[-200:])
                return
            os.replace(tmp, "/etc/sudoers.d/frostline-window")
        self.state["sudo_until"] = self.state["tclock"] + minutes * 60
        self.journal("sudo window open for %d min" % minutes)

    def close_sudo_window(self):
        if not self.test and os.path.exists("/etc/sudoers.d/frostline-window"):
            os.unlink("/etc/sudoers.d/frostline-window")
        self.state["sudo_until"] = None
        self.journal("sudo window closed")

    def do_uninstall(self):
        self.journal("uninstalling")
        if self.state["handoff"]:
            self.do_handback()
        self.write_policies(remove=True)
        if not self.test:
            run(["nft", "delete", "table", "inet", "frostline"])
            run(["systemctl", "disable", "frostline.service", "frostline-valve.timer"])
            run(["systemctl", "stop", "frostline-valve.timer"])
        self.exit_code = 77
        self.stop.set()

    # ------------------------------------------------------------ the clock and the tick

    def compute_modes(self):
        now = core.local_now(self.cfg)
        usage, modes = self.state["usage"], {}
        for name, b in self.cfg["blocks"].items():
            sec = 0
            if b["allowance"]:
                key = core.period_key(b["allowance"]["per"], now)
                u = usage.get(name)
                if not u or u.get("key") != key:
                    u = usage[name] = {"key": key, "sec": 0.0}
                sec = u["sec"]
            modes[name] = core.block_mode(b, sec, now)
        for name in list(usage):
            if name not in self.cfg["blocks"] or not self.cfg["blocks"][name]["allowance"]:
                del usage[name]
        newly = [n for n, m in modes.items() if m == "block" and self.modes.get(n) != "block"]
        self.modes = modes
        return newly

    def tick(self, n):
        st = self.state
        bt = time.clock_gettime(time.CLOCK_BOOTTIME)
        dt = max(0.0, bt - self.prev_bt)
        self.prev_bt = bt
        st["tclock"] += dt * self.scale
        # Time the laptop was off counts too, but only once the clock has been checked against the network,
        # so setting the hardware clock forward while offline gains nothing.
        if not self.credited and os.path.exists("/run/systemd/timesync/synchronized"):
            offline = (time.time() - (bt - self.start_bt)) - self.wall_at_load
            if 0 < offline < 400 * 86400:
                st["tclock"] += offline
            self.credited = True
        if not self.test and os.path.exists(os.path.join(self.dir, "DISARMED")) and not st["handoff"] and st["armed"]:
            st["armed"] = False
            self.apply_nft()
            self.write_policies()
            self.journal("switched off by the rescue file")
        if self.compute_modes():
            self.cut()
        if sorted(n for n, m in self.modes.items() if m == "block") != getattr(self, "policy_for", None):
            self.write_policies()      # what is blocked right now changed: tell the browsers
        mono = time.monotonic()
        active = set()
        for c in self.conns:
            if mono - c.last < 10:
                active |= c.blocks
        try:
            self.enforce_screen()
        except Exception as e:                  # never let a session problem stop the rest of the tick
            self.health["screen_error"] = repr(e)
        if n % 2 == 0:
            self.proc_active = self.scan_processes()
        for name in active | self.proc_active:
            if self.modes.get(name) == "meter":
                st["usage"][name]["sec"] += min(dt, 10.0)
        due = [p for p in st["pending"] if p["due"] <= st["tclock"]]
        for p in due:
            st["pending"].remove(p)
            try:
                core.plan(self.cfg, p["op"])
                self.apply_op(p["op"])
                self.journal("applied after the wait: " + p["text"])
            except Exception as e:
                self.journal("could not apply %r: %s" % (p["text"], e))
        if due:
            self.changed()
        if st["sudo_until"] is not None and st["tclock"] >= st["sudo_until"]:
            self.close_sudo_window()
        if n % 30 == 0:
            self.check_nft()
            self.save_state()

    def apply_op(self, op):
        if op["op"] == "sudo":
            self.open_sudo_window(int(op.get("minutes", 30)))
        elif op["op"] == "uninstall":
            self.do_uninstall()
        else:
            core.apply(self.cfg, op)
            if op["op"] == "global" and op["key"] == "root_delay_min":
                self.write_valve()

    # ------------------------------------------------------------ control socket

    def submit(self, op, uid):
        kind, delay, block, text = core.plan(self.cfg, op)
        setup = uid == 0 and not self.state["handoff"]
        if op["op"] == "sudo" and not self.state["handoff"]:
            raise ValueError("you still have sudo; a sudo window is for after the handoff")
        if kind == core.TIGHTEN or setup:
            self.apply_op(op)
            self.journal(("applied: " if kind == core.TIGHTEN else "applied at once by root (before the handoff): ") + text)
            self.changed()
            return {"applied": True, "text": text}
        if block and not core.lock_allows_request(self.cfg["blocks"][block], core.local_now(self.cfg)):
            w = self.cfg["blocks"][block]["lock"]["window"]
            raise ValueError("%r can only be loosened %s %s and %s" % (block, "outside" if w["mode"] == "lock" else "between", w["from"], w["to"]))
        for p in self.state["pending"]:
            if p["op"] == op:
                raise ValueError("that request is already waiting (id %s)" % p["id"])
        p = {"id": secrets.token_hex(3), "op": op, "text": text, "delay_min": delay,
             "filed": self.state["tclock"], "due": self.state["tclock"] + delay * 60}
        self.state["pending"].append(p)
        self.journal("request %s filed, waits %d min: %s" % (p["id"], delay, text))
        self.save_state()
        return {"applied": False, "text": text, "id": p["id"], "wait_min": delay}

    def status(self):
        st = self.state
        blocks = {}
        for name, b in self.cfg["blocks"].items():
            u = st["usage"].get(name, {})
            blocks[name] = {"mode": self.modes.get(name, "?"), "items": sum(len(b[k]) for k in ("domains", "keywords", "urls", "apps")),
                            "delay_min": b["lock"]["delay_min"], "allowance": b["allowance"], "used_sec": round(u.get("sec", 0)),
                            "schedule": bool(b["schedule"]), "window": b["lock"]["window"]}
        return {"version": core.VERSION, "armed": st["armed"], "handoff": st["handoff"], "health": self.health,
                "root_delay_min": self.cfg["root_delay_min"], "family_filter": self.cfg["family_filter"],
                "safe_search": self.cfg["safe_search"], "strict_ports": self.cfg["strict_ports"],
                "timezone": self.cfg["timezone"], "now": core.local_now(self.cfg).strftime("%a %H:%M"),
                "stats": dict(self.stats, open=len(self.conns), family_errors=self.family.errors),
                "pending": self.pending_view(), "blocks": blocks,
                "sudo_window_min_left": None if st["sudo_until"] is None else max(0, round((st["sudo_until"] - st["tclock"]) / 60))}

    def pending_view(self):
        return [{"id": p["id"], "text": p["text"], "delay_min": p["delay_min"],
                 "left_min": max(0, round((p["due"] - self.state["tclock"]) / 60, 1))} for p in self.state["pending"]]

    def command(self, req, uid):
        c = req.get("cmd")
        if c == "status":
            return self.status()
        if c == "config":
            return {"config": self.cfg}
        if c == "op":
            return self.submit(req["op"], uid)
        if c == "import":
            names = []
            for name, spec in req["blocks"].items():
                op = {"op": "create", "block": name, "spec": spec}
                core.plan(self.cfg, op)
                core.apply(self.cfg, op)
                names.append(name)
            self.journal("imported %d block(s)" % len(names))
            self.changed()
            return {"imported": names}
        if c == "pending":
            return {"pending": self.pending_view()}
        if c == "conns":
            hosts = {}
            for x in self.conns:
                hosts[x.host or "(no name)"] = hosts.get(x.host or "(no name)", 0) + 1
            return {"hosts": hosts}
        if c == "cancel":
            for p in self.state["pending"]:
                if p["id"] == req.get("id"):
                    self.state["pending"].remove(p)
                    self.journal("request %s cancelled: %s" % (p["id"], p["text"]))
                    self.save_state()
                    return {"cancelled": p["text"]}
            raise ValueError("no waiting request with id %r" % req.get("id"))
        if c == "log":
            return {"denied": self.denied[-int(req.get("n", 30)):], "journal": self.state["journal"][-int(req.get("n", 30)):]}
        if c in ("handoff", "handback", "arm", "disarm"):
            if uid != 0:
                raise ValueError("run this with sudo")
            if c == "handoff":
                if self.state["handoff"]:
                    raise ValueError("already handed off (user %s)" % self.state["handoff"]["user"])
                return {"groups": self.do_handoff(req["user"], req.get("delay")), "root_delay_min": self.cfg["root_delay_min"]}
            if c == "handback":
                self.do_handback()
                return {}
            if c == "disarm" and self.state["handoff"]:
                raise ValueError("not after the handoff; file a request instead")
            self.state["armed"] = c == "arm"
            for f in ([os.path.join(self.dir, "DISARMED")] if c == "arm" else []):
                if os.path.exists(f):
                    os.unlink(f)
            ok = self.apply_nft()
            self.write_policies()
            self.kill_direct()
            self.journal("filter switched %s by root" % ("on" if c == "arm" else "off"))
            self.save_state()
            if c == "arm":
                asyncio.ensure_future(self.arming_check())
            return {"armed": self.state["armed"], "nft": ok}
        if c == "advance" and self.test:
            self.state["tclock"] += float(req["seconds"])
            return {}
        raise ValueError("unknown command %r" % c)

    async def on_ctl(self, reader, writer):
        try:
            cred = writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            uid = struct.unpack("3i", cred)[1]
            req = json.loads(await asyncio.wait_for(reader.readline(), 10))
            resp = dict(self.command(req, uid), ok=True)
        except Exception as e:
            resp = {"ok": False, "error": str(e) or repr(e)}
        try:
            writer.write(json.dumps(resp).encode() + b"\n")
            await writer.drain()
        except OSError:
            pass
        writer.close()

    # ------------------------------------------------------------ main loop

    async def main(self):
        self.loop = asyncio.get_running_loop()
        self.stop = asyncio.Event()
        self.load()
        self.family = Family(self.loop)
        for sig in (signal.SIGTERM, signal.SIGINT):
            self.loop.add_signal_handler(sig, self.stop.set)
        for host in ("127.0.0.1", "::1"):
            for kind, port in (("tls", self.tls_port), ("http", self.http_port)):
                try:
                    await asyncio.start_server(lambda r, w, k=kind: self.on_client(r, w, k), host, port, backlog=512)
                except OSError as e:
                    if host == "127.0.0.1":
                        raise
                    self.health["ipv6"] = str(e)
        os.makedirs(self.rundir, 0o755, exist_ok=True)
        sock = os.path.join(self.rundir, "ctl.sock")
        if os.path.exists(sock):
            os.unlink(sock)
        await asyncio.start_unix_server(self.on_ctl, sock, limit=16 * 1024 * 1024)
        os.chmod(sock, 0o666)
        if not self.test and self.state["sudo_until"] is None and os.path.exists("/etc/sudoers.d/frostline-window"):
            os.unlink("/etc/sudoers.d/frostline-window")     # a window left over from before a restart
        self.compute_modes()
        self.apply_nft()
        self.kill_direct()
        self.write_policies()
        self.save_cfg()
        self.journal("started (%d blocks, filter %s)" % (len(self.cfg["blocks"]), "on" if self.state["armed"] else "OFF"))
        asyncio.ensure_future(self.arming_check())
        n = 0
        while not self.stop.is_set():
            try:
                self.tick(n)
            except Exception as e:
                self.health["last_tick_error"] = repr(e)
            n += 1
            try:
                await asyncio.wait_for(self.stop.wait(), 2)
            except asyncio.TimeoutError:
                pass
        self.save_state()


def main():
    test_dir = os.environ.get("FROSTLINE_TEST_DIR") if os.getuid() != 0 else None
    if os.getuid() != 0 and not test_dir:
        sys.exit("frostd must run as root")
    d = Daemon(test_dir)
    asyncio.run(d.main())
    sys.exit(d.exit_code)
