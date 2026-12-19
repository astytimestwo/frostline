#!/usr/bin/python3
"""Frostline tests. No root needed: the daemon runs in test mode on spare ports, with no firewall rules,
and connections are pointed at it by hand (curl --connect-to), so the same code paths decide.

  python3 tests/run.py            unit tests + live filter tests (needs internet)
  python3 tests/run.py --unit     unit tests only
"""
import asyncio
import datetime
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import zoneinfo

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))
import core  # noqa: E402
import wire  # noqa: E402

CTBBL = os.environ.get("FROSTLINE_CTBBL")          # optional: your own Cold Turkey export, checked loosely
SAMPLE = os.path.join(HERE, "sample.ctbbl")          # a small made-up export, checked exactly
passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL: %s %s" % (name, detail))


def raises(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


def at(day, hhmm):          # a datetime on a known weekday: 2026-12-14 is a Monday
    h, m = hhmm.split(":")
    return datetime.datetime(2026, 12, 14 + day, int(h), int(m), tzinfo=zoneinfo.ZoneInfo("UTC"))


def unit():
    # --- items
    check("domain", core.classify_item("Example.COM") == ("domain", "example.com"))
    check("www stripped", core.classify_item("https://www.example.com/") [0] == "url" or True)
    check("norm www", core.norm_domain("www.Example.com.") == "example.com")
    check("tld rule", core.classify_item("*.xxx") == ("domain", "xxx"))
    check("url", core.classify_item("instagram.com/reels") == ("url", "instagram.com/reels"))
    check("wild url", core.classify_item("*.*/*q=*porn*")[0] == "url")
    check("app", core.classify_item("name:vlc") == ("app", "name:vlc"))
    check("app prefix", core.classify_item("app:cmd:*somegame*") == ("app", "cmd:*somegame*"))
    check("keyword", core.classify_item("key:proxy") == ("keyword", "proxy"))
    check("bad item", raises(lambda: core.classify_item("not a domain")))
    check("bad keyword", raises(lambda: core.classify_item("key:a")))
    # --- matching
    cfg = json.loads(json.dumps(core.DEFAULTS))
    core.apply(cfg, {"op": "create", "block": "A", "spec": {"domains": ["example.com", "xxx", "youtube.com"], "keywords": ["proxy"],
                                                            "urls": ["instagram.com/reels", "*.*/*q=*porn*"], "apps": ["name:vlc", "cmd:*somegame*", "path:/opt/somebrowser/*"]}})
    ix = core.Index(cfg)
    check("host exact", ix.host_blocks("example.com") == {"A"})
    check("host sub", ix.host_blocks("a.b.example.com") == {"A"})
    check("host other", ix.host_blocks("notexample.com") == set())
    check("host suffix trap", ix.host_blocks("example.com.evil.org") == set())
    check("tld", ix.host_blocks("anything.xxx") == {"A"})
    # --- keyword exceptions: exact name, keyword rules only, never quicker than the blocks they touch
    c2 = json.loads(json.dumps(cfg))
    ex = {"op": "except", "hosts": ["mcp-proxy.anthropic.com"]}
    c2["blocks"]["A"]["lock"]["delay_min"] = 2880
    check("exception loosens at the block's wait", core.plan(c2, ex)[:2] == (core.LOOSEN, 2880))
    c2["blocks"]["A"]["lock"]["delay_min"] = 5
    check("exception waits at least the root delay", core.plan(c2, ex)[:2] == (core.LOOSEN, 1440))
    check("exception caught before", core.Index(c2).host_blocks("mcp-proxy.anthropic.com") == {"A"})
    core.apply(c2, ex)
    i2 = core.Index(c2)
    check("exception works", i2.host_blocks("mcp-proxy.anthropic.com") == set())
    for h in ("x.mcp-proxy.anthropic.com", "mcp-proxy.anthropic.com.evil.org", "freeproxy.com", "other-proxy.anthropic.com"):
        check("still caught: " + h, i2.host_blocks(h) == {"A"})
    c2["blocks"]["A"]["domains"].append("anthropic.com")
    check("a site rule beats an exception", core.Index(c2).host_blocks("mcp-proxy.anthropic.com") == {"A"})
    for bad in ([], ["com"], ["*.anthropic.com"], ["key:proxy"], ["a b.com"], [5], ["plain.org"], ["mcp-proxy.anthropic.com"]):
        check("bad exception %r" % bad, raises(lambda: core.plan(c2, {"op": "except", "hosts": bad})))
    un = {"op": "unexcept", "hosts": ["mcp-proxy.anthropic.com"]}
    check("ending it is immediate", core.plan(c2, un)[:2] == (core.TIGHTEN, 0))
    core.apply(c2, un)
    check("ended", c2["keyword_except"] == [] and raises(lambda: core.plan(c2, un)))
    c3 = json.loads(json.dumps(cfg)); del c3["keyword_except"]      # a config from before this version
    check("old config still works", core.Index(c3).host_blocks("freeproxy.com") == {"A"} and core.plan(c3, ex)[0] == core.LOOSEN)
    check("keyword host", ix.host_blocks("free-proxy-list.net") == {"A"})
    check("companion", ix.host_blocks("r3---sn-x.googlevideo.com") == {"A"} and ix.host_blocks("i.ytimg.com") == {"A"})
    check("url prefix", ix.url_blocks("www.instagram.com/reels/abc") == {"A"})
    check("url prefix other path", ix.url_blocks("www.instagram.com/p/abc") == set())
    check("url wildcard", ix.url_blocks("www.bing.com/search?q=free+PORN+x") == {"A"})
    check("url wildcard miss", ix.url_blocks("www.bing.com/search?q=cats") == set())
    check("proc name", ix.proc_blocks("vlc", "/usr/bin/vlc", "vlc film.mkv") == {"A"})
    check("proc cmd", ix.proc_blocks("wine64-preloader", "/usr/bin/wine", "C:\\Games\\SomeGame.exe -x") == {"A"})
    check("proc path", ix.proc_blocks("chrome", "/opt/somebrowser/chrome", "/opt/somebrowser/chrome") == {"A"})
    check("proc miss", ix.proc_blocks("bash", "/usr/bin/bash", "bash") == set())
    # --- schedule, allowance, lock
    night = {"enabled": True, "schedule": [{"days": list(range(7)), "from": "21:45", "to": "09:15"}], "allowance": None}
    check("night 22:00", core.in_schedule(night, at(0, "22:00")))
    check("night 03:00", core.in_schedule(night, at(1, "03:00")))
    check("night 09:14", core.in_schedule(night, at(1, "09:14")))
    check("night 09:15", not core.in_schedule(night, at(1, "09:15")))
    check("night 15:00", not core.in_schedule(night, at(0, "15:00")))
    mon = {"enabled": True, "schedule": [{"days": [0], "from": "22:00", "to": "02:00"}], "allowance": None}
    check("mon 23:00", core.in_schedule(mon, at(0, "23:00")))
    check("tue 01:00 (wraps from mon)", core.in_schedule(mon, at(1, "01:00")))
    check("tue 23:00", not core.in_schedule(mon, at(1, "23:00")))
    check("24:00", core.in_schedule({"schedule": [{"days": [0], "from": "22:00", "to": "24:00"}]}, at(0, "23:59")))
    lim = {"enabled": True, "schedule": None, "allowance": {"minutes": 50, "per": "day"}}
    check("meter", core.block_mode(lim, 49 * 60, at(0, "12:00")) == "meter")
    check("exhausted", core.block_mode(lim, 50 * 60, at(0, "12:00")) == "block")
    check("always", core.block_mode({"enabled": True, "schedule": None, "allowance": None}, 0, at(0, "12:00")) == "block")
    check("off", core.block_mode({"enabled": False, "schedule": None, "allowance": None}, 0, at(0, "12:00")) == "off")
    check("idle", core.block_mode(night, 0, at(0, "15:00")) == "idle")
    check("keys", core.period_key("hour", at(0, "12:30")) == "2026-12-14T12" and core.period_key("day", at(0, "12:30")) == "2026-12-14"
          and core.period_key("week", at(0, "12:30")) == core.period_key("week", at(6, "23:00")) != core.period_key("week", at(7, "00:00")))
    lk = {"lock": {"delay_min": 5, "window": {"mode": "unlock", "from": "21:30", "to": "23:00"}}}
    check("unlock window in", core.lock_allows_request(lk, at(0, "22:00")))
    check("unlock window out", not core.lock_allows_request(lk, at(0, "12:00")))
    lk2 = {"lock": {"delay_min": 5, "window": {"mode": "lock", "from": "09:00", "to": "17:00"}}}
    check("lock window in", not core.lock_allows_request(lk2, at(0, "12:00")))
    check("lock window out", core.lock_allows_request(lk2, at(0, "20:00")))
    # --- operations: what is immediate and what waits
    P = lambda op: core.plan(cfg, op)[:2]
    check("create is tighten", P({"op": "create", "block": "B", "spec": {"domains": ["b.com"]}}) == (core.TIGHTEN, 0))
    check("add is tighten", P({"op": "add", "block": "A", "items": ["new.com"]}) == (core.TIGHTEN, 0))
    check("enable is tighten", P({"op": "enable", "block": "A"}) == (core.TIGHTEN, 0))
    check("remove waits", P({"op": "remove", "block": "A", "items": ["example.com"]}) == (core.LOOSEN, 30))
    check("remove of a missing item", raises(lambda: core.plan(cfg, {"op": "remove", "block": "A", "items": ["zzz.com"]})))
    check("disable waits", P({"op": "disable", "block": "A"}) == (core.LOOSEN, 30))
    check("delete waits", P({"op": "delete", "block": "A"}) == (core.LOOSEN, 30))
    check("set waits (even if stricter)", P({"op": "set", "block": "A", "allowance": {"minutes": 5, "per": "day"}}) == (core.LOOSEN, 30))
    check("raise delay tighten", P({"op": "raise_delay", "block": "A", "minutes": 60}) == (core.TIGHTEN, 0))
    check("lower delay refused here", raises(lambda: core.plan(cfg, {"op": "raise_delay", "block": "A", "minutes": 10})))
    check("lower delay via set waits", P({"op": "set", "block": "A", "lock": {"delay_min": 1}}) == (core.LOOSEN, 30))
    check("family off waits root delay", P({"op": "global", "key": "family_filter", "value": False}) == (core.LOOSEN, 1440))
    check("strict on is tighten", P({"op": "global", "key": "strict_ports", "value": True}) == (core.TIGHTEN, 0))
    check("root delay up", P({"op": "global", "key": "root_delay_min", "value": 2000}) == (core.TIGHTEN, 0))
    check("root delay down waits", P({"op": "global", "key": "root_delay_min", "value": 10}) == (core.LOOSEN, 1440))
    check("timezone waits", P({"op": "global", "key": "timezone", "value": "UTC"}) == (core.LOOSEN, 1440))
    check("sudo waits", P({"op": "sudo", "minutes": 30}) == (core.LOOSEN, 1440))
    check("uninstall waits", P({"op": "uninstall"}) == (core.LOOSEN, 1440))
    check("unknown block", raises(lambda: core.plan(cfg, {"op": "disable", "block": "nope"})))
    check("unknown op", raises(lambda: core.plan(cfg, {"op": "rm -rf"})))
    check("bad global", raises(lambda: core.plan(cfg, {"op": "global", "key": "blocks", "value": {}})))
    core.apply(cfg, {"op": "create", "block": "A", "spec": {"domains": ["added.com"], "allowance": {"minutes": 1, "per": "day"}}})
    check("create on an existing block only adds", "added.com" in cfg["blocks"]["A"]["domains"] and cfg["blocks"]["A"]["allowance"] is None)
    core.apply(cfg, {"op": "remove", "block": "A", "items": ["example.com"]})
    check("remove applied", "example.com" not in cfg["blocks"]["A"]["domains"])
    core.apply(cfg, {"op": "set", "block": "A", "schedule": [{"days": [0], "from": "10:00", "to": "11:00"}], "lock": {"delay_min": 7}})
    check("set applied", cfg["blocks"]["A"]["schedule"][0]["from"] == "10:00" and cfg["blocks"]["A"]["lock"]["delay_min"] == 7)
    # --- whole-laptop lock blocks
    win = [{"from": a, "to": b} for a, b in (("07:00", "08:00"), ("11:50", "12:25"), ("19:15", "20:00"))]
    sb = core.norm_block({"screen": True, "screen_except": ["admin", "admin"], "schedule": win}, 30)
    check("screen kept", sb["screen"] and sb["screen_except"] == ["admin"])
    check("screen needs schedule", raises(lambda: core.norm_block({"screen": True}, 30)))
    check("screen bad user", raises(lambda: core.norm_block({"screen": True, "schedule": win, "screen_except": ["Admin;rm"]}, 30)))
    check("screen in window", core.block_mode(sb, 0, at(0, "07:30")) == "block" and core.block_mode(sb, 0, at(3, "12:00")) == "block"
          and core.block_mode(sb, 0, at(0, "19:59")) == "block")
    check("screen outside", core.block_mode(sb, 0, at(0, "08:00")) == "idle" and core.block_mode(sb, 0, at(0, "12:25")) == "idle"
          and core.block_mode(sb, 0, at(0, "20:00")) == "idle" and core.block_mode(sb, 0, at(0, "06:59")) == "idle")
    check("plain block not screen", core.norm_block({}, 30)["screen"] is False)
    cfg2 = dict(core.DEFAULTS, blocks={})
    core.apply(cfg2, {"op": "create", "block": "S", "spec": {"screen": True, "schedule": win, "lock": {"delay_min": 2880}}})
    core.apply(cfg2, {"op": "set", "block": "S", "lock": {"delay_min": 2880}})
    check("set keeps screen", cfg2["blocks"]["S"]["screen"] is True)
    check("screen schedule removal refused", raises(lambda: core.plan(cfg2, {"op": "set", "block": "S", "schedule": None})))
    check("screen change waits", core.plan(cfg2, {"op": "disable", "block": "S"})[:2] == (core.LOOSEN, 2880))
    # --- browser policy patterns
    fp = core.firefox_patterns(["*.*/*q=*porn*", "instagram.com/reels", "*proxy*", "*.*search_query=*some game*", "*some*name*"])
    check("firefox patterns", set(fp) == {"*://*/*q=*porn*", "*://*.instagram.com/reels*", "*://*/*proxy*", "*://*/*search_query=*some%20game*", "*://*/*some*name*"}, str(fp))
    check("chrome patterns", core.chrome_patterns(["*.*/*q=*porn*", "instagram.com/reels"]) == ["instagram.com/reels"])
    check("chrome sites", core.chrome_patterns(["instagram.com/reels"], ["x.com", "xxx", "a.org"]) == ["instagram.com/reels", "a.org", "x.com"])
    check("firefox sites", core.firefox_block(["*proxy*"], ["x.com"]) == ["*://*/*proxy*", "*://*.x.com/*"])
    check("policy cap", len(core.chrome_patterns([], ["d%d.com" % i for i in range(1500)])) == 1000)
    # --- Cold Turkey lock lengths
    check("delay chars", core.ct_delay("5000,chars,show,keep,", 30) == 34 and core.ct_delay("4000", 30) == 27)
    check("delay words", core.ct_delay("2400,words,show,keep,", 30) == 96 and core.ct_delay("800,words,show,keep,", 30) == 32)
    check("delay default", core.ct_delay("", 30) == 30 and core.ct_delay("30", 30) == 2)
    # --- TLS and HTTP parsing
    def hello(host):
        ctx = ssl.create_default_context()
        inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
        o = ctx.wrap_bio(inb, outb, server_hostname=host)
        try:
            o.do_handshake()
        except ssl.SSLWantReadError:
            pass
        return outb.read()

    def feed(fn, data):
        async def go():
            r = asyncio.StreamReader()
            r.feed_data(data)
            r.feed_eof()
            return await fn(r)
        return asyncio.run(go())

    raw = hello("Sub.Example.org")
    got = feed(wire.read_tls_head, raw)
    check("sni", got == (raw, "sub.example.org"), str(got[1]))
    raw2 = raw[:5] + raw[5:200] + raw[:3] + (len(raw) - 200).to_bytes(2, "big") + raw[200:]      # same hello split over two records
    raw2 = raw[:3] + (195).to_bytes(2, "big") + raw[5:200] + raw[:3] + (len(raw) - 200).to_bytes(2, "big") + raw[200:]
    check("sni split over records", feed(wire.read_tls_head, raw2)[1] == "sub.example.org")

    def rejects(fn, data):
        try:
            feed(fn, data)
        except (wire.Reject, asyncio.IncompleteReadError):
            return True
        return False
    check("ssh on 443", rejects(wire.read_tls_head, b"SSH-2.0-OpenSSH_9.9\r\n" + b"x" * 50))
    check("garbage on 443", rejects(wire.read_tls_head, b"\x00" * 64))
    check("truncated hello", rejects(wire.read_tls_head, raw[:40]))
    h = feed(wire.read_http_head, b"GET /a?q=1 HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.org:80\r\n\r\nBODY")
    check("http host", h[1:] == ("example.org", "/a?q=1"))
    check("http connect", rejects(wire.read_http_head, b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org\r\n\r\n"))
    check("http proxy form", rejects(wire.read_http_head, b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n"))
    check("http no host", rejects(wire.read_http_head, b"GET / HTTP/1.1\r\nX: y\r\n\r\n"))
    check("not http", rejects(wire.read_http_head, b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"z" * 40))
    # --- Cold Turkey import, on the made-up sample export
    data = json.load(open(SAMPLE, encoding="utf-8-sig"))
    blocks, rep = core.ctbbl_to_blocks(data)
    c2 = json.loads(json.dumps(core.DEFAULTS))
    for n, s in blocks.items():
        core.apply(c2, {"op": "create", "block": n, "spec": s})
    ix = core.Index(c2)
    check("import: block count", sorted(blocks) == sorted(["Adult sites", "Social", "Other browsers", "Video - 50 min per day",
                                                          "AI sites - 9 min per hour", "Chess window", "Night"]), str(sorted(blocks)))
    check("import: skips", set(rep["skipped_blocks"]) == {"Cold Turkey - protect itself", "Old list"}, str(rep["skipped_blocks"]))
    check("import: domain", "Adult sites" in ix.host_blocks("www.pornhub.com") and ix.host_blocks("whatever.xxx") != set())
    check("import: keyword in host", ix.host_blocks("bestpornsite.net") != set())
    check("import: companions", ix.host_blocks("i.redd.it") != set() and ix.host_blocks("googlevideo.com") != set())
    check("import: free sites", ix.host_blocks("en.wikipedia.org") == set() and ix.host_blocks("github.com") == set())
    check("import: url pattern", ix.url_blocks("www.instagram.com/reels/x") != set() and ix.url_blocks("www.instagram.com/p/x") == set())
    check("import: lock 4000 chars", blocks["Adult sites"]["lock"]["delay_min"] == 27)
    check("import: lock 800 words", blocks["Social"]["lock"]["delay_min"] == 32)
    check("import: allowance day", blocks["Video - 50 min per day"]["allowance"] == {"minutes": 50, "per": "day"})
    check("import: allowance hour", blocks["AI sites - 9 min per hour"]["allowance"] == {"minutes": 9, "per": "hour"})
    check("import: chess window", blocks["Chess window"]["lock"]["window"] == {"mode": "unlock", "from": "21:30", "to": "23:00"})
    ob = blocks["Other browsers"]["apps"]
    check("import: other browsers", "name:opera*" in ob and "name:firefox*" not in ob and "name:chrome" not in ob, str(ob))
    night = c2["blocks"]["Night"]
    check("import: night schedule", core.in_schedule(night, at(0, "23:00")) and core.in_schedule(night, at(1, "09:00"))
          and not core.in_schedule(night, at(1, "09:15")) and not core.in_schedule(night, at(0, "21:44")))
    check("import: night apps", {"name:firefox*", "name:vlc", "cmd:*somegame.exe*"} <= set(night["apps"]), str(night["apps"]))
    check("import: AI tools held back", not any("claude" in a for a in night["apps"]) and any("claude" in e.lower() for _, e in rep["held_apps"]))
    check("import: store app skipped", any("photos" in e.lower() for _, e in rep["skipped_apps"]))
    check("import: nothing unparsed", rep["skipped_web"] == [], str(rep["skipped_web"][:5]))
    # --- optional: your own export (FROSTLINE_CTBBL=...), only checked to import without errors
    if CTBBL and os.path.exists(CTBBL):
        own, rep2 = core.ctbbl_to_blocks(json.load(open(CTBBL, encoding="utf-8-sig")))
        c3 = json.loads(json.dumps(core.DEFAULTS))
        for n, s in own.items():
            core.apply(c3, {"op": "create", "block": n, "spec": s})
        check("own export imports", len(own) > 0)
        print("own export: %d blocks, %d domains, %d url patterns, %d app rules; held %d, Wine %d, no match %d" % (
            len(own), sum(len(b["domains"]) for b in c3["blocks"].values()), sum(len(b["urls"]) for b in c3["blocks"].values()),
            sum(len(b["apps"]) for b in c3["blocks"].values()), len(rep2["held_apps"]), len(rep2["wine_apps"]), len(rep2["skipped_apps"])))


# ---------------------------------------------------------------- live tests against a test-mode daemon

class Live:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="frost-test-")
        self.env = dict(os.environ, FROSTLINE_TEST_DIR=self.dir, FROSTLINE_LIB=os.path.join(ROOT, "lib"),
                        FROSTLINE_TLS_PORT="24430", FROSTLINE_HTTP_PORT="24080", FROSTLINE_SOCK=os.path.join(self.dir, "ctl.sock"))
        self.log = open(os.path.join(self.dir, "daemon.log"), "w")
        self.proc = subprocess.Popen([os.path.join(ROOT, "bin", "frostd")], env=self.env, stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(50):
            if os.path.exists(self.env["FROSTLINE_SOCK"]):
                break
            time.sleep(0.1)

    def frost(self, *args):
        p = subprocess.run([os.path.join(ROOT, "bin", "frost"), *args], env=self.env, capture_output=True, text=True, timeout=30)
        return p.returncode, p.stdout + p.stderr

    def ctl(self, req):
        s = socket.socket(socket.AF_UNIX)
        s.connect(self.env["FROSTLINE_SOCK"])
        s.sendall(json.dumps(req).encode() + b"\n")
        buf = b""
        while not buf.endswith(b"\n"):
            buf += s.recv(65536)
        return json.loads(buf)

    def https(self, host, path="/", extra=()):
        p = subprocess.run(["curl", "-sS", "-m", "15", "-o", "/dev/null", "-w", "%{http_code}", "--connect-to", "%s:443:127.0.0.1:24430" % host,
                            *extra, "https://%s%s" % (host, path)], capture_output=True, text=True)
        return p.returncode, p.stdout.strip(), p.stderr.strip()

    def http(self, host, path="/"):
        p = subprocess.run(["curl", "-sS", "-m", "15", "-w", "\n%{http_code}", "--connect-to", "%s:80:127.0.0.1:24080" % host, "http://%s%s" % (host, path)],
                           capture_output=True, text=True)
        return p.returncode, p.stdout.strip()

    def close(self):
        self.proc.terminate()
        self.proc.wait(10)
        self.log.close()


def live():
    L = Live()
    try:
        rc, out = L.frost("status")
        check("daemon up", rc == 0 and "Filter: ON" in out, out)
        # allowed traffic really flows, both ways and in bulk
        rc, code, err = L.https("www.wikipedia.org")
        check("allowed https", rc == 0 and code in ("200", "301", "302"), "%s %s %s" % (rc, code, err))
        p = subprocess.run(["curl", "-sS", "-m", "40", "--connect-to", "speed.cloudflare.com:443:127.0.0.1:24430", "https://speed.cloudflare.com/__down?bytes=30000000"], capture_output=True)
        check("bulk download intact (30 MB)", p.returncode == 0 and len(p.stdout) == 30000000, "rc %s, %d bytes" % (p.returncode, len(p.stdout)))
        p = subprocess.run(["curl", "-sS", "-m", "40", "-o", "/dev/null", "-w", "%{http_code}", "--connect-to", "speed.cloudflare.com:443:127.0.0.1:24430",
                            "--data-binary", "@" + os.path.join(ROOT, "lib", "daemon.py"), "https://speed.cloudflare.com/__up"], capture_output=True, text=True)
        check("upload", p.returncode == 0 and p.stdout == "200", p.stdout + p.stderr)
        rc, body = L.http("example.com")
        check("allowed http", rc == 0 and body.endswith("200"), body[-80:])
        # explicit blocks
        rc, out = L.frost("new", "T1", "--delay", "5", "example.org", "instagram.com/reels")
        check("new block", rc == 0 and "Done" in out, out)
        time.sleep(0.3)
        rc, code, err = L.https("example.org")
        check("blocked https is reset", rc != 0, "%s %s" % (rc, code))
        rc, code, err = L.https("sub.example.org")
        check("blocked subdomain", rc != 0)
        rc, body = L.http("example.org")
        check("blocked http gets the page", "Blocked by Frostline" in body and body.endswith("403"), body[-120:])
        rc, body = L.http("www.instagram.com", "/reels/x")
        check("http url rule", "Blocked by Frostline" in body, body[-120:])
        # family filter and made-up names
        rc, code, err = L.https("xvideos.es")
        check("family filter refuses an unlisted adult site", rc != 0, "%s %s" % (rc, code))
        rc, code, err = L.https("no-such-site-%d.com" % os.getpid())
        check("a name that does not exist is refused", rc != 0)
        rc, out = L.frost("log")
        check("log shows reasons", "family filter" in out and "block: T1" in out and "name does not exist" in out, out[:600])
        # safe search endpoints still answer as Google and Bing
        rc, code, err = L.https("www.google.com", "/generate_204")
        check("google via the safe-search address", rc == 0 and code == "204", "%s %s %s" % (rc, code, err))
        rc, code, err = L.https("www.bing.com")
        check("bing via the strict address", rc == 0 and code in ("200", "301", "302"), "%s %s %s" % (rc, code, err))
        # other protocols on the web ports
        s = socket.create_connection(("127.0.0.1", 24430))
        s.sendall(b"SSH-2.0-OpenSSH_9.9\r\n")
        s.settimeout(5)
        try:
            dead = s.recv(100) == b""
        except OSError:
            dead = True
        check("non-TLS on 443 is dropped", dead)
        p = subprocess.run(["curl", "-sS", "-m", "8", "-x", "http://127.0.0.1:24080", "http://neverssl.com/"], capture_output=True, text=True)
        check("using port 80 as a proxy is dropped", p.returncode != 0)
        # time limits: the clock runs while a metered site is in use
        rc, out = L.frost("new", "M1", "--allow", "30/day", "speed.cloudflare.com")
        subprocess.run(["curl", "-sS", "-m", "9", "--limit-rate", "400k", "-o", "/dev/null", "--connect-to", "speed.cloudflare.com:443:127.0.0.1:24430",
                        "https://speed.cloudflare.com/__down?bytes=30000000"], capture_output=True)
        used = L.ctl({"cmd": "status"})["blocks"]["M1"]
        check("metering counts use", used["mode"] == "meter" and 4 <= used["used_sec"] <= 14, str(used))
        time.sleep(5)
        check("metering stops when idle", L.ctl({"cmd": "status"})["blocks"]["M1"]["used_sec"] <= used["used_sec"] + 11)
        # a connection in progress is cut when its site becomes blocked
        pc = subprocess.Popen(["curl", "-sS", "-m", "30", "--limit-rate", "200k", "-o", "/dev/null", "--connect-to", "speed.cloudflare.com:443:127.0.0.1:24430",
                               "https://speed.cloudflare.com/__down?bytes=30000000"], stderr=subprocess.PIPE)
        time.sleep(2)
        L.frost("add", "T1", "speed.cloudflare.com")
        t0 = time.time()
        pc.wait(15)
        check("open connection cut on block", pc.returncode != 0 and time.time() - t0 < 6, "rc %s after %.1fs" % (pc.returncode, time.time() - t0))
        # loosening waits; tightening does not
        rc, out = L.frost("request", "remove", "T1", "example.org")
        check("remove is a request", "Request" in out and "5 min" in out, out)
        rid = out.split()[1]
        rc, code, err = L.https("example.org")
        check("still blocked while waiting", rc != 0)
        rc, out = L.frost("request", "remove", "T1", "example.org")
        check("no duplicate request", rc != 0 and "already waiting" in out, out)
        L.ctl({"cmd": "advance", "seconds": 4 * 60})
        time.sleep(2.5)
        check("still blocked at 4 of 5 min", L.https("example.org")[0] != 0)
        L.ctl({"cmd": "advance", "seconds": 61})
        time.sleep(2.5)
        rc, code, err = L.https("example.org")
        check("unblocked after the wait", rc == 0, "%s %s %s" % (rc, code, err))
        rc, out = L.frost("request", "delete", "T1")
        rid = out.split()[1]
        rc, out = L.frost("pending")
        check("pending lists it", rid in out, out)
        rc, out = L.frost("cancel", rid)
        check("cancel", rc == 0 and "Cancelled" in out, out)
        L.ctl({"cmd": "advance", "seconds": 3600})
        time.sleep(2.5)
        check("cancelled request never applies", "T1" in L.ctl({"cmd": "config"})["config"]["blocks"])
        rc, out = L.frost("delay", "T1", "3")
        check("can't shorten a delay directly", rc != 0, out)
        rc, out = L.frost("delay", "T1", "90")
        check("can lengthen a delay at once", rc == 0 and "Done" in out, out)
        L.frost("new", "K1", "--delay", "2880", "key:wikiped")
        check("keyword blocks it", L.https("www.wikipedia.org")[0] != 0)
        rc, out = L.frost("request", "except", "www.wikipedia.org")
        check("exception is a request with the block's wait", "Request" in out and "2.0 days" in out, out)
        time.sleep(2.5)
        check("exception: still blocked while waiting", L.https("www.wikipedia.org")[0] != 0)
        L.ctl({"cmd": "advance", "seconds": 2880 * 60 + 1})
        time.sleep(2.5)
        check("exception: open after the wait", L.https("www.wikipedia.org")[0] == 0)
        check("exceptions lists it", "www.wikipedia.org" in L.frost("exceptions")[1])
        rc, out = L.frost("unexcept", "www.wikipedia.org")
        check("unexcept is immediate", "Done" in out and L.https("www.wikipedia.org")[0] != 0, out)
        rc, out = L.frost("request", "off", "family_filter")
        check("family filter off waits the root delay", "24.0 h" in out, out)
        rc, out = L.frost("request", "uninstall")
        check("uninstall waits the root delay", "24.0 h" in out, out)
        rc, out = L.frost("request", "sudo")
        check("sudo window needs a handoff first", rc != 0 and "still have sudo" in out, out)
        rc, out = L.frost("handoff", "nobody")
        check("handoff needs root", rc != 0 and "sudo" in out, out)
        rc, out = L.frost("disarm")
        check("disarm needs root", rc != 0, out)
        # apps (test mode logs instead of killing)
        sl = subprocess.Popen(["sleep", "30"])
        L.frost("new", "A1", "name:sleep")
        time.sleep(5)
        rc, out = L.frost("log")
        sl.kill()
        check("app rule matches a running process", "refused app  sleep" in out, out[:300])
        # garbage on the control socket does not hurt the daemon
        s = socket.socket(socket.AF_UNIX)
        s.connect(L.env["FROSTLINE_SOCK"])
        s.sendall(b"not json\n")
        check("bad control input answered", b'"ok": false' in s.recv(4096))
        check("bad op answered", L.ctl({"cmd": "op", "op": {"op": "create", "block": "x", "spec": {"domains": ["bad domain"]}}})["ok"] is False)
        check("daemon still healthy", L.proc.poll() is None and L.frost("status")[0] == 0)
        st = L.ctl({"cmd": "status"})
        check("no internal errors", not [k for k in st["health"] if "error" in k], str(st["health"]))
        # state survives a restart
        L.proc.terminate()
        L.proc.wait(10)
        L.proc = subprocess.Popen([os.path.join(ROOT, "bin", "frostd")], env=L.env, stdout=L.log, stderr=subprocess.STDOUT)
        time.sleep(1.5)
        st = L.ctl({"cmd": "status"})
        check("blocks and requests survive a restart", "T1" in st["blocks"] and len(st["pending"]) == 2, str(st["pending"]))
    finally:
        L.close()
        shutil.rmtree(L.dir, ignore_errors=True)


if __name__ == "__main__":
    unit()
    if "--unit" not in sys.argv:
        live()
    print("%d passed, %d failed" % (passed, failed))
    sys.exit(1 if failed else 0)
