"""Frostline core: the rules logic. Pure functions, no system access, so it can be tested without root.

Principles
  - Tightening is immediate. Loosening waits (each block's own delay; system-wide changes wait the root delay).
  - All blocks only restrict. A site or app is blocked if ANY block blocks it right now.
"""
import datetime
import fnmatch
import math
import re
import zoneinfo

VERSION = "0.1"
TIGHTEN, LOOSEN = "tighten", "loosen"

DEFAULTS = {
    "version": 1,
    "timezone": "UTC",            # fixed at first start from the system's zone; later changes to the system zone are ignored
    "root_delay_min": 1440,       # wait for: sudo window, uninstall, switching a global protection off
    "default_delay_min": 30,      # lock delay for new blocks
    "family_filter": True,        # also refuse sites that Cloudflare's family resolver marks as adult or malware
    "safe_search": True,          # Google, Bing and DuckDuckGo are sent to their safe-search endpoints
    "strict_ports": False,        # only allow common ports to the internet (stops proxies and Tor on odd ports; breaks torrents)
    "keyword_except": [],         # exact site names that keyword rules (key:word) leave alone; every other rule still applies
    "blocks": {},
}
GLOBAL_BOOL = ("family_filter", "safe_search", "strict_ports")
GLOBAL_INT = ("root_delay_min", "default_delay_min")

# Sites that are useless to block without their content hosts.
COMPANIONS = {
    "youtube.com": ["youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "youtubei.googleapis.com"],
    "instagram.com": ["cdninstagram.com"],
    "twitch.tv": ["ttvnw.net", "jtvnw.net"],
    "discord.com": ["discord.gg", "discordapp.com", "discordapp.net", "discord.media"],
    "reddit.com": ["redd.it", "redditmedia.com", "redditstatic.com"],
    "x.com": ["twitter.com", "twimg.com", "t.co"],
    "telegram.org": ["t.me", "telegram.me"],
    "chatgpt.com": ["chat.openai.com"],
}

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
APP_RE = re.compile(r"^(name|path|cmd):\S.*$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
HHMM_RE = re.compile(r"^([01]?\d|2[0-4]):([0-5]\d)$")


# ---------------------------------------------------------------- items

def norm_domain(s):
    s = s.strip().lower()
    s = re.sub(r"^[a-z]+://", "", s).split("/")[0].rstrip(".")
    if s.startswith("*."):
        s = s[2:]
    if s.startswith("www."):
        s = s[4:]
    return s if DOMAIN_RE.match(s) else None


def classify_item(s):
    """What a user-typed item is: ('domain'|'keyword'|'url'|'app', value). Raises ValueError."""
    s = s.strip()
    if not s:
        raise ValueError("empty item")
    if s.startswith("app:"):
        s = s[4:]
    if APP_RE.match(s):
        return "app", s
    if s.startswith("key:"):
        k = s[4:].strip().lower()
        if not re.match(r"^[a-z0-9-]{3,40}$", k):
            raise ValueError("a keyword is 3 to 40 letters, digits or dashes: %r" % s)
        return "keyword", k
    low = s.lower()
    if "*" in low or "/" in low or "?" in low:
        if low.startswith("*.") and "*" not in low[2:] and "/" not in low:
            d = norm_domain(low)
            if d:
                return "domain", d
        return "url", re.sub(r"^[a-z]+://", "", low).split("#")[0]
    d = norm_domain(low)
    if not d:
        raise ValueError("not a domain, URL pattern or app rule: %r" % s)
    return "domain", d


def hhmm(s):
    m = HHMM_RE.match(s)
    if not m or (int(m.group(1)) == 24 and m.group(2) != "00"):
        raise ValueError("time must be HH:MM, got %r" % s)
    return int(m.group(1)) * 60 + int(m.group(2))


def parse_range(s):
    """'21:45-09:15' -> ('21:45', '09:15')"""
    a, _, b = s.partition("-")
    hhmm(a), hhmm(b)
    return a, b


def norm_block(spec, default_delay):
    """Validated, canonical copy of a block spec. Raises ValueError."""
    if not isinstance(spec, dict):
        raise ValueError("a block must be an object")
    b = {"enabled": bool(spec.get("enabled", True)), "domains": [], "keywords": [], "urls": [], "apps": [],
         "schedule": None, "allowance": None, "lock": {"delay_min": int(default_delay), "window": None},
         "screen": bool(spec.get("screen", False)), "screen_except": []}
    for u in spec.get("screen_except", []):
        if not isinstance(u, str) or not USER_RE.match(u):
            raise ValueError("bad user name %r" % u)
        b["screen_except"].append(u)
    b["screen_except"] = sorted(set(b["screen_except"]))
    if b["screen"] and not spec.get("schedule"):
        raise ValueError("a screen lock needs a schedule (it would lock the laptop all the time)")
    for d in spec.get("domains", []):
        n = norm_domain(d)
        if not n:
            raise ValueError("bad domain %r" % d)
        b["domains"].append(n)
    for k in spec.get("keywords", []):
        b["keywords"].append(classify_item("key:" + k)[1])
    for u in spec.get("urls", []):
        u = str(u).strip().lower()
        if not u or len(u) > 300 or " " in u.strip("*") and "/" not in u and "=" not in u and "*" not in u:
            raise ValueError("bad URL pattern %r" % u)
        b["urls"].append(u)
    for a in spec.get("apps", []):
        if not APP_RE.match(str(a)) or len(a) > 300:
            raise ValueError("bad app rule %r (use name:, path: or cmd:)" % a)
        b["apps"].append(a)
    for k in ("domains", "keywords", "urls", "apps"):
        b[k] = sorted(set(b[k]))
    sch = spec.get("schedule")
    if sch:
        out = []
        for w in sch:
            days = sorted(set(int(d) % 7 for d in w.get("days", range(7))))
            hhmm(w["from"]), hhmm(w["to"])
            if not days or w["from"] == w["to"]:
                raise ValueError("empty schedule window")
            out.append({"days": days, "from": w["from"], "to": w["to"]})
        b["schedule"] = out
    al = spec.get("allowance")
    if al:
        if al.get("per") not in ("hour", "day", "week") or not 1 <= int(al.get("minutes", 0)) <= 10080:
            raise ValueError("allowance needs minutes and per: hour, day or week")
        b["allowance"] = {"minutes": int(al["minutes"]), "per": al["per"]}
    lk = spec.get("lock") or {}
    if "delay_min" in lk:
        if not 1 <= int(lk["delay_min"]) <= 43200:
            raise ValueError("delay must be 1 minute to 30 days")
        b["lock"]["delay_min"] = int(lk["delay_min"])
    w = lk.get("window")
    if w:
        if w.get("mode") not in ("lock", "unlock"):
            raise ValueError("window mode is lock or unlock")
        hhmm(w["from"]), hhmm(w["to"])
        b["lock"]["window"] = {"mode": w["mode"], "from": w["from"], "to": w["to"]}
    return b


def with_companions(domains):
    out = set(domains)
    for d in domains:
        out.update(COMPANIONS.get(d, ()))
    return sorted(out)


# ---------------------------------------------------------------- matching

def url_regex(pattern):
    """A Cold Turkey style pattern, matched against 'host/path?query' (no scheme)."""
    p = pattern.lower()
    if "*" in p:
        return re.compile("^" + ".*".join(re.escape(x) for x in p.split("*")) + "$", re.S)
    host, _, rest = p.partition("/")
    return re.compile(r"^(?:[^/]*\.)?" + re.escape(host) + (r"/" + re.escape(rest) if rest else r"(?:/|$)") + ".*", re.S)


class Index:
    """Lookup tables built from the enabled blocks."""

    def __init__(self, cfg):
        self.dom, self.kw, self.url, self.apps = {}, [], [], []
        self.kw_except = frozenset(cfg.get("keyword_except", ()))
        for name, b in cfg["blocks"].items():
            if not b["enabled"]:
                continue
            for d in b["domains"]:
                self.dom.setdefault(d, set()).add(name)
            for k in b["keywords"]:
                self.kw.append((k, name))
            for u in b["urls"]:
                self.url.append((url_regex(u), name))
            for a in b["apps"]:
                kind, _, pat = a.partition(":")
                self.apps.append((kind, pat.lower(), name))

    def host_blocks(self, host):
        out = set()
        parts = host.split(".")
        for i in range(len(parts)):
            out |= self.dom.get(".".join(parts[i:]), set())
        if host not in self.kw_except:        # exact name only: subdomains and look-alikes are still caught
            for k, name in self.kw:
                if k in host:
                    out.add(name)
        return out

    def url_blocks(self, url):
        url = url.lower()
        return {name for rx, name in self.url if rx.match(url)}

    def proc_blocks(self, comm, exe, cmdline):
        out = set()
        base = exe.rsplit("/", 1)[-1].lower()
        comm, exe_l, cmd_l = comm.lower(), exe.lower(), cmdline.lower()
        for kind, pat, name in self.apps:
            if kind == "name":
                hit = fnmatch.fnmatchcase(comm, pat) or fnmatch.fnmatchcase(base, pat)
            elif kind == "path":
                hit = fnmatch.fnmatchcase(exe_l, pat)
            else:
                hit = fnmatch.fnmatchcase(cmd_l, pat)
            if hit:
                out.add(name)
        return out


# ---------------------------------------------------------------- time

def local_now(cfg, wall=None):
    tz = zoneinfo.ZoneInfo(cfg["timezone"])
    return datetime.datetime.fromtimestamp(wall, tz) if wall is not None else datetime.datetime.now(tz)


def in_window(minute, frm, to):
    a, b = hhmm(frm), hhmm(to)
    return a <= minute < b if a < b else (minute >= a or minute < b)


def in_schedule(block, now):
    sch = block.get("schedule")
    if not sch:
        return True
    m, wd = now.hour * 60 + now.minute, now.weekday()
    for w in sch:
        a, b = hhmm(w["from"]), hhmm(w["to"])
        if a < b:
            if wd in w["days"] and a <= m < b:
                return True
        elif (wd in w["days"] and m >= a) or ((wd - 1) % 7 in w["days"] and m < b):
            return True
    return False


def period_key(per, now):
    if per == "hour":
        return now.strftime("%Y-%m-%dT%H")
    if per == "week":
        y, w, _ = now.isocalendar()
        return "%d-W%02d" % (y, w)
    return now.strftime("%Y-%m-%d")


def block_mode(block, used_sec, now):
    """off: disabled. idle: outside its schedule. meter: allowed, time is counted. block: blocked."""
    if not block["enabled"]:
        return "off"
    if not in_schedule(block, now):
        return "idle"
    al = block.get("allowance")
    if not al:
        return "block"
    return "block" if used_sec >= al["minutes"] * 60 else "meter"


def lock_allows_request(block, now):
    w = block["lock"].get("window")
    if not w:
        return True
    inside = in_window(now.hour * 60 + now.minute, w["from"], w["to"])
    return (not inside) if w["mode"] == "lock" else inside


# ---------------------------------------------------------------- operations

def _items(op):
    out = {"domains": [], "keywords": [], "urls": [], "apps": []}
    key = {"domain": "domains", "keyword": "keywords", "url": "urls", "app": "apps"}
    for s in op.get("items", []):
        kind, val = classify_item(s)
        out[key[kind]].append(val)
    return out


def _block(cfg, op):
    name = op.get("block")
    if name not in cfg["blocks"]:
        raise ValueError("no block named %r" % name)
    return name, cfg["blocks"][name]


def _hosts(op):
    """Exact site names for a keyword exception. No wildcards, and no bare endings such as 'com'."""
    out = []
    for s in op.get("hosts") or []:
        h = s.strip().lower() if isinstance(s, str) else ""
        if "." not in h or not DOMAIN_RE.match(h):
            raise ValueError("an exception is one exact site name, like mcp.example.com: %r" % (s,))
        out.append(h)
    if not out:
        raise ValueError("name at least one site")
    return sorted(set(out))


def _name_ok(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 80 or name != name.strip() or re.search(r"[\x00-\x1f]", name):
        raise ValueError("bad block name")


def plan(cfg, op):
    """Classify an operation without applying it: (TIGHTEN|LOOSEN, delay_min, block or None, text)."""
    t = op.get("op")
    root = cfg["root_delay_min"]
    if t == "create":
        _name_ok(op.get("block"))
        norm_block(op.get("spec") or {}, cfg["default_delay_min"])
        new = op["block"] not in cfg["blocks"]
        return TIGHTEN, 0, op["block"], ("create block %r" if new else "add the items of %r to the existing block") % op["block"]
    if t == "add":
        name, _ = _block(cfg, op)
        it = _items(op)
        n = sum(len(v) for v in it.values())
        if not n:
            raise ValueError("nothing to add")
        return TIGHTEN, 0, name, "add %d item(s) to %r" % (n, name)
    if t == "enable":
        name, _ = _block(cfg, op)
        return TIGHTEN, 0, name, "enable %r" % name
    if t == "raise_delay":
        name, b = _block(cfg, op)
        if int(op["minutes"]) <= b["lock"]["delay_min"]:
            raise ValueError("that is not longer than the current delay (%d min); use: frost request set" % b["lock"]["delay_min"])
        norm_block({"lock": {"delay_min": op["minutes"]}}, 1)
        return TIGHTEN, 0, name, "raise the delay of %r to %d min" % (name, int(op["minutes"]))
    if t in ("remove", "disable", "delete", "set"):
        name, b = _block(cfg, op)
        if t == "remove":
            it = _items(op)
            if not any(x in b[k] for k, v in it.items() for x in v):
                raise ValueError("none of those items are in %r" % name)
            text = "remove %s from %r" % (", ".join(x for v in it.values() for x in v)[:120], name)
        elif t == "set":
            fields = {k: op[k] for k in ("schedule", "allowance", "lock") if k in op}
            if not fields:
                raise ValueError("nothing to set")
            merged = dict(b, **{k: v for k, v in fields.items() if k != "lock"})
            if "lock" in fields:
                merged["lock"] = dict(b["lock"], **(fields["lock"] or {}))
            norm_block(merged, b["lock"]["delay_min"])
            text = "change %s of %r" % (", ".join(sorted(fields)), name)
        else:
            text = "%s block %r" % (t, name)
        return LOOSEN, b["lock"]["delay_min"], name, text
    if t == "except":
        hosts = [h for h in _hosts(op) if h not in cfg.get("keyword_except", ())]
        if not hosts:
            raise ValueError("already an exception")
        delay = root
        for h in hosts:
            hit = [b for b in cfg["blocks"].values() if any(k in h for k in b["keywords"])]
            if not hit:
                raise ValueError("no keyword rule catches %s, so it needs no exception" % h)
            delay = max([delay] + [b["lock"]["delay_min"] for b in hit])     # never quicker than removing the keyword
        return LOOSEN, delay, None, "let keyword rules skip %s" % ", ".join(hosts)
    if t == "unexcept":
        hosts = _hosts(op)
        if not any(h in cfg.get("keyword_except", ()) for h in hosts):
            raise ValueError("not an exception: %s" % ", ".join(hosts))
        return TIGHTEN, 0, None, "end the keyword exception for %s" % ", ".join(hosts)
    if t == "global":
        k, v = op.get("key"), op.get("value")
        if k in GLOBAL_BOOL:
            if not isinstance(v, bool):
                raise ValueError("%s is on or off" % k)
            if v == cfg[k]:
                raise ValueError("%s is already %s" % (k, "on" if v else "off"))
            return (TIGHTEN, 0, None, "switch %s on" % k) if v else (LOOSEN, root, None, "switch %s off" % k)
        if k in GLOBAL_INT:
            v = int(v)
            if not 1 <= v <= 43200:
                raise ValueError("delay must be 1 minute to 30 days")
            if v == cfg[k]:
                raise ValueError("%s is already %d" % (k, v))
            return (TIGHTEN, 0, None, "raise %s to %d min" % (k, v)) if v > cfg[k] else (LOOSEN, root, None, "lower %s to %d min" % (k, v))
        if k == "timezone":
            zoneinfo.ZoneInfo(v)
            return LOOSEN, root, None, "change the timezone to %s" % v
        raise ValueError("unknown setting %r" % k)
    if t == "sudo":
        m = int(op.get("minutes", 30))
        if not 1 <= m <= 240:
            raise ValueError("a sudo window is 1 to 240 minutes")
        return LOOSEN, root, None, "open a %d-minute sudo window" % m
    if t == "uninstall":
        return LOOSEN, root, None, "uninstall Frostline"
    raise ValueError("unknown operation %r" % t)


def apply(cfg, op):
    """Apply a block or global operation to cfg (sudo and uninstall are the daemon's)."""
    t = op["op"]
    if t == "create":
        spec = norm_block(op.get("spec") or {}, cfg["default_delay_min"])
        spec["domains"] = with_companions(spec["domains"])
        cur = cfg["blocks"].get(op["block"])
        if cur is None:
            cfg["blocks"][op["block"]] = spec
        else:
            for k in ("domains", "keywords", "urls", "apps"):
                cur[k] = sorted(set(cur[k]) | set(spec[k]))
    elif t == "add":
        _, b = _block(cfg, op)
        it = _items(op)
        it["domains"] = with_companions(it["domains"])
        for k, v in it.items():
            b[k] = sorted(set(b[k]) | set(v))
    elif t == "enable":
        _block(cfg, op)[1]["enabled"] = True
    elif t == "raise_delay":
        _block(cfg, op)[1]["lock"]["delay_min"] = int(op["minutes"])
    elif t == "remove":
        _, b = _block(cfg, op)
        for k, v in _items(op).items():
            b[k] = [x for x in b[k] if x not in v]
    elif t == "disable":
        _block(cfg, op)[1]["enabled"] = False
    elif t == "delete":
        del cfg["blocks"][_block(cfg, op)[0]]
    elif t == "set":
        name, b = _block(cfg, op)
        merged = dict(b)
        for k in ("schedule", "allowance"):
            if k in op:
                merged[k] = op[k]
        if "lock" in op:
            merged["lock"] = dict(b["lock"], **(op["lock"] or {}))
        cfg["blocks"][name] = norm_block(merged, b["lock"]["delay_min"])
    elif t == "except":
        cfg["keyword_except"] = sorted(set(cfg.get("keyword_except", ())) | set(_hosts(op)))
    elif t == "unexcept":
        cfg["keyword_except"] = sorted(set(cfg.get("keyword_except", ())) - set(_hosts(op)))
    elif t == "global":
        cfg[op["key"]] = op["value"] if op["key"] in GLOBAL_BOOL or op["key"] == "timezone" else int(op["value"])
    else:
        raise ValueError("not a rules operation: %r" % t)


# ---------------------------------------------------------------- browser policies

def firefox_patterns(urls):
    """Cold Turkey style patterns -> Firefox WebsiteFilter match patterns (path and query wildcards work there)."""
    out = []
    for u in urls:
        u = u.replace(" ", "%20")
        if "/" in u:
            host, _, path = u.partition("/")
            if "*" in u:
                host = "*" if host.strip("*.") == "" else ("*." + host.lstrip("*.")) if "*" not in host.lstrip("*.") else "*"
                out.append("*://%s/%s" % (host, path if path.endswith("*") else path + "*"))
            else:
                out.append("*://*.%s/%s*" % (host, path))
        else:
            r = re.sub(r"^\*\.\*|^\*", "", u)
            if r:
                out.append("*://*/*" + (r if r.endswith("*") else r + "*"))
    return sorted(set(out))


def chrome_patterns(urls, domains=()):
    """Chrome's URLBlocklist: host/path prefixes only (the wildcard search-term rules can't go there), then whole
    sites, so the browser itself refuses to show a blocked site, even a copy it saved earlier. 1000 entries at most."""
    return (sorted(set(u for u in urls if "*" not in u and " " not in u)) + sorted(set(d for d in domains if "." in d)))[:1000]


def firefox_block(urls, domains=()):
    """Firefox WebsiteFilter: the URL patterns, then whole sites. 1000 entries at most."""
    return (firefox_patterns(urls) + ["*://*.%s/*" % d for d in sorted(set(domains)) if "." in d])[:1000]


# ---------------------------------------------------------------- Cold Turkey import

CT_SKIP_BLOCKS = re.compile(r"^Cold Turkey\b", re.I)    # blocks that only protected Cold Turkey itself
CT_HELD = re.compile(r"claude|t3 ?code|codex|antigravity|\borca\b|chatgpt|minimax")
# (pattern on the lowercased Windows entry, Linux rules). First match wins.
CT_APPS = [
    (r"tor browser", ["name:tor", "cmd:*tor-browser*", "cmd:*torbrowser*"]),
    (r"freetube|gang\.exe", ["name:freetube*"]),
    (r"grayjay", ["name:grayjay*"]),
    (r"kodi", ["name:kodi*"]),
    (r"jdownloader", ["cmd:*jdownloader*"]),
    (r"vlc", ["name:vlc"]),
    (r"mpc-hc|\bmpv\b", ["name:celluloid", "name:mpv"]),
    (r"helium", ["path:/opt/helium/*", "name:helium*"]),
    (r"librewolf", ["name:librewolf*"]),
    (r"pale ?moon", ["name:palemoon*"]),
    (r"opera", ["name:opera*"]),
    (r"vivaldi", ["name:vivaldi*"]),
    (r"floorp", ["name:floorp*"]),
    (r"falkon", ["name:falkon*"]),
    (r"comet", ["name:comet*"]),
    (r"msedge", ["name:msedge*", "name:microsoft-edge*"]),
    (r"brave", ["name:brave*"]),
    (r"(^|[/:* ])zen([./* ]|$)", ["name:zen*"]),
    (r"firefox", ["name:firefox*"]),
    (r"chrome", ["name:chrome", "name:google-chrome*", "name:chromium*"]),
]
# Browsers that stay usable on Linux: they are filtered and policy-managed, so the old "always blocked" copies don't apply.
CT_KEPT_BROWSERS = ("name:zen*", "name:firefox*", "name:chrome", "name:google-chrome*", "name:chromium*", "name:helium*", "path:/opt/helium/*")


def ct_delay(text, default):
    """Cold Turkey's 'type N random characters' lock becomes a wait as long as the typing would take (150 chars/min)."""
    m = re.match(r"^\s*(\d+)\s*(?:,\s*(chars|words))?", text or "")
    if not m:
        return default
    n = int(m.group(1)) * (6 if m.group(2) == "words" else 1)
    return max(2, math.ceil(n / 150))


def _ct_time(s):
    d, h, m = (int(x) for x in s.split(","))
    return d, "%02d:%02d" % (h, m)


def ctbbl_to_blocks(data, default_delay=30):
    """Convert a Cold Turkey .ctbbl export. Returns (blocks, report)."""
    blocks = {}
    rep = {"skipped_blocks": [], "held_apps": [], "skipped_apps": [], "skipped_web": [], "kept_browsers": [], "wine_apps": []}
    for name, ct in data.items():
        if CT_SKIP_BLOCKS.match(name) or ct.get("enabled") != "true":
            rep["skipped_blocks"].append(name)
            continue
        brk = ct.get("break", "none")
        if brk.startswith("sessions") or brk.startswith("pomodoro"):
            rep["skipped_blocks"].append(name)
            continue
        spec = {"domains": [], "keywords": [], "urls": [], "apps": []}
        # A browser that is blocked all the time in Cold Turkey usually meant "use only my main browser". Here the
        # common browsers are filtered and policy-managed, so they are kept out of always-on blocks.
        always = ct.get("type") != "scheduled" and brk == "none"
        for e in ct.get("web", []):
            e = e.strip().lower()
            if re.search(r"cold[+ _-]?turkey", e):
                continue
            try:
                kind, val = classify_item(e)
            except ValueError:
                rep["skipped_web"].append(e)
                continue
            m = re.match(r"^\*([a-z0-9-]{3,40})\*$", e)
            if m:
                spec["keywords"].append(m.group(1))
                spec["urls"].append(e)
            elif kind == "domain":
                spec["domains"].append(val)
            elif kind == "url":
                spec["urls"].append(val)
        for e in ct.get("apps", []):
            low = e.lower()
            if CT_HELD.search(low):
                rep["held_apps"].append((name, e))
                continue
            for pat, rules in CT_APPS:
                if re.search(pat, low):
                    if always:
                        kept = [r for r in rules if r in CT_KEPT_BROWSERS]
                        if kept:
                            rep["kept_browsers"].append(e)
                        rules = [r for r in rules if r not in CT_KEPT_BROWSERS]
                    spec["apps"].extend(rules)
                    break
            else:
                exe = re.search(r"([^/\\:]+)\.exe$", low)
                if exe and low.startswith("file:"):
                    spec["apps"].append("cmd:*%s.exe*" % exe.group(1))      # the same program run with Wine
                    rep["wine_apps"].append((name, e))
                else:
                    rep["skipped_apps"].append((name, e))
        if not any(spec.values()):
            rep["skipped_blocks"].append(name)
            continue
        if ct.get("type") == "scheduled" and ct.get("schedule"):
            sch = []
            for w in ct["schedule"]:
                d1, t1 = _ct_time(w["startTime"])
                d2, t2 = _ct_time(w["endTime"])
                sch.append({"days": [(d1 + 6) % 7], "from": t1, "to": "24:00" if d2 != d1 and t2 == "00:00" else t2})
            spec["schedule"] = sch
        if brk.startswith("allowance"):
            p = brk.split(",")
            minutes = int(p[1]) * (60 if p[2] == "h" else 1)
            spec["allowance"] = {"minutes": minutes, "per": "hour" if p[3] == "60" else p[3]}
        spec["lock"] = {"delay_min": ct_delay(ct.get("randomTextLength"), default_delay)}
        if ct.get("lock") == "window":
            m = re.match(r"^(lock|unlock)@(\d+),(\d+)@(\d+),(\d+)$", ct.get("window", ""))
            if m:
                spec["lock"]["window"] = {"mode": m.group(1), "from": "%02d:%02d" % (int(m.group(2)), int(m.group(3))),
                                          "to": "%02d:%02d" % (int(m.group(4)), int(m.group(5)))}
        blocks[name] = norm_block(spec, default_delay)
    return blocks, rep
