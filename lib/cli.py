"""frost: the command for Frostline. Talks to the daemon; has no powers of its own."""
import json
import os
import socket
import ssl
import sys

import core

USAGE = """frost: a blocker you can't talk your way past. Tightening is immediate, loosening waits.

Look
  frost status                      what is blocked right now, time used, waiting requests
  frost list                        the blocks
  frost show NAME                   everything in one block
  frost log                         recent refusals and changes
  frost doctor                      test that the filter really works
  frost conns                       the sites with connections open right now

Tighten (immediate)
  frost add NAME ITEM...            add sites, URL patterns or apps (creates the block if needed)
  frost new NAME [--delay MIN] [--schedule HH:MM-HH:MM[,HH:MM-HH:MM...]] [--allow MIN/hour|day|week] [ITEM...]
  frost new NAME --screen --schedule ... [--except USER,...]   lock the whole laptop during the schedule
  frost enable NAME
  frost delay NAME MIN              make a block's wait longer
  frost on family_filter|safe_search|strict_ports
  frost root-delay MIN              make the wait for sudo/uninstall longer
  frost unexcept SITE...            end a keyword exception
  frost import FILE.ctbbl [--dry-run]     bring in a Cold Turkey export

Loosen (a request; it happens after the wait, and you can cancel it)
  frost request remove NAME ITEM...
  frost request disable NAME | delete NAME
  frost request set NAME [--delay MIN] [--schedule HH:MM-HH:MM|none] [--allow MIN/PER|none]
  frost request off family_filter|safe_search|strict_ports
  frost request except SITE...      let keyword rules (key:word) skip these exact sites; frost exceptions lists them
  frost request root-delay MIN
  frost request sudo [MINUTES]      a temporary sudo window (after the handoff)
  frost request uninstall
  frost pending                     what is waiting, and for how long
  frost cancel ID

Root (run with sudo)
  sudo frost handoff [USER] [--delay MIN]   give up sudo: from then on root also waits
  sudo frost handback                       take sudo back (only works inside a sudo window)
  sudo frost arm | disarm                   switch the filter on/off (disarm only before the handoff)

Items: example.com   *.xxx   key:word   instagram.com/reels   *.*/*q=*word*   name:vlc   path:/opt/x/*   cmd:*game*
"""

SOCK = os.environ.get("FROSTLINE_SOCK") if os.getuid() != 0 and os.environ.get("FROSTLINE_SOCK") else "/run/frostline/ctl.sock"


def die(msg, code=1):
    print("frost: " + msg, file=sys.stderr)
    sys.exit(code)


def call(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(SOCK)
    except OSError as e:
        die("can't reach the Frostline daemon (%s). Is it installed and running?" % e, 2)
    s.sendall(json.dumps(req).encode() + b"\n")
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    r = json.loads(buf or b"{}")
    if not r.get("ok"):
        die(r.get("error", "no answer"))
    return r


def take(args, flag):
    if flag in args:
        i = args.index(flag)
        if i + 1 >= len(args):
            die("%s needs a value" % flag)
        v = args[i + 1]
        del args[i:i + 2]
        return v
    return None


def spec_flags(args):
    out = {}
    d, s, a = take(args, "--delay"), take(args, "--schedule"), take(args, "--allow")
    if "--screen" in args:
        args.remove("--screen")
        out["screen"] = True
        ex = take(args, "--except")
        if ex:
            out["screen_except"] = ex.split(",")
    try:
        if d is not None:
            out["lock"] = {"delay_min": int(d)}
        if s is not None:
            out["schedule"] = None if s == "none" else [dict(zip(("from", "to"), core.parse_range(r)), days=list(range(7))) for r in s.split(",")]
        if a is not None:
            if a == "none":
                out["allowance"] = None
            else:
                m, _, per = a.partition("/")
                out["allowance"] = {"minutes": int(m), "per": per}
    except ValueError as e:
        die(str(e))
    return out


def items_spec(items):
    spec = {"domains": [], "keywords": [], "urls": [], "apps": []}
    key = {"domain": "domains", "keyword": "keywords", "url": "urls", "app": "apps"}
    for s in items:
        try:
            kind, val = core.classify_item(s)
        except ValueError as e:
            die(str(e))
        spec[key[kind]].append(val)
    return spec


def said(r):
    if r.get("applied"):
        print("Done: " + r["text"] + ".")
    else:
        w = r["wait_min"]
        print("Request %s filed: %s.\nIt happens after %s of waiting. Cancel with: frost cancel %s" % (r["id"], r["text"], dur(w), r["id"]))


def dur(minutes):
    minutes = float(minutes)
    if minutes < 90:
        return "%d min" % round(minutes)
    return "%.1f h" % (minutes / 60) if minutes < 2880 else "%.1f days" % (minutes / 1440)


def cmd_status():
    s = call({"cmd": "status"})
    h = s["handoff"]
    print("Frostline %s   %s   %s" % (s["version"], s["now"], s["timezone"]))
    print("Filter: %s    Family filter: %s    Safe search: %s    Strict ports: %s" % (
        "ON" if s["armed"] else "OFF (not enforcing)", *("on" if s[k] else "off" for k in ("family_filter", "safe_search", "strict_ports"))))
    print("Root: %s" % ("handed off by %s; sudo and uninstall wait %s" % (h["user"], dur(s["root_delay_min"])) if h
                        else "NOT handed off: you still have sudo, so every lock here can be undone at once (sudo frost handoff)"))
    if s["sudo_window_min_left"] is not None:
        print("Sudo window open: %d min left" % s["sudo_window_min_left"])
    bad = {k: v for k, v in s["health"].items() if v != "ok"}
    if bad:
        print("Health: " + "; ".join("%s: %s" % kv for kv in bad.items()))
    st = s["stats"]
    print("Connections: %d open, %d allowed, %d refused; %d app(s) closed" % (st["open"], st["allowed"], st["denied"], st["killed"]))
    print()
    label = {"block": "BLOCKING", "meter": "counting", "idle": "idle", "off": "off"}
    for name, b in sorted(s["blocks"].items(), key=lambda kv: (["block", "meter", "idle", "off", "?"].index(kv[1]["mode"]), kv[0])):
        extra = ""
        if b["allowance"]:
            extra = "  %d of %d min this %s" % (b["used_sec"] // 60, b["allowance"]["minutes"], b["allowance"]["per"])
        elif b["schedule"]:
            extra = "  (scheduled)"
        print("  %-9s %-46s %4d items  wait %-7s%s" % (label.get(b["mode"], "?"), name[:46], b["items"], dur(b["delay_min"]), extra))
    if s["pending"]:
        print("\nWaiting requests:")
        for p in s["pending"]:
            print("  %s  %-50s %s left" % (p["id"], p["text"][:50], dur(p["left_min"])))


def cmd_show(name):
    cfg = call({"cmd": "config"})["config"]
    b = cfg["blocks"].get(name)
    if b is None:
        die("no block named %r" % name)
    print(name)
    print("  enabled: %s   wait to loosen: %s%s" % (b["enabled"], dur(b["lock"]["delay_min"]),
          "" if not b["lock"]["window"] else "   requests only %s %s-%s" % ("outside" if b["lock"]["window"]["mode"] == "lock" else "between", b["lock"]["window"]["from"], b["lock"]["window"]["to"])))
    if b["schedule"]:
        seen = sorted(set((w["from"], w["to"]) for w in b["schedule"]))
        print("  schedule: " + ", ".join("%s-%s" % w for w in seen))
    if b.get("screen"):
        print("  locks the whole laptop during the schedule" + (" (not for: %s)" % ", ".join(b["screen_except"]) if b["screen_except"] else ""))
    if b["allowance"]:
        print("  allowance: %d min per %s" % (b["allowance"]["minutes"], b["allowance"]["per"]))
    for k in ("domains", "keywords", "urls", "apps"):
        if b[k]:
            print("  %s (%d):" % (k, len(b[k])))
            for x in b[k]:
                print("    " + x)


def cmd_import(args):
    dry = "--dry-run" in args
    args = [a for a in args if a != "--dry-run"]
    if len(args) != 1:
        die("use: frost import FILE.ctbbl [--dry-run]")
    try:
        with open(args[0], encoding="utf-8-sig") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        die("can't read %s: %s" % (args[0], e))
    blocks, rep = core.ctbbl_to_blocks(data)
    print("%d block(s) to import:" % len(blocks))
    for name, b in blocks.items():
        kind = "limit %d min/%s" % (b["allowance"]["minutes"], b["allowance"]["per"]) if b["allowance"] else "scheduled" if b["schedule"] else "always"
        print("  %-46s %4d sites %3d patterns %2d apps  %-16s wait %s" % (name[:46], len(b["domains"]) + len(b["keywords"]), len(b["urls"]), len(b["apps"]), kind, dur(b["lock"]["delay_min"])))
    if rep["skipped_blocks"]:
        print("\nNot imported (disabled, tests, or rules that only protected Cold Turkey itself):\n  " + "\n  ".join(rep["skipped_blocks"]))
    if rep["held_apps"]:
        print("\nHeld back for you to decide (work tools; add them later with: frost add NAME name:...):")
        for name, e in rep["held_apps"]:
            print("  [%s] %s" % (name, e))
    if rep["kept_browsers"]:
        print("\nNot blocked outright (these browsers are filtered and managed here): %d entries" % len(rep["kept_browsers"]))
    if rep.get("wine_apps"):
        print("\nWindows programs matched by their .exe name (if you run them with Wine): %d" % len(rep["wine_apps"]))
    if rep["skipped_apps"]:
        print("\nWindows-only app entries with no Linux match: %d" % len(rep["skipped_apps"]))
    if rep["skipped_web"]:
        print("\nWeb entries not understood: " + ", ".join(rep["skipped_web"][:20]))
    if dry:
        print("\nDry run: nothing was changed.")
        return
    r = call({"cmd": "import", "blocks": blocks})
    print("\nImported %d block(s). They are in force now." % len(r["imported"]))


def probe(host):
    """Try a real TLS connection the way any program would. -> 'open', 'refused' or an error text."""
    try:
        with socket.create_connection((host, 443), timeout=8) as s:
            with ssl.create_default_context().wrap_socket(s, server_hostname=host):
                return "open"
    except (ConnectionResetError, ssl.SSLEOFError, BrokenPipeError):
        return "refused"
    except ssl.SSLError as e:
        return "refused" if "EOF" in str(e) or "reset" in str(e).lower() else "error: %s" % e
    except OSError as e:
        return "error: %s" % e


def cmd_doctor():
    s = call({"cmd": "status"})
    cfg = call({"cmd": "config"})["config"]
    print("Daemon: running, filter %s" % ("ON" if s["armed"] else "OFF"))
    ok = True
    r = probe("www.wikipedia.org")
    print("  an ordinary site (wikipedia.org): %s" % r)
    ok &= r == "open"
    blocked = next((d for n, b in sorted(cfg["blocks"].items()) if s["blocks"][n]["mode"] == "block" for d in b["domains"] if "." in d), None)
    if blocked:
        r = probe(blocked)
        print("  a site on your list (%s): %s" % (blocked, r))
        ok &= r == "refused"
    if s["family_filter"]:
        r = probe("xvideos.es")
        print("  an adult site that is not on any list (family filter): %s" % r)
        ok &= r == "refused"
    print("Result: " + ("the filter works." if ok and s["armed"] else "NOT working as expected."))
    sys.exit(0 if ok else 1)


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help", "help"):
        print(USAGE)
        return
    c, a = a[0], a[1:]
    if c == "status":
        cmd_status()
    elif c == "list":
        cfg = call({"cmd": "config"})["config"]
        for name, b in sorted(cfg["blocks"].items()):
            print("%-48s %s" % (name, "" if b["enabled"] else "(off)"))
    elif c == "show" and len(a) == 1:
        cmd_show(a[0])
    elif c == "log":
        r = call({"cmd": "log", "n": 40})
        import datetime
        for t, what, name, why in r["denied"]:
            print("%s  refused %-4s %-40s %s" % (datetime.datetime.fromtimestamp(t).strftime("%d %b %H:%M:%S"), what, name[:40], why))
        print()
        for t, text in r["journal"]:
            print("%s  %s" % (datetime.datetime.fromtimestamp(t).strftime("%d %b %H:%M:%S"), text))
    elif c == "doctor":
        cmd_doctor()
    elif c == "conns":
        for host, n in sorted(call({"cmd": "conns"})["hosts"].items(), key=lambda kv: (-kv[1], kv[0])):
            print("%3d  %s" % (n, host))
    elif c == "add" and len(a) >= 2:
        cfg = call({"cmd": "config"})["config"]
        if a[0] in cfg["blocks"]:
            items_spec(a[1:])
            said(call({"cmd": "op", "op": {"op": "add", "block": a[0], "items": a[1:]}}))
        else:
            said(call({"cmd": "op", "op": {"op": "create", "block": a[0], "spec": items_spec(a[1:])}}))
    elif c == "new" and a:
        flags = spec_flags(a)
        said(call({"cmd": "op", "op": {"op": "create", "block": a[0], "spec": dict(items_spec(a[1:]), **flags)}}))
    elif c == "exceptions" and not a:
        print("\n".join(call({"cmd": "config"})["config"].get("keyword_except", [])) or "No exceptions.")
    elif c == "unexcept" and a:
        said(call({"cmd": "op", "op": {"op": "unexcept", "hosts": a}}))
    elif c == "enable" and len(a) == 1:
        said(call({"cmd": "op", "op": {"op": "enable", "block": a[0]}}))
    elif c == "delay" and len(a) == 2:
        said(call({"cmd": "op", "op": {"op": "raise_delay", "block": a[0], "minutes": int(a[1])}}))
    elif c == "on" and len(a) == 1:
        said(call({"cmd": "op", "op": {"op": "global", "key": a[0], "value": True}}))
    elif c == "root-delay" and len(a) == 1:
        said(call({"cmd": "op", "op": {"op": "global", "key": "root_delay_min", "value": int(a[0])}}))
    elif c == "import":
        cmd_import(a)
    elif c == "request" and a:
        r, a = a[0], a[1:]
        if r == "remove" and len(a) >= 2:
            op = {"op": "remove", "block": a[0], "items": a[1:]}
        elif r in ("disable", "delete") and len(a) == 1:
            op = {"op": r, "block": a[0]}
        elif r == "set" and a:
            op = dict({"op": "set", "block": a[0]}, **spec_flags(a))
        elif r == "off" and len(a) == 1:
            op = {"op": "global", "key": a[0], "value": False}
        elif r == "except" and a:
            op = {"op": "except", "hosts": sorted(set(x.strip().lower() for x in a))}
        elif r == "root-delay" and len(a) == 1:
            op = {"op": "global", "key": "root_delay_min", "value": int(a[0])}
        elif r == "sudo":
            op = {"op": "sudo", "minutes": int(a[0]) if a else 30}
        elif r == "uninstall" and not a:
            op = {"op": "uninstall"}
        else:
            die("see: frost help")
        said(call({"cmd": "op", "op": op}))
    elif c == "pending":
        p = call({"cmd": "pending"})["pending"]
        if not p:
            print("Nothing is waiting.")
        for x in p:
            print("%s  %-56s %s left (of %s)" % (x["id"], x["text"][:56], dur(x["left_min"]), dur(x["delay_min"])))
    elif c == "cancel" and len(a) == 1:
        print("Cancelled: " + call({"cmd": "cancel", "id": a[0]})["cancelled"])
    elif c == "handoff":
        delay = take(a, "--delay")
        user = a[0] if a else os.environ.get("SUDO_USER")
        if not user or user == "root":
            die("say which user gives up sudo: sudo frost handoff USER")
        r = call({"cmd": "handoff", "user": user, "delay": int(delay) if delay else None})
        print("Handoff done. %s is no longer in: %s.\nFrom now on sudo and uninstalling wait %s (frost request sudo)." % (user, ", ".join(r["groups"]) or "(no admin groups)", dur(r["root_delay_min"])))
    elif c == "handback" and not a:
        call({"cmd": "handback"})
        print("Handback done: sudo is yours again. Locks no longer bind anyone with sudo.")
    elif c in ("arm", "disarm") and not a:
        r = call({"cmd": c})
        print("Filter is %s." % ("on" if r["armed"] else "off"))
    else:
        die("see: frost help")
