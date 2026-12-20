#!/usr/bin/env python3
"""The vendor's release feed: what Kawaii (and its launcher) versions exist, and how to get one.

The executor asks `https://lua.paramore.su/api/releases?target=app` at every start (the check that makes an older
build open the launcher), and the Kawaii Launcher downloads from the same feed. Both are open: no account, no key.
So a new vendor build is seen and fetched here the moment it is published, without the launcher or the phone.

   kawaii_releases.py list  [--target app|launcher] [--all]      the releases, newest first (20 per page; --all pages on)
   kawaii_releases.py latest [--target app|launcher]             the newest one, as JSON
   kawaii_releases.py fetch  VERSION DIR [--variant regular|farmer] [--quiet]
                                                                 downloads that version's APK into DIR as Kawaii-<version>.apk (verified against the feed's sha256)
   kawaii_releases.py check  STATE [--target app]                writes the newest release to STATE if it is newer than the one
                                                                 there, and exits 3 when it is (0 when nothing is new): for a periodic look
Nothing here needs the phone, an account or the launcher. The feed carries no secret; neither does this output."""
import hashlib
import json
import os
import sys
import time
import urllib.parse
import urllib.request

BASE = "https://lua.paramore.su"
UA = "kawaii-releases/1.0 (rea-apk-runner)"


def get(url, binary=False, quiet=True):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json" if not binary else "*/*"})
    with urllib.request.urlopen(req, timeout=120) as r:
        if binary:
            return r
        return json.loads(r.read().decode("utf-8"))


def page(target, before=None):
    q = {"target": target}
    if before is not None:
        q["before"] = before
    return get(BASE + "/api/releases?" + urllib.parse.urlencode(q))


def releases(target, everything=False):
    d = page(target)
    out = list(d.get("releases") or [])
    while everything and d.get("nextBefore"):
        d = page(target, d["nextBefore"])
        out += list(d.get("releases") or [])
    return out


def artifact(r, variant="regular"):
    a = (r.get("artifacts") or {}).get(variant) or r.get("artifact")
    return a if a else None


def cmd_list(args):
    target = "app"
    everything = "--all" in args
    if "--target" in args:
        target = args[args.index("--target") + 1]
    for r in releases(target, everything):
        a = artifact(r) or {}
        print("id %-4s %-8s roblox %-12s %s  %10s bytes  sha256 %s  %s" % (
            r.get("id"), r.get("version"), r.get("robloxBuild") or "-", (r.get("publishedAt") or "")[:16].replace("T", " "),
            a.get("size") or "-", (a.get("sha256") or "-")[:16], (r.get("changelog") or "").split("\n")[0][:60]))


def cmd_latest(args):
    target = args[args.index("--target") + 1] if "--target" in args else "app"
    r = releases(target)[0]
    a = artifact(r) or {}
    print(json.dumps({"target": target, "id": r.get("id"), "version": r.get("version"), "robloxBuild": r.get("robloxBuild"),
                      "publishedAt": r.get("publishedAt"), "fileName": a.get("fileName"), "size": a.get("size"), "sha256": a.get("sha256"),
                      "downloadUrl": BASE + (a.get("downloadUrl") or "")}, indent=1))


def cmd_fetch(args):
    version, dest = args[0], args[1]
    variant = args[args.index("--variant") + 1] if "--variant" in args else "regular"
    quiet = "--quiet" in args
    hit = [r for r in releases("app", True) if r.get("version") == version]
    if not hit:
        sys.exit("no release %s in the feed" % version)
    a = artifact(hit[0], variant)
    if not a:
        sys.exit("release %s has no %s artifact" % (version, variant))
    os.makedirs(dest, exist_ok=True)
    out = os.path.join(dest, "Kawaii-%s.apk" % version)
    part = out + ".part"
    url = BASE + a["downloadUrl"]
    h = hashlib.sha256()
    n = 0
    t0 = time.time()
    with get(url, binary=True) as r, open(part, "wb") as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            f.write(chunk)
            h.update(chunk)
            n += len(chunk)
            if not quiet and n % (32 << 20) < (1 << 20):
                sys.stderr.write("\r%s  %d / %d bytes" % (version, n, a.get("size") or 0))
    if not quiet:
        sys.stderr.write("\n")
    if a.get("size") is not None and n != a["size"]:
        os.remove(part)
        sys.exit("size %d, the feed says %d" % (n, a["size"]))
    if h.hexdigest() != a["sha256"]:
        os.remove(part)
        sys.exit("sha256 %s, the feed says %s" % (h.hexdigest()[:16], a["sha256"][:16]))
    os.replace(part, out)
    print("%s  %d bytes  sha256 %s  (%.0f s)" % (out, n, h.hexdigest(), time.time() - t0))


def cmd_check(args):
    state = args[0]
    target = args[args.index("--target") + 1] if "--target" in args else "app"
    r = releases(target)[0]
    a = artifact(r) or {}
    new = {"id": r.get("id"), "version": r.get("version"), "robloxBuild": r.get("robloxBuild"), "publishedAt": r.get("publishedAt"),
           "sha256": a.get("sha256"), "size": a.get("size"), "seen": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    old = {}
    if os.path.exists(state):
        old = json.load(open(state))
    if old.get("id") == new["id"]:
        print("nothing new: %s (id %s)" % (new["version"], new["id"]))
        return 0
    with open(state, "w") as f:
        json.dump(new, f, indent=1)
    print("NEW: %s (id %s, roblox %s, published %s, sha256 %s)" % (new["version"], new["id"], new["robloxBuild"], new["publishedAt"], new["sha256"]))
    return 3


def main():
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if args[0] == "list":
        cmd_list(args[1:])
    elif args[0] == "latest":
        cmd_latest(args[1:])
    elif args[0] == "fetch":
        cmd_fetch(args[1:])
    elif args[0] == "check":
        return cmd_check(args[1:])
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
