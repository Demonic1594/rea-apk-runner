#!/usr/bin/env python3
"""
experiments.py WORKDIR OUTDIR APK [--only NAME,NAME]

Replays the engine's install path from the saved state of a device run (ctx.py of emu/) with the
capability of the engine changed from run to run, and reports for every run: how far the virtual machine
got (fetches of the program stream), where the run ended, and at which fetch it stopped doing what the
reference runs did. WORKDIR is the kawaii-nokey work directory (emu/, ctx-E/, cap-auth/).

The capability: 96 bytes at engine+0x243f6a0, copied under the engine's lock at the start of the install
path. cap-auth/ holds an image of the engine's data taken while a session was authorised.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import vmtrace

STEM = "lab-24492-2-install"
CAP_LO, CAP_HI = 0x243f560, 0x243f780          # the piece of the authorised image that is overlaid
ENGINE_DATA = 0x22a8000                         # engine offset of the start of the data image
BASE = 0x774308c000                             # the engine's base in the captured run


def authorised_bytes(work):
    return open(os.path.join(work, "cap-auth", "lab-15328-auth-mem.bin"), "rb").read()[CAP_LO - ENGINE_DATA:CAP_HI - ENGINE_DATA]


def prepare(work, out, name, cap=None, extra=(), pokes=()):
    d = os.path.join(out, name)
    if os.path.isdir(d):
        shutil.rmtree(d)
    os.makedirs(d)
    for f in os.listdir(os.path.join(work, "ctx-E")):
        if f.endswith((".reads.txt", ".data.txt", ".imports.txt")):
            continue
        shutil.copy(os.path.join(work, "ctx-E", f), d)
    pieces = []
    if cap is not None:
        pieces.append((bytes(cap), "address=0x%x size=0x%x engine=0x%x\n" % (BASE + CAP_LO, CAP_HI - CAP_LO, CAP_LO)))
    for src in extra:
        pieces.append((open(os.path.join(work, "cap-auth", "lab-15328-%s.bin" % src), "rb").read(),
                       open(os.path.join(work, "cap-auth", "lab-15328-%s.idx" % src)).read()))
    for i, (data, idx) in enumerate(pieces):
        open(os.path.join(d, "%s-zz%02d.bin" % (STEM, i)), "wb").write(data)
        open(os.path.join(d, "%s-zz%02d.idx" % (STEM, i)), "w").write(idx)
    args = []
    for p in pokes:
        args += ["--poke", p]
    return d, args


WITH_REGS = ("base", "auth", "authproc")             # the runs traced in full: registers at every fetch,
                                                  # and what every fetched field influences (taint)


def run(work, d, apk, args, py, budget, stem=STEM, regs=False):
    t0 = time.time()
    cmd = [py, os.path.join(work, "emu", "ctx.py"), os.path.join(d, stem), "--apk", apk, "--brief", "--quiet", "--allreads", "--max-instructions", "80000000"] + args
    if regs:
        cmd += ["--regs", os.path.join(d, stem + ".regs"), "--taint", os.path.join(d, stem + ".taint"), "--keys", os.path.join(d, stem + ".keys"), "--slice", os.path.join(d, stem + ".slice"), "--addr-taint", "--live", os.path.join(d, stem + ".live.trace")]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=budget)
    except subprocess.TimeoutExpired:
        return {"stopped": "timeout", "blocks": 0, "message": "", "seconds": budget, "fetches": 0}
    res = {"stopped": "?", "blocks": 0, "message": "", "seconds": round(time.time() - t0, 1), "fetches": 0}
    for l in r.stdout.splitlines():
        if l.startswith("RESULT "):
            for kv in l[7:].split(" "):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    res[k] = v
    res["blocks"] = int(res.get("blocks", 0) or 0)
    try:
        res["fetches"] = sum(1 for x in vmtrace.load(os.path.join(d, stem + ".reads.txt")) if x["kind"] == "fetch")
    except OSError:
        pass
    res["stem"] = stem
    if res["stopped"] == "?":
        tail = [l for l in r.stderr.strip().splitlines() if l.strip()]
        res["stopped"] = "crashed: " + (tail[-1] if tail else "without a message")[:200]
    return res


def first_divergence(a, b):
    """the number of program-stream fetches the two runs have in common"""
    fa = [x for x in vmtrace.load(a) if x["kind"] == "fetch"]
    fb = [x for x in vmtrace.load(b) if x["kind"] == "fetch"]
    n = 0
    while n < min(len(fa), len(fb)) and (fa[n]["pc"], fa[n]["off"], fa[n]["size"], fa[n]["value"]) == (fb[n]["pc"], fb[n]["off"], fb[n]["size"], fb[n]["value"]):
        n += 1
    return n, len(fa), len(fb), (fa[n]["pc"], fa[n]["off"]) if n < len(fa) else None


def experiments(work):
    auth = authorised_bytes(work)
    heap = ("str-mem", "p518-mem", "p6d8-mem")

    def patched(off, data):
        b = bytearray(auth)
        b[off - CAP_LO:off - CAP_LO + len(data)] = data
        return bytes(b)

    ex = [("base", None, (), ()),
          ("auth", auth, heap, ()),
          ("auth_status0", auth, heap, ("243f568=00",)),
          ("auth_flag260", auth, heap, ("243d260=01",)),
          ("auth_once2", patched(0x243f578, b"\x02" * 8), heap, ()),
          ("auth_nostring", patched(0x243f5a0, b"\x00" * 24), heap, ()),
          ("auth_count1", patched(0x243f6b8, (1).to_bytes(8, "little")), heap, ()),
          ("auth_count0", patched(0x243f6b8, (0).to_bytes(8, "little")), heap, ()),
          ("auth_time0", patched(0x243f6a8, b"\x00" * 8), heap, ()),
          ("auth_tail0", patched(0x243f700, b"\x00" * 0x70), heap, ()),
          ("auth_head0", patched(0x243f560, b"\x00" * 0x40), heap, ())]
    for i in range(12):
        ex.append(("auth_zq%02d" % i, patched(0x243f6a0 + 8 * i, b"\x00" * 8), heap, ()))
    for i in range(12):                         # one flipped bit in every qword of the 96 bytes
        b = bytearray(auth)
        b[0x243f6a0 + 8 * i - CAP_LO] ^= 0x01
        ex.append(("auth_bit%02d" % i, bytes(b), heap, ()))
    ex.append(("auth_noheap", auth, (), ()))   # the string and the two pages of the authorised process are missing
    return ex


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("work")
    ap.add_argument("out")
    ap.add_argument("apk")
    ap.add_argument("--only", default="")
    ap.add_argument("--budget", type=int, default=900)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    only = set(x for x in a.only.split(",") if x)
    results = {}
    for name, cap, extra, pokes in experiments(a.work):
        if only and name not in only and name not in ("base", "auth"):
            continue
        d, args = prepare(a.work, a.out, name, cap, extra, pokes)
        res = run(a.work, d, a.apk, args, sys.executable, a.budget, regs=name in WITH_REGS)
        res["dir"] = d
        results[name] = res
        print("%-14s blocks %7s  fetches %5s  %-34s %s  (%ss)" % (name, res["blocks"], res["fetches"], res["stopped"][:34], res["message"][:40], res["seconds"]), flush=True)
    # the authorised process's own saved state (another capture than the one the experiments start from)
    d = os.path.join(a.out, "authproc")
    if not only or "authproc" in only:
        if os.path.isdir(d):
            shutil.rmtree(d)
        os.makedirs(d)
        for f in os.listdir(os.path.join(a.work, "cap-auth")):
            if f.startswith("lab-15328-") and not f.endswith((".reads.txt", ".data.txt", ".imports.txt", ".regs")):
                shutil.copy(os.path.join(a.work, "cap-auth", f), d)
        res = run(a.work, d, a.apk, [], sys.executable, a.budget, stem="lab-15328-1-install", regs=True)
        res["dir"] = d
        results["authproc"] = res
    # the no-lease path continued past the access that was not captured, with that memory mapped as zeros
    d = os.path.join(a.out, "basefake")
    if not only or "basefake" in only:
        if os.path.isdir(d):
            shutil.rmtree(d)
        os.makedirs(d)
        for f in os.listdir(os.path.join(a.work, "ctx-E")):
            if f.endswith((".reads.txt", ".data.txt", ".imports.txt")):
                continue
            shutil.copy(os.path.join(a.work, "ctx-E", f), d)
        res = run(a.work, d, a.apk, ["--fake-heap"], sys.executable, a.budget, regs=True)
        res["dir"] = d
        results["basefake"] = res
        print("%-14s blocks %7s  fetches %5s  %-34s %s  (%ss)" % ("basefake", res["blocks"], res["fetches"], res["stopped"][:34], res["message"][:40], res["seconds"]), flush=True)
        print("%-14s blocks %7s  fetches %5s  %-34s %s  (%ss)" % ("authproc", res["blocks"], res["fetches"], res["stopped"][:34], res["message"][:40], res["seconds"]), flush=True)
    for name in WITH_REGS + ("basefake",):
        if name in results and os.path.exists(os.path.join(results[name]["dir"], results[name]["stem"] + ".regs")):
            vmtrace.lift(os.path.join(results[name]["dir"], results[name]["stem"] + ".reads.txt"),
                         os.path.join(results[name]["dir"], results[name]["stem"] + ".regs"), os.path.join(a.out, "%s.lift.txt" % name), count=0)
            trace = os.path.join(results[name]["dir"], results[name]["stem"] + ".live.trace")
            if os.path.exists(trace):                      # the path without its noise (engine-analysis/lively.py)
                here = os.path.dirname(os.path.abspath(__file__))
                subprocess.run([sys.executable, os.path.join(here, "lively.py"), trace,
                                "--keys", os.path.join(results[name]["dir"], results[name]["stem"] + ".keys"),
                                "-o", os.path.join(a.out, "%s.live.txt" % name),
                                "--program", os.path.join(a.out, "%s.program.txt" % name),
                                "--lift", os.path.join(a.out, "%s.lift.txt" % name),
                                "--decomp", os.path.join(a.out, "%s.decomp.txt" % name)], check=True)
                os.remove(trace)
    reads = lambda n: os.path.join(results[n]["dir"], results[n]["stem"] + ".reads.txt")
    lines = ["| run | blocks | fetches | ended by | message | same as `base` for | same as `auth` for | first difference (handler, operand) vs `auth` |",
             "|---|---|---|---|---|---|---|---|"]
    for name, res in results.items():
        if not os.path.exists(reads(name)):
            continue
        cell = ["`%s`" % name, str(res["blocks"]), str(res["fetches"]), res["stopped"].replace("|", "/")[:60], res["message"][:40]]
        for ref in ("base", "auth"):
            if ref in results and os.path.exists(reads(ref)) and name != ref:
                n, la, lb, where = first_divergence(reads(ref), reads(name))
                cell.append("%d of %d" % (n, la))
                if ref == "auth" and where:
                    cell.append("fetch %d: E+0x%x, E+0x%x" % (n, where[0], where[1]))
                elif ref == "auth":
                    cell.append("(none: `auth` is a prefix of this run)")
            else:
                cell.append("-" if ref == "auth" else "itself")
                if ref == "auth":
                    cell.append("-")
        lines.append("| " + " | ".join(cell) + " |")
    open(os.path.join(a.out, "summary.md"), "w").write("\n".join(lines) + "\n")
    json.dump({k: {x: y for x, y in v.items() if x != "dir"} for k, v in results.items()}, open(os.path.join(a.out, "summary.json"), "w"), indent=1)
    broken = [k for k, v in results.items() if v["stopped"].startswith("crashed") or v["stopped"] == "timeout"]
    if broken:
        sys.exit("%d run(s) did not run: %s" % (len(broken), ", ".join(broken)))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
