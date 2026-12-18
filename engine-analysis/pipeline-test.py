#!/usr/bin/env python3
"""The pipeline's own check, without a capture: engine-analysis/pipeline.py's commands run against a toy emulator that
takes ctx.py's options and answers as ctx.py does on stdout. The toy's stream has checks that jump, each once: a tampered
run takes the refused position at a check unless a stub is patched at that check's site. A chain must find every check,
by the windows recorded on the way and by the windows made where the jump is; a chain that ran out of iterations must go
on from a former run's stubs; merge and verify must end as they should.

The exit status is 0 when all is well. Run by the plan job of .github/workflows/stub-pipeline.yml, and by hand.
"""
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PIPELINE = os.path.join(HERE, "pipeline.py")
BASE = 0x7aacebf000

TOY = r'''#!/usr/bin/env python3
"""The toy emulator of engine-analysis/pipeline-test.py: ctx.py's options in, ctx.py's lines on stdout out. TOY_CHECKS is the
fetch of each check, TOY_FETCHES the number of fetches of the run. A window (TOY_PER lines per fetch) is written as ctx.py
writes it, from its fetch's own load on."""
import argparse
import os
ap = argparse.ArgumentParser()
ap.add_argument("--patch", default="")
ap.add_argument("--tamper", default="")
ap.add_argument("--time-shift", default="0")
ap.add_argument("--fetchlog", default=None)
ap.add_argument("--fetch-light", action="store_true")
ap.add_argument("--fetch-first", type=int, default=0)
ap.add_argument("--live", default=None)
ap.add_argument("--live-at", default=None)
ap.add_argument("stem")
o, _ = ap.parse_known_args()
CHECKS = [int(x) for x in os.environ.get("TOY_CHECKS", "20000,20300,20600").split(",")]
F = int(os.environ.get("TOY_FETCHES", "9000"))
PER = int(os.environ.get("TOY_PER", "5"))
H = lambda n: 0x100000 + 0x100 * (n % 20000) + 0x10 * (n // 20000)      # the handler of a fetch: where its load is
SITE = lambda d: H(d) + 4 * (PER - 2)                                  # the instruction after the one that chooses at a check
POS = lambda n: 0x100000 + 0x40 * n                                    # the position fetched
patched = {int(p.split(":")[0], 0) for p in o.patch.split(",") if p}
tampered = (bool(o.tamper) and "show" not in o.tamper) or float(o.time_shift or 0) != 0
stubbed = [SITE(d) in patched for d in CHECKS]
at, left = (0, 0)
if o.live and o.live_at:
    a, b = o.live_at.split(":")
    at, left = max(1, int(a)), int(b)
live = open(o.live, "w") if o.live else None
if live:
    live.write("# base %x\n" % 0x7aacebf000)
log = open(o.fetchlog, "w") if o.fetchlog else None
if log:
    log.write("# fetch\thandler\tsize\tkey\tbefore\tafter\tdecoded\taddress\n")
passed, opened, recorded, closed, closed_at, idx, n = True, False, 0, False, 0, 0, 0
for n in range(1, F + 1):
    if live and not opened and n == at:
        opened = True
        print("ctx: the window opens at fetch %d (pc E+0x%x; stopped in the fetch's load, which runs again: the first instruction of the window)" % (n, H(n)), flush=True)
    k = CHECKS.index(n) if n in CHECKS else -1
    ok = not (tampered and k >= 0 and not stubbed[k])
    pos = POS(n) + (0x10 if ok and k >= 0 else 0x20 if k >= 0 else 0)
    passed = passed and ok
    if log and n >= o.fetch_first:
        if o.fetch_light:
            log.write("%d\tE+0x%x\t4\t\t\t\t\tE+0x%x\n" % (n, H(n), pos))
        else:
            key = (n * 2654435761) & 0xffffffff
            log.write("%d\tE+0x%x\t4\tx22\t%08x\t%08x\t%08x\tE+0x%x\n" % (n, H(n), key, key ^ pos, pos, pos))
    if live and opened and not closed:
        pc = H(n)
        lines = [("ldr w0, [x11, x15]", "11=%x,15=4" % (0x7fc000 + 8 * (n % 50)), "0=1234", "F%x.4.1234;" % pos)]      # the field is encoded: never a position
        lines += [("add x%d, x%d, #4" % (3 + q, 3 + q), "%d=%x" % (3 + q, 0x1000 + q), "%d=%x" % (3 + q, 0x1004 + q), "") for q in range(PER - 4)]
        lines.append(("orr x2, x2, x13", "2=1234,13=5", "2=%x" % pos, ""))              # the instruction that chooses
        lines.append(("str x2, [sp, #8]", "2=%x,31=7fc000" % pos, "", "W7fc008.8.%x;" % pos))   # the site: the instruction after it
        lines.append(("nop", "", "", ""))
        for text, reads, writes, memory in lines:
            if left <= 0:
                break
            live.write("%d\t%x\t%s\t%s\t%s\t%s\t7fc000\n" % (idx, pc, text, reads, writes, memory))
            idx += 1
            left -= 1
            recorded += 1
            pc += 4
        if left <= 0 and not closed:
            closed, closed_at = True, n
if log:
    log.close()
if live:
    live.close()
if opened:
    print("ctx: window: fetch %d .. %d, %d instruction(s) recorded" % (at, closed_at if closed else n, recorded), flush=True)
print("RESULT stopped=returned_to_the_caller:_x0_=_0x%x blocks=%d" % (1 if passed else 0, 9 * F), flush=True)
'''


def site(d, per=5):
    h = 0x100000 + 0x100 * (d % 20000) + 0x10 * (d // 20000)
    return h + 4 * (per - 2)


def run(args, env=None, expect=0):
    p = subprocess.run([sys.executable, PIPELINE] + args, env=dict(os.environ, **(env or {})), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if p.returncode != expect:
        print(p.stdout[-3000:])
        raise SystemExit("pipeline.py %s ended as %d (expected %d)" % (" ".join(args[:2]), p.returncode, expect))
    return p.stdout


class Case:
    def __init__(self, checks, per=5):
        self.work = tempfile.mkdtemp(prefix="pipeline-test-")
        self.env = {"TOY_CHECKS": ",".join(str(c) for c in checks), "TOY_PER": str(per), "TOY_FETCHES": "9000"}
        self.checks, self.per = checks, per
        os.makedirs(os.path.join(self.work, "emu"))
        with open(os.path.join(self.work, "emu", "ctx.py"), "w") as f:
            f.write(TOY)
        cap, engine = os.path.join(self.work, "cap192"), os.path.join(self.work, "cap192", "1", "engine")
        os.makedirs(engine)
        with open(os.path.join(engine, "zstd.0.r-x.6265000.bin"), "wb") as f:     # the engine's memory: zero (the words of a site, the cave)
            f.truncate(0x6265000)
        with open(os.path.join(cap, "1", "cap-1-1-authorize.ctx.json"), "w") as f:
            json.dump({"base": "%x" % BASE}, f)
        self.common = ["--version", "1.9.4", "--capture", cap, "--emu", os.path.join(self.work, "emu"), "--pid", "1", "--engine", engine]
        run(["truth", "--native", "authorize"] + self.common + ["--out", os.path.join(self.work, "truth")], self.env)
        with open(glob.glob(os.path.join(self.work, "truth", "**", "truth.json"), recursive=True)[0]) as f:
            self.truth = json.load(f)

    def chain(self, name, more=(), out=None, expect=0):
        out = out or os.path.join(self.work, "chains", "chain-" + name)
        text = run(["chain", "--chain", name] + self.common + ["--truth", os.path.join(self.work, "truth"), "--out", out] + list(more), self.env, expect)
        with open(os.path.join(out, "chain.json")) as f:
            c = json.load(f)
        return c, text, out


if __name__ == "__main__":
    bad, t0 = [], time.time()

    def check(ok, what):
        print("%s %s" % ("ok  " if ok else "FAIL", what), flush=True)
        if not ok:
            bad.append(what)

    near = [4000, 4300, 4600]
    for title, checks, more, on_the_way in (
            ("the checks close together", near, ["--look-back", "100", "--window", "5000"], [False, True, True]),
            ("the checks far apart", [4000, 7000, 7100], ["--look-back", "100", "--window", "5000"], [False, False, True]),
            ("the checks further apart than a window, a look-back inside one", near, ["--look-back", "1500", "--window", "8000"], [False, False, False])):
        print("--- %s" % title, flush=True)
        case = Case(checks)
        c, text, out = case.chain("sig-authorize", more)
        sites = [st["site"] for st in c["stubs"]]
        check(c["status"] == "converged" and sites == [site(d) for d in checks], "the chain converges with a stub at each check: %s (%s)" % (
            ", ".join("E+0x%x" % s for s in sites), c["status"]))
        check([s["agreed"] for s in c["steps"]] == [d - 1 for d in checks] and all(s["refused"] - s["accepted"] == 0x10 for s in c["steps"]),
              "each iteration found the jump of its check: the streams agree for %s fetches" % ", ".join(str(s["agreed"]) for s in c["steps"]))
        check([s["outcome"]["x0"] for s in c["steps"]] == [0] * len(checks) and c["truth"]["x0"] == 1,
              "each experiment returns 0 while a check is left; the true run returns 1")
        way = ["recorded on the way" in l for l in c["log"] if l.startswith("  the windows were recorded on the way") or l.startswith("  the windows at fetch")]
        check(way.count(True) == sum(on_the_way) and way.count(False) == len(checks) - sum(on_the_way),
              "the windows were recorded on the way in %d iteration(s), made at the jump in %d (%s)" % (
                  way.count(True), way.count(False), " ".join("on the way" if w else "at the jump" for w in way)))
        check(sum("the windows open on this machine by a stop" in l for l in c["log"]) == 1 and any("by a stop in the fetch's load" in l for l in c["log"]),
              "the chain's log says once how its windows opened on the machine (a stop in the fetch's load)")
        merged = run(["merge", "--chains", os.path.join(case.work, "chains"), "--out", os.path.join(case.work, "stubs"), "--version", "1.9.4",
                      "--engine", os.path.join(case.work, "cap192", "1", "engine")], {})
        check("3 stub(s), 3 branch(es)" in merged and "`sig-authorize`: converged" in merged, "the merge makes one table of them")
        verified = run(["verify", "--native", "authorize"] + case.common + ["--stubs", os.path.join(case.work, "stubs", "stubs.spec"),
                          "--truth", os.path.join(case.work, "truth"), "--out", os.path.join(case.work, "verify")], case.env)
        check("verify authorize: the same end; the stream is the truth's own to the end" in verified, "the genuine run with the table is the truth's own")
        # four chains choose at one site, four pairs in all: the hook's table compares three there (on 14 Dec the fourth was dropped
        # without a word; the first fix reported it and dropped it all the same)
        four = os.path.join(case.work, "chains-4")
        for k, name in enumerate("abcd"):
            c4 = json.loads(json.dumps(c))
            c4["chain"] = "one-site-" + name
            for st in c4["stubs"]:
                if st["site"] == sites[0]:
                    st["pairs"] = [[pr[0] + 0x40 * k, pr[1] + 0x40 * k] for pr in st["pairs"]]
            os.makedirs(os.path.join(four, "chain-" + name), exist_ok=True)
            with open(os.path.join(four, "chain-" + name, "chain.json"), "w") as f:
                json.dump(c4, f)
        out4 = os.path.join(case.work, "stubs-4")
        merged4 = run(["merge", "--chains", four, "--out", out4, "--version", "1.9.4", "--engine", os.path.join(case.work, "cap192", "1", "engine")], {})
        with open(os.path.join(out4, "stubs.json")) as f:
            j4 = json.load(f)
        read4 = lambda n: open(os.path.join(out4, n)).read()
        at = [st for st in j4["stubs"] if st["site"] == sites[0]][0]
        hook = [l for l in read4("minihook-lines.c").splitlines() if l.startswith("    {0x%x," % sites[0])]
        verified4 = run(["verify", "--native", "authorize"] + case.common + ["--stubs", os.path.join(out4, "stubs.spec"),
                            "--truth", os.path.join(case.work, "truth"), "--out", os.path.join(case.work, "verify-4")], case.env)
        check(j4["pairs_not_in_table"] == 1 and len(at["pairs"]) == 4 and len(at["in_table"]) == 3 and at["not_in_table"] == [[at["pairs"][3][0], at["pairs"][3][1]]]
              and "3 stub(s), 6 branch(es)" in merged4 and "(5 in the table of the build" in merged4 and "::warning::1 pair(s) do not fit the hook's table" in merged4
              and len(hook) == 1 and ", 3, {" in hook[0] and ("0x%x, 0x%x, 0x%x}" % tuple(pr[0] for pr in at["in_table"])) in hook[0]
              and len(read4("stubs-all.spec")) > len(read4("stubs.spec"))
              and "the stream is the truth's own to the end" in verified4,
              "four chains choose at one site: every pair is kept (%d), the build's table and the hook's rows hold three, the fourth is announced, and the genuine run with the build's table is the truth's own" % len(at["pairs"]))
        shutil.rmtree(case.work, ignore_errors=True)

    print("--- a chain that runs out of iterations, and goes on", flush=True)
    case = Case(near)
    c, text, out = case.chain("sig-authorize", ["--look-back", "100", "--window", "5000", "--max-iterations", "2"])
    check(c["status"] == "still not converged after 2 iterations" and len(c["stubs"]) == 2, "it stops after 2 iterations with 2 stubs (%s)" % c["status"])
    c2, text, out2 = case.chain("sig-authorize", ["--look-back", "100", "--window", "5000", "--with-stubs", os.path.join(out, "chain.json")], out=os.path.join(case.work, "chains", "chain-sig-authorize-2"))
    check(c2["status"] == "converged" and len(c2["stubs"]) == 3 and len(c2["steps"]) == 1, "it goes on from them and converges in one iteration (%d step(s))" % len(c2["steps"]))
    jobs = os.path.join(case.work, "jobs.json")

    def cancelled(chain, minutes, step="cancelled"):
        json.dump({"jobs": [{"name": "chain (%s)" % chain, "steps": [{"name": "The chain", "conclusion": step, "started_at": "2026-12-14T06:00:00Z",
                                                                      "completed_at": "2026-12-14T%02d:%02d:00Z" % (6 + minutes // 60, minutes % 60)}]}]}, open(jobs, "w"))
    again = lambda *a: json.loads(run(["again", "--chains", os.path.join(case.work, "chains")] + list(a)))
    os.rename(out2, out2 + "-away")                                   # the chain that converged is not one that goes on
    check(again() == ["sig-authorize"], "again names the chain that ran out of iterations: %s" % again())
    c["status"] = "in progress (iteration 2 done)"
    json.dump(c, open(os.path.join(out, "chain.json"), "w"))
    check(again() == ["sig-authorize"], "and one whose files still say \"in progress\" when the run's jobs are not known: %s" % again())
    cancelled("sig-authorize", 100)
    check(again("--jobs", jobs) == [], "not one of a run cancelled by hand (its step ended as cancelled after 100 minutes)")
    cancelled("sig-authorize", 325)
    check(again("--jobs", jobs) == ["sig-authorize"], "but one cut off by the limit of its job (cancelled after 325 minutes)")
    cancelled("sig-authorize", 100, step="failure")
    check(again("--jobs", jobs) == ["sig-authorize"], "and one whose job failed on the runner")
    shutil.rmtree(case.work, ignore_errors=True)
    print("%s in %.1f s" % ("ALL GOOD" if not bad else "%d CHECK(S) FAILED" % len(bad), time.time() - t0), flush=True)
    sys.exit(1 if bad else 0)
