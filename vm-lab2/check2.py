#!/usr/bin/env python3
"""check2.py SAMPLES (--tool PATH [--qemu QEMU] [--limit N] | --driver PATH) [--ids 0,1,...]

Every test vector of every sample through the tool (one process per test: `vm2 run NNNN args...`), or
through the driver built from the answer functions (one process for all): the results must be the ones
written in the .io files."""
import argparse
import os
import subprocess
import sys


def vectors(samples, ids):
    for f in sorted(os.listdir(samples)):
        if not f.endswith(".io"):
            continue
        stem = f[:-3]
        if ids and stem not in ids:
            continue
        for line in open(os.path.join(samples, f)):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            left, right = line.split(" -> ")
            yield stem, [int(x) for x in left.split()], int(right)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("samples")
    ap.add_argument("--tool")
    ap.add_argument("--qemu")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--driver")
    ap.add_argument("--ids", default="")
    a = ap.parse_args()
    ids = set(x for x in a.ids.split(",") if x)
    bad = total = 0
    if a.driver:
        rows = list(vectors(a.samples, ids))
        index, stdin = {}, []
        for stem, args, want in rows:
            index.setdefault(stem, len(index))
            stdin.append("%d %d %s" % (index[stem], len(args), " ".join(str(x) for x in args)))
        out = subprocess.run([a.driver], input="\n".join(stdin) + "\n", capture_output=True, text=True)
        if out.returncode:
            print("the driver failed: %s" % out.stderr[-500:])
            return 1
        got = out.stdout.split()
        if len(got) != len(rows):
            print("the driver printed %d results for %d tests" % (len(got), len(rows)))
            return 1
        for (stem, args, want), g in zip(rows, got):
            total += 1
            if int(g) != want:
                bad += 1
                if bad <= 5:
                    print("MISMATCH %s args %r: got %s, want %d" % (stem, args, g, want))
    else:
        seen = set()
        for stem, args, want in vectors(a.samples, ids):
            if a.limit and len(seen) >= a.limit and stem not in seen:
                continue
            seen.add(stem)
            cmd = ([a.qemu] if a.qemu else []) + [a.tool, "run", stem] + [str(x) for x in args]
            r = subprocess.run(cmd, capture_output=True, text=True)
            total += 1
            if r.returncode or r.stdout.strip() != str(want):
                bad += 1
                if bad <= 5:
                    print("MISMATCH %s args %r: rc %d out %r err %r want %d" % (stem, args, r.returncode, r.stdout[:60], r.stderr[:120], want))
    print("crosscheck: %d tests, %d mismatches" % (total, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
