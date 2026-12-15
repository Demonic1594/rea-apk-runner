import os, re, json, collections
OLD, NEW = "/tmp/opencode/smali193/smali-1.9.3", "/tmp/opencode/smali194/smali-1.9.4"
mapping = json.load(open("mapping.json"))          # shape-identical classes: old -> new
obf = re.compile(rb"Lsu/paramore/kawaiilua/ui/[a-z]{1,2}[0-9](?:\$[A-Za-z0-9_]+)?;")
votes = collections.defaultdict(collections.Counter)
used = 0
for old, new in mapping.items():
    a = open(os.path.join(OLD, old + ".smali"), "rb").read()
    b = open(os.path.join(NEW, new + ".smali"), "rb").read()
    ta, tb = obf.findall(a), obf.findall(b)
    if len(ta) != len(tb) or not ta:
        continue
    used += 1
    for x, y in zip(ta, tb):
        votes[x.decode()[len("Lsu/paramore/kawaiilua/ui/"):-1]][y.decode()[len("Lsu/paramore/kawaiilua/ui/"):-1]] += 1
print("classes compared: %d; class names seen at call sites: %d" % (used, len(votes)))
P = ""
res = {}
for n in ("l3", "x2", "w2", "x2$a0", "w2$a0", "o2", "k3", "t2", "z4", "x3", "w0", "x0", "b0", "d4", "n3", "v0", "y2", "y4", "t1", "k2", "b2$a0", "s4", "m0", "l0"):
    c = votes.get(n)
    print("  %-8s -> %s" % (n, c.most_common(3) if c else "? (called by no shape-identical class)"))
json.dump({k: v.most_common(4) for k, v in votes.items()}, open("votes.json", "w"), indent=0)
# names that the old tree's callers map inconsistently
bad = [(k, c.most_common(2)) for k, c in votes.items() if len(c) > 1 and c.most_common(2)[1][1] > 0]
print("names with more than one candidate: %d, e.g. %s" % (len(bad), bad[:6]))
