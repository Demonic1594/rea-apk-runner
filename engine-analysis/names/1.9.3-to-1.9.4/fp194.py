import os, re, hashlib, collections, json
OLD, NEW = "/tmp/opencode/smali193/smali-1.9.3", "/tmp/opencode/smali194/smali-1.9.4"
obf = re.compile(rb"Lsu/paramore/kawaiilua/ui/[a-z]{1,2}[0-9](?:\$[A-Za-z0-9_]+)?;")
def tree(root):
    out = {}
    for dp, _, fs in os.walk(root):
        for f in fs:
            if f.endswith(".smali"):
                p = os.path.join(dp, f); rel = os.path.relpath(p, root)[:-6]
                t = open(p, "rb").read()
                out[rel] = hashlib.sha1(obf.sub(b"CLS;", t)).hexdigest()
    return out
a, b = tree(OLD), tree(NEW)
print("classes: 1.9.3 %d, 1.9.4 %d" % (len(a), len(b)))
byfp = collections.defaultdict(list)
for k, fp in b.items(): byfp[fp].append(k)
mapping, amb, none = {}, 0, []
for k, fp in a.items():
    c = byfp.get(fp, [])
    if len(c) == 1: mapping[k] = c[0]
    elif len(c) > 1: amb += 1
    else: none.append(k)
print("1.9.3 classes with exactly one same-shaped 1.9.4 class: %d (ambiguous: %d, none: %d)" % (len(mapping), amb, len(none)))
json.dump(mapping, open("mapping.json", "w"), indent=0)
P = "su/paramore/kawaiilua/ui/"
for n in ("l3", "x2", "w2", "x2$a0", "o2", "k3", "t2", "z4", "x3", "w0", "x0", "l0", "b0", "f0", "o0", "n0", "g0", "t1", "k2", "b2$a0", "i0", "a0", "d4", "n3", "v0", "m0", "p0", "h0", "c0", "y2", "y4", "s4", "bh/b1"):
    k = P + n if "/" not in n else n
    print("  %-8s -> %s" % (n, mapping.get(k, "? (shape changed or gone)")))
print("1.9.3 classes with no same-shaped 1.9.4 class:", len(none), sorted(none)[:40])
