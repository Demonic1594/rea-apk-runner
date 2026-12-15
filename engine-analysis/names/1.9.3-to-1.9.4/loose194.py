import os, re, hashlib, json, collections
OLD, NEW = "/tmp/opencode/smali193/smali-1.9.3", "/tmp/opencode/smali194/smali-1.9.4"
obf = re.compile(r"Lsu/paramore/kawaiilua/ui/[a-z]{1,2}[0-9](?:\$[A-Za-z0-9_]+)?;")
def norm(t):
    t = obf.sub("CLS;", t)
    t = re.sub(r"^\s*\.line .*$',|^\s*\.source .*'$|^\s*\.local.*'$|^\s*\.end local.*'$|^\s*\.restart.*'$", "", t, flags=re.M)
    t = re.sub(r"\bv\d+\b", "V", t); t = re.sub(r"\bp\d+\b", "P", t)
    t = re.sub(r":cond_\w+|:goto_\w+|:label_\w+|:pswitch_\w+|:sswitch_\w+", ":", t)
    return re.sub(r"\s+", " ", t)
def tree(root):
    out = {}
    for dp, _, fs in os.walk(root):
        for f in fs:
            if f.endswith(".smali"):
                p = os.path.join(dp, f); out[os.path.relpath(p, root)[:-6]] = norm(open(p, encoding="utf-8", errors="replace").read())
    return out
a, b = tree(OLD), tree(NEW)
byfp = collections.defaultdict(list)
for k, v in b.items(): byfp[hashlib.sha1(v.encode()).hexdigest()].append(k)
loose = dict(json.load(open("mapping.json")))
for k, v in a.items():
    if k in loose: continue
    c = byfp.get(hashlib.sha1(v.encode()).hexdigest(), [])
    if len(c) == 1: loose[k] = c[0]
json.dump(loose, open("mapping2.json", "w"), indent=0)
res = ["same shape ignoring registers and labels: %d of %d" % (len(loose), len(a))]
for n in ("l3", "x2", "w2", "x2$a0", "o2", "k3", "t2", "z4", "x3", "w0", "x0", "b0", "d4", "n3", "v0", "y2", "y4", "GlassScene"):
    res.append("  %-8s -> %s" % (n, loose.get("su/paramore/kawaiilua/ui/" + n, "?")))
open("loose.out", "w").write("\n".join(res) + "\n")
