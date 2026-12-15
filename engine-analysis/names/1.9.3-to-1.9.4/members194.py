"""the methods of a class, old tree -> new tree, matched by body (line numbers and obfuscated names ignored)"""
import re, sys, hashlib, collections
OLD, NEW = "/tmp/opencode/smali193/smali-1.9.3/su/paramore/kawaiilua/ui/", "/tmp/opencode/smali194/smali-1.9.4/su/paramore/kawaiilua/ui/"
obf = re.compile(r"Lsu/paramore/kawaiilua/ui/[a-z]{1,2}[0-9](?:\$[A-Za-z0-9_]+)?;")
def norm(b):
    b = obf.sub("CLS;", b)
    b = re.sub(r"^[ \t]*\.line -?\d+[ \t]*\n", "", b, flags=re.M)
    return re.sub(r"\s+", " ", b).strip()
def methods(path):
    t = open(path, encoding="utf-8").read()
    out = []
    for m in re.finditer(r"(?m)^\.method ([^\n]*)\n(.*?)^\.end method", t, flags=re.S):
        sig = obf.sub("CLS;", m.group(1))
        out.append((m.group(1), norm(m.group(2)), hashlib.sha1(norm(m.group(2)).encode()).hexdigest()[:12]))
    return out
for cls in sys.argv[1:]:
    A, B = methods(OLD + cls + ".smali"), methods(NEW + cls + ".smali")
    by = collections.defaultdict(list)
    for sig, body, h in B: by[(sig, h)].append(sig)
    print("== %s: 1.9.3 %d methods, 1.9.4 %d methods" % (cls, len(A), len(B)))
    same = renamed = 0
    for sig, body, h in A:
        hit = by.get((sig, h), [])
        if len(hit) == 1:
            a = re.sub(r"^.* (\S+)\(.*$", r"\1", sig); b = re.sub(r"^.* (\S+)\(.*$", r"\1", hit[0])
            if a == b: same += 1
            else:
                renamed += 1
                print("   renamed: %-58s -> %s" % (sig.strip()[:58], re.sub(r"^.* (\S+\(.*$", r"\1", hit[0])[:40]))
        else:
            print("   CHANGED or ambiguous (%d candidates): %s" % (len(hit), sig.strip()[:110]))
    newsig = set((s, h) for s, _, h in B) - set((s, h) for s, _, h in A)
    for s, h in sorted(newsig):
        if not any(ss == s for ss, _, _ in A): print("   new in 1.9.4: %s" % s.strip()[:110])
    print("   same name and body: %d, renamed: %d" % (same, renamed))
