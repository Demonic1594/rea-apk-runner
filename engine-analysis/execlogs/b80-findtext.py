#!/usr/bin/env python3
"""findtext.py TREE WORD...   dexdec's --find over a smali tree, with every failure swallowed (dexdec.py stops at the first malformed
register reference it meets inside a class's <clinit>); prints each decoded literal that contains one of the words (case-insensitive)
with its class, the decoder, and the method of the class the literal is written in (its header, cut)."""
import glob, os, re, sys
sys.path.insert(0, "/workspace/rea-apk-runner/engine-analysis")
from dexdec import Class, World, Method, Unsupported


def clinit(self, world):
    key = ("<clinit>", "()")
    if key in self.methods and not self.statics.get("\0clinit"):
        self.statics["\0clinit"] = True
        try:
            self.methods[key].run(world, [])
        except Exception:
            pass


Class.clinit = clinit
root = sys.argv[1]
words = [w.lower() for w in sys.argv[2:]]
classes = {}
for f in glob.glob(os.path.join(root, "**", "*.smali"), recursive=True):
    if "/androidx/" in f or "/kotlin" in f or "/com/google" in f or "/org/" in f:
        continue
    c = Class(f, root)
    classes[c.name] = c
world = World(classes)
call = re.compile(r'^\s*const-string(?:/jumbo)? (\S+), "((?:[^"\\]|\\.)*)"\n\s*(?:\.line -?\d+\n\s*)*invoke-static(?:/range)? \{([^}]*)\}, (L[\w/$]+;)->([\w$<>]+)(\(Ljava/lang/String;[^)]*\))Ljava/lang/String;', re.M)
n = ok = odd = uns = 0
for cname in sorted(classes):
    c = classes[cname]
    for m in call.finditer(c.text):
        n += 1
        regs = [x.strip() for x in m.group(3).split(",")]
        if regs != [m.group(1)] or "\\u" not in m.group(2):
            continue
        try:
            meth = Method(c, "", '.registers 4\n' + m.group(0).strip() + "\n    move-result-object v0\n    return-object v0\n")
            out = meth.run(world, [])
        except Exception:
            uns += 1
            out = None
        if not isinstance(out, str):
            continue
        ok += 1
        if any(ord(ch) < 32 or ord(ch) > 0x7e for ch in out):
            odd += 1
        if any(w in out.lower() for w in words):
            heads = re.findall(r"^\.method ([^\n]*)", c.text[:m.start()], re.M)
            where = heads[-1][:110] if heads else "?"
            line = c.text.count("\n", 0, m.start()) + 1
            print("%s:%d  %s.%s  [%s]\n      %s" % (c.path[len(root):], line, m.group(4).split("/")[-1][:-1], m.group(5), where, out[:300].replace("\n", "\\n")))
sys.stderr.write("%d literal(s) handed to decoders, %d decoded, %d odd, %d not run\n" % (n, ok, odd, uns))
