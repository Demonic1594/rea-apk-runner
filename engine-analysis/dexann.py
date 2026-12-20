#!/usr/bin/env python3
"""Print a method of a smali tree with every obfuscated literal replaced by its decoded text (dexdec.py's decoders).
   dexann.py TREE CLASS-SUBSTRING METHOD-SUBSTRING [--all]     (key lines only unless --all)"""
import glob, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dexdec
from dexdec import Class, World, Method, Unsupported
root, want_cls, want_m = sys.argv[1], sys.argv[2], sys.argv[3]
all_ = "--all" in sys.argv
classes = {}
for f in glob.glob(os.path.join(root, "**", "*.smali"), recursive=True):
    if "/androidx/" in f or "/kotlin" in f or "/com/google" in f or "/org/" in f:
        continue
    c = Class(f, root)
    classes[c.name] = c
world = World(classes)
call = re.compile(r'^\s*const-string(?:/jumbo)? (\S+), "((?:[^"\\]|\\.)*)"\n(\s*(?:\.line -?\d+\n\s*)*)invoke-static(/range)? \{([^}]*)\}, (L[\w/$]+;)->([\w$<>]+)(\(Ljava/lang/String;\)Ljava/lang/String;)\n', re.M)
KEY = re.compile(r"^\s*(invoke-|const-string|if-|return|sget|sput|new-instance|iget|iput|check-cast|goto|:[ ]*\w|const/4 v\d+, 0x[01]|const/16|move-result)")
done = 0
for cname in sorted(classes):
    if want_cls not in cname:
        continue
    c = classes[cname]
    for m in re.finditer(r"^\.method ([^\n]*)\n(.*?)^\.end method", c.text, re.S | re.M):
        if want_m not in m.group(1):
            continue
        print("== %s :: %s" % (cname, m.group(1)))
        def rep(mm):
            global done
            regs = [x.strip() for x in mm.group(5).split(",")]
            if regs != [mm.group(1)]:
                return mm.group(0)
            raw = mm.group(2)
            if "\\u" not in raw:
                return mm.group(0)
            try:
                meth = Method(c, "", '.registers 4\n' + ("const-string %s, \"%s\"\n" % (mm.group(1), raw)) + mm.group(3).replace(".line", "#.line") + "invoke-static {%s}, %s->%s%s\n    move-result-object v0\n    return-object v0\n" % (mm.group(1), mm.group(6), mm.group(7), mm.group(8)))
                out = meth.run(world, [])
            except Unsupported as ex:
                return mm.group(0) + "   # (not decoded: %s)\n" % str(ex)[:60]
            if not isinstance(out, str):
                return mm.group(0)
            done += 1
            return 'const-string %s, "%s"\n%s invoke-static {%s}, %s->%s%s\n' % (mm.group(1), out.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")[:200], mm.group(3).replace(".line", "#.line"), mm.group(1), mm.group(6), mm.group(7), mm.group(8))
        body = call.sub(rep, m.group(2))
        for l in body.split("\n"):
            s = l.strip()
            if not s or s.startswith(".line"):
                continue
            if all_ or KEY.search(l) or 'const-string' in s:
                print("    " + s[:230])
print("# %d literal(s) decoded" % done, file=sys.stderr)
