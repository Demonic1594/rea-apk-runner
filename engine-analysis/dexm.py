#!/usr/bin/env python3
"""dexm.py TREE CLASS-SUBSTRING METHOD-REGEX : the method(s) whose header matches, key lines only, literals decoded"""
import re, sys, glob, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dexdec import Class, World, Method
root, want_cls, want_m = sys.argv[1], sys.argv[2], sys.argv[3]
classes = {}
for f in glob.glob(os.path.join(root, "**", "*.smali"), recursive=True):
    if "/androidx/" in f or "/kotlin" in f or "/com/google" in f or "/org/" in f: continue
    c = Class(f, root); classes[c.name] = c
world = World(classes)
call = re.compile(r'^\s*const-string(?:/jumbo)? (\S+), "((?:[^"\\]|\\.)*)"\n\s*(?:\.line -?\d+\n\s*)*invoke-static(?:/range)? \{([^}]*)\}, (L[\w/$]+;)->([\w$<>]+)(\(Ljava/lang/String;\)Ljava/lang/String;)', re.M)
KEY = re.compile(r"invoke-|const-string|if-|return|sget|sput|new-instance|iget|iput|check-cast|goto|:[ ]*\w|const/4 v\d+, 0x[01]|const/16|move-result|monitor-|catch")
for cname in sorted(classes):
    if want_cls not in cname: continue
    c = classes[cname]
    for m in re.finditer(r"^\.method ([^\n]*)\n(.*?)^\.end method", c.text, re.S | re.M):
        if not re.search(want_m, m.group(1)): continue
        print("== %s :: %s" % (cname.split("/")[-1][:-1], m.group(1)[:150]))
        dec = {}
        for mm in call.finditer(m.group(2)):
            regs = [x.strip() for x in mm.group(3).split(",")]
            if regs != [mm.group(1)] or "\\u" not in mm.group(2): continue
            try:
                meth = Method(c, "", '.registers 4\nconst-string %s, "%s"\ninvoke-static {%s}, %s->%s%s\nmove-result-object v0\nreturn-object v0\n' % (mm.group(1), mm.group(2), mm.group(1), mm.group(4), mm.group(5), mm.group(6)))
                o = meth.run(world, [])
            except Exception:
                o = None
            if isinstance(o, str): dec[mm.group(2)] = o
        for l in m.group(2).split("\n"):
            s = l.strip()
            if not s or s.startswith(".line") or s.startswith(".annotation") or s.startswith(".end annotation") or s == "}" or s.startswith("value = {"): continue
            if "Ljava/lang/Exception;" in s or s.startswith(".registers") or s.startswith(".catch"): continue
            if KEY.search(l) or "const-string" in s:
                s = re.sub(r'"((?:[^"\\]|\\.)*)"', lambda mm: ('"%s"' % dec[mm.group(1)][:90]) if mm.group(1) in dec else '"<enc>"', s)
                print("    " + s[:200])
