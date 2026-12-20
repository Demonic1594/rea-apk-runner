#!/usr/bin/env python3
"""findstr.py TREE REGEX CLASS...   the methods of the classes whose decoded literals match REGEX, with those literals"""
import glob, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dexdec import Class, World, Method, Unsupported
root, pat = sys.argv[1], sys.argv[2]
want = sys.argv[3:]
rx = re.compile(pat)
classes = {}
for f in glob.glob(os.path.join(root, "**", "*.smali"), recursive=True):
    if "/androidx/" in f or "/kotlin" in f or "/com/google" in f or "/org/" in f:
        continue
    c = Class(f, root); classes[c.name] = c
world = World(classes)
call = re.compile(r'^\s*const-string(?:/jumbo)? (\S+), "((?:[^"\\]|\\.)*)"\n\s*(?:\.line -?\d+\n\s*)*invoke-static(?:/range)? \{([^}]*)\}, (L[\w/$]+;)->([\w$<>]+)(\(Ljava/lang/String;\)Ljava/lang/String;)', re.M)
for cname in sorted(classes):
    if want and not any(w in cname for w in want):
        continue
    c = classes[cname]
    for m in re.finditer(r"^\.method ([^\n]*)\n(.*?)^\.end method", c.text, re.S | re.M):
        outs = []
        for mm in call.finditer(m.group(2)):
            regs = [x.strip() for x in mm.group(3).split(",")]
            if regs != [mm.group(1)] or "\\u" not in mm.group(2):
                continue
            try:
                meth = Method(c, "", '.registers 4\nconst-string %s, "%s"\ninvoke-static {%s}, %s->%s%s\nmove-result-object v0\nreturn-object v0\n' % (mm.group(1), mm.group(2), mm.group(1), mm.group(4), mm.group(5), mm.group(6)))
                o = meth.run(world, [])
            except Exception as ex:
                o = None
            if isinstance(o, str) and rx.search(o):
                outs.append(o)
        if outs:
            print("%s :: %s" % (cname.split("/")[-1], m.group(1)[:120]))
            print("     ", outs[:20])
