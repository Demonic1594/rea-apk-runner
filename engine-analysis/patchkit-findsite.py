"""Where a conditional jump of the machine selects its stream address. argv: WINDOW REFUSE ACCEPT
Prints the instruction right after the select's load (the stub's site): its address, the register that holds the
chosen address there, and the two words from there."""
import re
import sys

L = open(sys.argv[1], encoding="utf-8", errors="replace").read().split("\n")[1:]
refuse, accept = sys.argv[2], sys.argv[3]
W = re.compile(r"^W([0-9a-f]+)\.8\.([0-9a-f]+)")
R = re.compile(r"^R([0-9a-f]+)\.8\.([0-9a-f]+)")
cells = {}
for i, l in enumerate(L):
    f = l.split("\t")
    if len(f) > 5:
        m = W.match(f[5])
        if m and m.group(2) in (refuse, accept) and m.group(1) not in cells:
            cells[m.group(1)] = (m.group(2), i)
print("candidate cells (the first stores of the two addresses): " + " ".join("0x%s = %s (line %d)" % (c, v, i) for c, (v, i) in cells.items()))
sel = None
for i, l in enumerate(L):
    f = l.split("\t")
    if len(f) > 5:
        m = R.match(f[5])
        if m and m.group(1) in cells and m.group(2) == refuse:
            sel = i
            break
if sel is None:
    sys.exit("the select's load was not found in the window")
print("the select's load: line %d" % sel)
for i in range(sel - 3, sel + 4):
    f = L[i].split("\t")
    print("%s %7s %-8s %-30s %-44s %-26s %s" % (">>" if i == sel + 1 else "  ", f[0], f[1], f[2][:30], f[3][:44], f[4][:26], f[5][:50] if len(f) > 5 else ""))
site = L[sel + 1].split("\t")
m = re.match(r"\w+ ([wx])(\d+)", L[sel].split("\t")[2])
print("SITE E+0x%s reg %s%s   ; %s %s" % (site[1], m.group(1), m.group(2), site[2], site[3][:40]))
