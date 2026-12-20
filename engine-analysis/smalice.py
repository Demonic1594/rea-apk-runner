#!/usr/bin/env python3
"""Small smali helpers for reading a vendor tree (no renaming, no patching):

   from smalice import Tree
   t = Tree("/path/to/su/paramore")                 # a directory of .smali files (searched recursively)
   for cls, header, body in t.methods(): ...        # every method: cls is the descriptor, header the text after ".method "
   t.show("n3", params="Landroid/app/Activity;")    # prints the key lines (invoke, const-string, if, return, sget, new) of the
                                                    # methods of the class whose simple name is n3 and whose parameters match
   t.callers("n3", "b", "Landroid/app/Activity;")   # the (class, header) of the methods that invoke n3.b(Landroid/app/Activity;)Z
   t.calls("n3", "b")                              # what n3.b invokes (the vendor's classes and Android's, by name)
A method is named by its class descriptor, its name and its parameter list (not its return type)."""
import glob
import os
import re

M = re.compile(r"^\.method ([^\n]*)\n(.*?)^\.end method", re.S | re.M)
KEY = re.compile(r"^\s*(invoke-|const-string|if-|return|sget|sput|new-instance|iget|iput|check-cast|goto|:\s*\w)")


def _sig(header):
    """(name, params) of a method header"""
    sig = header.split()[-1]
    m = re.match(r"([\w$<>]+)(\([^)]*\))", sig)
    return (m.group(1), m.group(2)) if m else (sig, "()")


class Tree:
    def __init__(self, root):
        self.root = root
        self._all = []
        for f in sorted(glob.glob(os.path.join(root, "**", "*.smali"), recursive=True)):
            cls = "L" + os.path.relpath(f, root)[:-6].replace(os.sep, "/") + ";"
            t = open(f, encoding="utf-8").read()
            for m in M.finditer(t):
                self._all.append((cls, m.group(1), m.group(2)))

    def methods(self, simple=None):
        for cls, header, body in self._all:
            if simple is None or cls.split("/")[-1][:-1].split("$")[0] == simple.split("$")[0] or cls.split("/")[-1][:-1] == simple:
                yield cls, header, body

    def show(self, simple, params=None, maxl=170):
        for cls, header, body in self.methods(simple):
            if params and _sig(header)[1] != params:
                continue
            print("=== %s :: %s" % (cls.split("/")[-1][:-1], header))
            for l in body.split("\n"):
                if KEY.match(l) and not l.strip().startswith(".line"):
                    l = re.sub(r'const-string(/jumbo)? (v\d+|p\d+), "([^"]{0,14})[^"]*"', r'const-string \2, "\3…"', l)
                    print("   " + l.strip()[:maxl])

    def callers(self, simple, name, params, same_class=True):
        """the methods that invoke <simple>.name(params). same_class: only inside the class family of `simple`
        (the overload is then identified by its parameters there); False: in every class (by name and parameters)"""
        needle = re.compile(r"L[\w/$]+;->" + re.escape(name) + re.escape(params)) if same_class else re.compile(r"->" + re.escape(name) + re.escape(params))
        want = simple.split("$")[0]
        out = []
        for cls, header, body in self._all:
            if same_class and cls.split("/")[-1][:-1].split("$")[0] != want:
                continue
            if any(needle.search(l) and not l.strip().startswith(".method") for l in body.split("\n")):
                out.append((cls.split("/")[-1][:-1], header))
        return out

    def calls(self, simple, name, params=None):
        out = set()
        for cls, header, body in self.methods(simple):
            n, p = _sig(header)
            if n == name and (params is None or p == params):
                for l in body.split("\n"):
                    m = re.match(r"\s*invoke-\S+ \{[^}]*\}, (L[\w/$]+;)->([\w$<>]+)(\([^)]*\))", l)
                    if m:
                        out.add("%s.%s%s" % (m.group(1).split("/")[-1][:-1], m.group(2), m.group(3)[:60]))
        return sorted(out)
