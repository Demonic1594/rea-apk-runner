import re, sys
from pycparser import c_parser
def strip_comments(s):
    out, i, n = [], 0, len(s)
    while i < n:
        c = s[i]
        if s.startswith("/*", i):
            j = s.index("*/", i + 2); i = j + 2; continue
        if s.startswith("//", i):
            j = s.find("\n", i); i = n if j < 0 else j; continue
        if c == '"':
            j = i + 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            out.append(s[i:j + 1]); i = j + 1; continue
        out.append(c); i += 1
    return "".join(out)
PRE = """
typedef unsigned long uintptr_t; typedef long off_t; typedef long ssize_t; typedef unsigned long size_t;
typedef unsigned int uint32_t; typedef unsigned long long uint64_t; typedef unsigned char uint8_t;
typedef struct _IO_FILE FILE; typedef struct { int x; } Elf64_Ehdr; typedef struct { int x; } Elf64_Dyn;
typedef struct { int x; } Elf64_Phdr; typedef struct { int x; } Elf64_Sym; typedef struct { int x; } pthread_mutex_t;
typedef struct { int x; } pthread_t; typedef struct { int x; } pthread_cond_t; typedef struct { long a, b; } timespec;
static void logf(const char *fmt, ...);
static void *malloc(size_t); static void free(void *); static int strcmp(const char *, const char *);
static char *strstr(const char *, const char *); static size_t strlen(const char *); static void *memset(void *, int, size_t);
static int memcmp(const void *, const void *, size_t); static char *strncpy(char *, const char *, size_t);
static char *strerror(int); static FILE *fopen(const char *, const char *); static int fclose(FILE *);
static size_t fread(void *, size_t, size_t, FILE *); static int fseek(FILE *, long, int); static int fprintf(FILE *, const char *, ...);
static int snprintf(char *, size_t, const char *, ...); static int sscanf(const char *, const char *, ...);
static int open(const char *, int, ...); static int close(int); static ssize_t write(int, const void *, size_t);
static ssize_t pwrite(int, const void *, size_t, off_t); static int access(const char *, int); static int getpid(void);
static long sysconf(int); static int usleep(unsigned); static void *mmap(void *, size_t, int, int, int, off_t);
static int mprotect(void *, size_t, int); static int mkdir(const char *, int); static int mincore(const void *, size_t, unsigned char *);
static int pthread_mutex_lock(pthread_mutex_t *); static int pthread_mutex_unlock(pthread_mutex_t *);
static int pthread_create(pthread_t *, const void *, void *(*)(void *), void *); static int pthread_detach(pthread_t);
static void __builtin___clear_cache(char *, char *); static int __builtin_popcount(unsigned);
static long syscall(long, ...); static int clock_gettime(int, timespec *);
static const int O_WRONLY = 0, O_CREAT = 0, O_TRUNC = 0, F_OK = 0, SEEK_SET = 0, PROT_READ = 0, PROT_WRITE = 0, PROT_EXEC = 0, MAP_PRIVATE = 0, MAP_ANONYMOUS = 0, MAP_FIXED_NOREPLACE = 0, PT_DYNAMIC = 0, DT_NULL = 0, DT_SYMTAB = 0, DT_STRTAB = 0, DT_GNU_HASH = 0, SELFMAG = 0, ELFMAG = 0, _SC_PAGESIZE = 0, errno = 0, CLOCK_REALTIME = 0, SYS_gettid = 0, NULL = 0, EOF = 0;
static const void *MAP_FAILED = 0;
static const int INSN1 = 1, INSN2 = 2, INSN3 = 3, INSN4 = 4;
static const char *const CAPTURE_FLAG = "x", *const CAPTURE_DIR = "y", *const ENGINE = "libzstd.so";
"""
def split_call(src, i):
    depth, j, n = 1, i, len(src)
    while depth:
        c = src[j]
        if c == '"':
            j += 1
            while src[j] != '"': j += 2 if src[j] == "\\" else 1
        elif c == "(": depth += 1
        elif c == ")": depth -= 1
        j += 1
    call = src[i:j - 1]
    parts, depth, cur, k, n = [], 0, "", 0, len(call)
    while k < n:
        c = call[k]
        if c == '"':
            cur += c; k += 1
            while call[k] != '"':
                cur += call[k:k + 2] if call[k] == "\\" else call[k]
                k += 2 if call[k] == "\\" else 1
            cur += '"'; k += 1; continue
        if c in "([{": depth += 1
        if c in ")]}": depth -= 1
        if c == "," and depth == 0: parts.append(cur); cur = ""; k += 1; continue
        cur += c; k += 1
    parts.append(cur)
    return parts
def check(path):
    src = open(path).read()
    defs = re.findall(r"^#define (CAP_CALLS|CAP_N|CAP_HEAP_NATIVES|CAP_HEAP_LIMIT|CAP_MAPS_MAX|NOP_WORD) (.+)$", src, re.M)
    pre = PRE + "\n".join("static const unsigned long %s = %s;" % (n, v.split("/*")[0].split("//")[0].strip()) for n, v in defs)
    src = re.sub(r"__asm__\(.*?\n\);\n", "", src, count=1, flags=re.S)
    src = "\n".join(l for l in src.split("\n") if not l.lstrip().startswith("#"))
    src = src.replace("pthread_mutex_t gCapMutex = PTHREAD_MUTEX_INITIALIZER;", "pthread_mutex_t gCapMutex;")
    src = src.replace('"/" ENGINE', '"/libzstd.so"')
    src = re.sub(r"__attribute__\s*\(\([^)]*\)\)", "", src)
    src = strip_comments(src)
    c_parser.CParser().parse(pre + src, filename=path)
    bad = 0
    for m in re.finditer(r'\b(logf|fprintf|snprintf)\s*\(', src):
        parts = split_call(src, m.end())
        fi = {"fprintf": 1, "snprintf": 2, "logf": 0}[m.group(1)]
        fmt = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', parts[fi]))
        args = [p.strip() for p in parts[fi + 1:]]
        specs = [x for x in re.findall(r'%[-#0-9.\*]*(?:hh|h|ll|l|z)?([diouxXeEfgGcsp%])', fmt) if x != "%"]
        if len(specs) != len(args):
            bad += 1
            print("MISMATCH line %d: %s || %s" % (src.count("\n", 0, m.start()) + 1, fmt[:90], ", ".join(args)))
    print("%s: parses; %d format strings checked, %d mismatches" % (path.split("/")[-1], len(re.findall(r'\b(logf|fprintf|snprintf)\s*\(', src)), bad))
    # top-level names defined before they are used (functions)
    names = re.findall(r"^static [^(=;]*?\b(cap\w+|capture\w+)\([^;]*\) \{", src, re.M)
    first = {}
    for n in names:
        d = src.index(n + "(")
        first[n] = d
    order = sorted(first.values())
    for n, d in first.items():
        for other in names:
            if other == n: continue
            u = src.find(other + "(", d)
            if u < 0: continue
            if first[other] > u and other not in ("captureNative",):
                print("  used before defined:", other, "in", n)
check(sys.argv[1])

# ---------------------------------------------------------------- scopes: every identifier declared in an enclosing scope before its use
from pycparser import c_ast as N
def dname(d):
    while d is not None and not isinstance(d, N.TypeDecl):
        d = d.type if hasattr(d, "type") else None
    return d.declname if d is not None else None
def names_of(node):
    out = set()
    if isinstance(node, N.Decl):
        n = dname(node)
        if n: out.add(n)
        t = node.type
        while t is not None and not isinstance(t, N.TypeDecl):
            if getattr(t, "enumerators", None):
                out |= {e.name for e in t.enumerators}
            t = t.type if hasattr(t, "type") else None
    elif isinstance(node, N.Typedef):
        out.add(dname(node.type))
    elif isinstance(node, N.FuncDef):
        out.add(dname(node.decl.type))
    return out
def scope_check(path):
    src = open(path).read()
    defs = re.findall(r"^#define (CAP_CALLS|CAP_N|CAP_HEAP_NATIVES|CAP_HEAP_LIMIT|CAP_MAPS_MAX|NOP_WORD) (.+)$", src, re.M)
    pre = PRE
    pre = pre + "\n" + "\n".join("static const unsigned long %s = %s;" % (n, v.split("/*")[0].split("//")[0].strip()) for n, v in defs)
    pre += "\nstruct MapLine;\nstruct timespec;\n"
    src = re.sub(r"__asm__\(.*?\n\);\n", "", src, count=1, flags=re.S)
    src = "\n".join(l for l in src.split("\n") if not l.lstrip().startswith("#"))
    src = src.replace('"/" ENGINE', '"/libzstd.so"').replace("pthread_mutex_t gCapMutex = PTHREAD_MUTEX_INITIALIZER;", "pthread_mutex_t gCapMutex;")
    src = re.sub(r"__attribute__\s*\(\(used\)\)", "", src)
    src = re.sub(r"__attribute__\s*\(\([^)]*\)\)", "", src)
    src = strip_comments(src)
    ast = c_parser.CParser().parse(pre + src, filename=path)
    base_lines = pre.count("\n") + 1
    problems = []
    class V:
        def __init__(self, outer):
            self.scopes = [outer, set()]
        def has(self, n): return any(n in s for s in self.scopes)
        def declare(self, node):
            self.scopes[-1] |= names_of(node)
            if isinstance(node, N.Decl) and node.init is not None:
                self.visit(node.init)
        def block(self, node):
            self.scopes.append(set())
            self.visit(node)
            self.scopes.pop()
        def visit(self, node, parent=None):
            if node is None: return
            if isinstance(node, list):
                for x in node: self.visit(x, parent)
                return
            if isinstance(node, N.ID):
                if isinstance(parent, N.StructRef) and parent.field is node:
                    return                                   # a->field
                if not self.has(node.name):
                    problems.append((node.coord.line - base_lines + 1, node.name))
                return
            if isinstance(node, N.Compound):
                if node.block_items:
                    for it in node.block_items:
                        if isinstance(it, (N.Decl, N.Typedef)):
                            self.declare(it)
                        else:
                            self.visit(it, node)
                return
            if isinstance(node, N.For):
                self.scopes.append(set())
                if node.init is not None:
                    if isinstance(node.init, N.DeclList):
                        for d in node.init.decls: self.declare(d)
                    else:
                        self.visit(node.init, node)
                self.visit(node.cond, node); self.visit(node.next, node)
                if node.stmt is not None:
                    self.block(node.stmt) if isinstance(node.stmt, N.Compound) else self.visit(node.stmt, node)
                self.scopes.pop()
                return
            if isinstance(node, (N.While, N.DoWhile, N.Switch)):
                self.visit(node.cond, node); self.visit(node.stmt, node)
                return
            if isinstance(node, N.If):
                self.visit(node.cond, node); self.visit(node.iftrue, node); self.visit(node.iffalse, node)
                return
            if isinstance(node, N.FuncDef):
                fn = node.decl.type
                if getattr(fn, "args", None) is not None:
                    for d in fn.args.decls: self.declare(d)
                self.visit(node.body, node)
                return
            for _, ch in node.children():
                self.visit(ch, node)
    file_scope = set()
    for ext in ast.ext:
        if ext.coord.line <= base_lines:
            file_scope |= names_of(ext)
            continue
        if isinstance(ext, N.FuncDef):
            file_scope |= names_of(ext)
            v = V(file_scope)
            fn = ext.decl.type
            if getattr(fn, "args", None) is not None:
                for d in fn.args.params: v.declare(d)
            v.visit(ext.body, ext)
        else:
            v = V(file_scope)
            if isinstance(ext, N.Decl) and ext.init is not None: v.visit(ext.init, ext)
            file_scope |= names_of(ext)
    seen, out = set(), []
    for line, name in problems:
        if (line, name) in seen: continue
        seen.add((line, name)); out.append("  SCOPE line %d: %s is not declared before this use" % (line, name))
    print("\n".join(out[:30]))
    print("scope check: %d problem(s) in %d function(s)" % (len(out), sum(1 for x in ast.ext if isinstance(x, N.FuncDef) and x.coord.line > base_lines)))
scope_check(sys.argv[1])
