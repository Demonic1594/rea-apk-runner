import html, json, os, re, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor

BASE = "https://docs.paramore.su"
HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "raw")
UA = {"User-Agent": "Mozilla/5.0 (Linux; Android 14) doc-snapshot/1.0"}


def fetch(path):
    f = os.path.join(RAW, path.strip("/").replace("/", "__") or "root")
    if os.path.exists(f) and os.path.getsize(f) > 2000:
        return open(f, encoding="utf-8").read()
    last = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(BASE + path, headers=UA)
            with urllib.request.urlopen(req, timeout=40) as r:
                s = r.read().decode("utf-8", "replace")
            open(f, "w", encoding="utf-8").write(s)
            return s
        except Exception as e:
            last = e
            time.sleep(1.5 * (attempt + 1))
    print("FAILED", path, last, file=sys.stderr)
    return None


def text(h):
    h = re.sub(r"<(script|style|svg)\b[^>]*>.*?</\1>", "", h, flags=re.S)
    h = re.sub(r"<button\b[^>]*>.*?</button>", "", h, flags=re.S)
    h = re.sub(r'<span class="sr-only">.*?</span>', "", h, flags=re.S)
    h = re.sub(r"<br\s*/?>", "\n", h)
    h = re.sub(r"</?(?:p|div|li|tr|pre|figure|figcaption|section|h[1-6]|table|thead|tbody|ul|ol|blockquote|dl|dt|dd)\b[^>]*>", "\n", h)
    h = re.sub(r"</t[dh]>", " \x1f ", h)
    h = re.sub(r"<[^>]+>", "", h)
    h = html.unescape(h)
    lines = []
    for ln in h.split("\n"):
        ln = re.sub(r"[ \t\r\f\v]+", " ", ln).strip()
        if ln:
            lines.append(ln)
    return "\n".join(lines)


def cells(row):
    return [text(c).replace("\n", " ").strip() for c in re.findall(r"<t[dh]\b[^>]*>(.*?)</t[dh]>", row, re.S)]


def table(t):
    cap = re.search(r"<caption\b[^>]*>(.*?)</caption>", t, re.S)
    out = {"caption": text(cap.group(1)) if cap else "", "head": [], "rows": []}
    head = re.search(r"<thead\b[^>]*>(.*?)</thead>", t, re.S)
    if head:
        out["head"] = cells(head.group(1))
    for r in re.findall(r"<tr\b[^>]*>(.*?)</tr>", re.sub(r"<thead\b[^>]*>.*?</thead>", "", t, flags=re.S), re.S):
        c = cells(r)
        if c:
            out["rows"].append(c)
    return out


def figure(f):
    cap = re.search(r"<figcaption\b[^>]*>(.*?)</figcaption>", f, re.S)
    pre = re.search(r"<pre\b[^>]*>(.*?)</pre>", f, re.S)
    lang = re.search(r'<span class="docs-language">(.*?)</span>', f, re.S)
    return {"caption": text(cap.group(1)).replace("\n", " ").strip() if cap else "",
            "language": text(lang.group(1)) if lang else "", "code": text(pre.group(1)) if pre else ""}


def blocks(h):
    """The content of a section as a list of blocks, in order."""
    out = []
    pos = 0
    pat = re.compile(r'(<figure\b[^>]*class="[^"]*docs-code.*?</figure>)|(<div class="docs-table-wrap">.*?</div>\s*(?=<|$))|(<p\b[^>]*>.*?</p>)|(<ul\b[^>]*class="[^"]*docs-reference-links.*?</ul>)|(<pre\b[^>]*>.*?</pre>)', re.S)
    for m in pat.finditer(h):
        if h[pos:m.start()].strip() and "<table" in h[pos:m.start()]:
            out.append({"kind": "raw", "text": text(h[pos:m.start()])})
        pos = m.end()
        if m.group(1):
            out.append(dict(kind="code", **figure(m.group(1))))
        elif m.group(2):
            out.append(dict(kind="table", **table(m.group(2))))
        elif m.group(3):
            out.append({"kind": "p", "text": text(m.group(3))})
        elif m.group(4):
            out.append({"kind": "links", "items": [text(x) for x in re.findall(r"<li\b[^>]*>(.*?)</li>", m.group(4), re.S)]})
        elif m.group(5):
            out.append({"kind": "code", "caption": "", "language": "", "code": text(m.group(5))})
    return out


def parse_function(path, s):
    m = re.search(r'<main\b[^>]*>(.*?)<nav\b[^>]*class="[^"]*docs-page-pagination', s, re.S)
    if not m:
        return {"path": path, "error": "no main"}
    main = m.group(1)
    d = {"path": path, "group": path.split("/")[-2], "name": path.split("/")[-1]}
    intro = re.search(r'<header\b[^>]*class="[^"]*docs-page-intro.*?</header>', main, re.S)
    head_end = 0
    if intro:
        h = intro.group(0)
        head_end = intro.end()
        name = re.search(r"<h1\b[^>]*>(.*?)</h1>", h, re.S)
        d["title"] = text(name.group(1)) if name else d["name"]
        tm = re.search(r'<a\b[^>]*class="[^"]*docs-timing\b[^"]*"[^>]*>', h)
        if tm:
            t = re.search(r'title="([^"]*)"', tm.group(0))
            d["timing"] = html.unescape(t.group(1)) if t else text(re.search(r'class="sr-only">(.*?)</span>', tm.group(0) + "", re.S)) if False else ""
            if not d["timing"]:
                sr = re.search(r'<span class="sr-only">(.*?)</span>', h[h.find(tm.group(0)):], re.S)
                d["timing"] = html.unescape(sr.group(1)) if sr else ""
        al = re.search(r'<div class="docs-title-aliases">(.*?)</div>', h, re.S)
        d["aliases"] = [text(x) for x in re.findall(r"<code\b[^>]*>(.*?)</code>", al.group(1), re.S)] if al else []
        ps = re.findall(r"<p\b[^>]*>(.*?)</p>", h, re.S)
        d["summary"] = text(ps[0]) if ps else ""
    first = re.search(r'<section\b[^>]*class="[^"]*docs-content-section', main)
    before = main[head_end:first.start()] if first else main[head_end:]
    fg = re.search(r'<figure\b[^>]*class="[^"]*docs-code-type.*?</figure>', before, re.S)
    d["signature"] = text(re.search(r"<pre\b[^>]*>(.*?)</pre>", fg.group(0), re.S).group(1)).replace("\n", " ") if fg else ""
    cuts = [(mm.start(), mm.group(1)) for mm in re.finditer(r'<section\b([^>]*)>', main) if 'docs-content-section' in mm.group(1)]
    d["sections"] = []
    for n, (pos, attrs) in enumerate(cuts):
        end = cuts[n + 1][0] if n + 1 < len(cuts) else len(main)
        i = re.search(r'id="([^"]+)"', attrs)
        d["sections"].append({"id": i.group(1) if i else str(n), "blocks": blocks(main[pos:end])})
    return d


def main():
    s = fetch("/docs")
    paths = sorted(set(re.findall(r'href="(/docs/[^"#]*)"', s)))
    todo = list(paths)
    seen = set(todo)
    cats = [p for p in paths if p.count("/") == 3]
    with ThreadPoolExecutor(6) as ex:
        for p, c in zip(cats, ex.map(fetch, cats)):
            if c:
                for l in set(re.findall(r'href="(/docs/api/[^"#]*)"', c)):
                    if l not in seen:
                        seen.add(l)
                        todo.append(l)
    todo.sort()
    print("pages:", len(todo), file=sys.stderr)
    pages = {}
    with ThreadPoolExecutor(6) as ex:
        for p, c in zip(todo, ex.map(fetch, todo)):
            pages[p] = c
    ok = {p: c for p, c in pages.items() if c}
    print("fetched:", len(ok), "failed:", len(todo) - len(ok), file=sys.stderr)
    cats = [p for p in ok if p.count("/") == 3 and "/api/" in p]
    fns = [p for p in ok if p.count("/") == 4 and "/api/" in p]
    guides = [p for p in ok if "/guides/" in p]
    doc = {"source": BASE, "fetched": time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime()),
           "functions": [parse_function(p, ok[p]) for p in fns],
           "categories": [{"path": p, "text": text(re.search(r"<main\b[^>]*>(.*?)</main>", ok[p], re.S).group(1))} for p in cats],
           "guides": [{"path": p, "text": text(re.search(r"<main\b[^>]*>(.*?)</main>", ok[p], re.S).group(1))} for p in guides]}
    out = os.path.join(HERE, "kawaii-docs.json")
    json.dump(doc, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("functions:", len(doc["functions"]), "categories:", len(doc["categories"]), "guides:", len(doc["guides"]), file=sys.stderr)


if __name__ == "__main__":
    main()
