#!/usr/bin/env python3
"""Builds the blog from the Markdown notes in the repository root.

Usage: python site/build.py [output_dir]

Every `*.md` file in the root except the readme becomes a page. The title
is the first heading, the date is the day the file was first committed and
the summary is the first paragraph.
"""
import html
import re
import shutil
import subprocess
import sys
from pathlib import Path

from markdown_it import MarkdownIt
from mdit_py_plugins.anchors import anchors_plugin
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name
from pygments.util import ClassNotFound

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "_site"
SITE_TITLE = "debugactiveprocess"
SITE_TAGLINE = "Notes on reverse engineering, malware analysis and detection engineering."
REPO_URL = "https://github.com/debugactiveprocess/notes"
ALIASES = {"c++": "cpp", "batch": "bat", "yara": "text", "csv": "text"}


def render_code(code, lang, _attrs):
    lang = (lang or "").strip().lower()
    if lang == "mermaid":
        return '<pre class="mermaid">' + html.escape(code) + "</pre>"
    try:
        lexer = get_lexer_by_name(ALIASES.get(lang, lang)) if lang else None
    except ClassNotFound:
        lexer = None
    if lexer is None:
        return '<pre class="code"><code>' + html.escape(code) + "</code></pre>"
    body = highlight(code, lexer, HtmlFormatter(nowrap=True))
    return '<pre class="code hl"><code>' + body + "</code></pre>"


md = MarkdownIt("commonmark", {"html": True, "highlight": render_code})
md.enable(["table", "strikethrough"])
md.use(anchors_plugin, min_level=2, max_level=3, permalink=False)


def first_commit_date(path):
    out = subprocess.run(
        ["git", "log", "--diff-filter=A", "--format=%ad", "--date=short", "--", path.name],
        cwd=ROOT, capture_output=True, text=True,
    ).stdout.split()
    return out[-1] if out else ""


def plain(text):
    text = re.sub(r"`([^`]*)`", r"\1", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    return re.sub(r"[*_]", "", text)


def load(path):
    source = path.read_text(encoding="utf-8")
    title = ""
    match = re.search(r"(?m)^#\s+(.+?)\s*$", source)
    if match:
        title = match.group(1).strip()
        source = source[: match.start()] + source[match.end():]
    summary = ""
    in_code = False
    for block in re.split(r"\n\s*\n", source):
        block = block.strip()
        if block.count("```") % 2 == 1:
            in_code = not in_code
            continue
        if in_code or not block or block[0] in "#<|`>-*!":
            continue
        summary = " ".join(plain(block).split())
        break
    if len(summary) > 230:
        summary = summary[:230].rsplit(" ", 1)[0] + "..."
    body = md.render(source)
    body = re.sub(r'href="(?!https?:|#|mailto:)([^"#]+)\.md(#[^"]*)?"', r'href="\1.html\2"', body)
    body = body.replace("<table>", '<div class="table"><table>').replace("</table>", "</table></div>")
    words = len(re.findall(r"\w+", source))
    return {
        "slug": path.stem,
        "title": title or path.stem,
        "summary": summary,
        "date": first_commit_date(path),
        "minutes": max(1, round(words / 230)),
        "body": body,
        "mermaid": 'class="mermaid"' in body,
    }


def nice_date(iso):
    months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    try:
        year, month, day = iso.split("-")
        return f"{months[int(month) - 1]} {int(day)}, {year}"
    except ValueError:
        return iso


MERMAID = """<script type="module">
import mermaid from "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs";
const dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
mermaid.initialize({ startOnLoad: true, theme: dark ? "dark" : "neutral" });
</script>"""


def page(title, description, content, extra=""):
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(description, quote=True)}">
<meta property="og:title" content="{html.escape(title, quote=True)}">
<meta property="og:description" content="{html.escape(description, quote=True)}">
<meta property="og:type" content="article">
<meta name="color-scheme" content="light dark">
<link rel="stylesheet" href="style.css">
</head>
<body>
<header class="site">
  <a class="brand" href="index.html">{SITE_TITLE}</a>
  <nav><a href="index.html">Notes</a><a href="{REPO_URL}">GitHub</a></nav>
</header>
<main>
{content}
</main>
<footer class="site">
  <p>Written by <a href="https://github.com/debugactiveprocess">debugactiveprocess</a>. The source of every note is on <a href="{REPO_URL}">GitHub</a>.</p>
</footer>
{extra}
</body>
</html>
"""


def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    notes = [load(p) for p in sorted(ROOT.glob("*.md")) if p.stem.lower() != "readme"]
    notes.sort(key=lambda n: (n["date"], n["slug"]), reverse=True)

    for index, note in enumerate(notes):
        newer = notes[index - 1] if index > 0 else None
        older = notes[index + 1] if index + 1 < len(notes) else None
        pager = '<nav class="pager">'
        pager += f'<a class="older" href="{older["slug"]}.html"><span>Older</span>{html.escape(older["title"])}</a>' if older else "<span></span>"
        pager += f'<a class="newer" href="{newer["slug"]}.html"><span>Newer</span>{html.escape(newer["title"])}</a>' if newer else "<span></span>"
        pager += "</nav>"
        content = f"""<article class="note">
<p class="back"><a href="index.html">All notes</a></p>
<h1>{html.escape(note["title"])}</h1>
<p class="meta"><time datetime="{note["date"]}">{nice_date(note["date"])}</time> · {note["minutes"]} min read · <a href="{REPO_URL}/blob/main/{note["slug"]}.md">Source</a></p>
{note["body"]}
</article>
{pager}"""
        extra = MERMAID if note["mermaid"] else ""
        (OUT / f'{note["slug"]}.html').write_text(
            page(f'{note["title"]} · {SITE_TITLE}', note["summary"], content, extra), encoding="utf-8", newline="\n")

    items = []
    for note in notes:
        items.append(f"""<li>
<a href="{note["slug"]}.html">
<h2>{html.escape(note["title"])}</h2>
<p>{html.escape(note["summary"])}</p>
<p class="meta"><time datetime="{note["date"]}">{nice_date(note["date"])}</time> · {note["minutes"]} min read</p>
</a>
</li>""")
    content = f"""<section class="intro">
<h1>Notes</h1>
<p>{SITE_TAGLINE}</p>
</section>
<ul class="notes">
{chr(10).join(items)}
</ul>"""
    (OUT / "index.html").write_text(page(f"Notes · {SITE_TITLE}", SITE_TAGLINE, content), encoding="utf-8", newline="\n")

    css = (ROOT / "site" / "style.css").read_text(encoding="utf-8")
    light = HtmlFormatter(style="default").get_style_defs(".hl")
    dark = HtmlFormatter(style="github-dark").get_style_defs(".hl")
    css += "\n" + light + "\n@media (prefers-color-scheme: dark) {\n" + dark + "\n}\n"
    (OUT / "style.css").write_text(css, encoding="utf-8", newline="\n")
    (OUT / ".nojekyll").write_text("", encoding="utf-8")
    for folder in ("images", "samples"):
        if (ROOT / folder).is_dir():
            shutil.copytree(ROOT / folder, OUT / folder)
    print(f"built {len(notes)} notes into {OUT}")


if __name__ == "__main__":
    main()
