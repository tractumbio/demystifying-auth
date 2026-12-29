"""Build course.html, a single offline page, from the lessons and examples.

Needs: pip install markdown pygments
"""
import re
from pathlib import Path

import markdown
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import PythonLexer

ROOT = Path(__file__).resolve().parent
LESSONS = sorted((ROOT / "lessons").glob("*.md"))
FORMATTER = HtmlFormatter(style="default", cssclass="code")

CSS = """
:root{color-scheme:light}
*{box-sizing:border-box}
body{margin:0;font:17px/1.6 system-ui,sans-serif;color:#33414C;background:#F9FBF8}
main,nav,header{max-width:820px;margin:auto;padding:0 20px}
header{padding-top:48px}
h1{font-size:2.1rem;text-wrap:balance;line-height:1.2;margin:0 0 12px}
h2{font-size:1.6rem;margin:64px 0 16px;padding-top:20px;border-top:2px solid #2463A7}
h3{font-size:1.2rem;margin:36px 0 8px}
a{color:#2463A7}
nav ul{display:flex;flex-wrap:wrap;gap:8px 24px;padding:0;list-style:none}
.table{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.94rem}
th,td{text-align:left;vertical-align:top;padding:8px 12px;border-bottom:1px solid #DFE6EC}
th{background:#EEF3F8}
code{font:.9em ui-monospace,Menlo,Consolas,monospace;background:#EEF3F8;padding:1px 4px;border-radius:3px}
pre{overflow-x:auto;background:#F4F8FC;border:1px solid #DFE6EC;border-radius:6px;padding:14px;font-size:.86rem;line-height:1.5}
pre code{background:none;padding:0;font-size:1em}
summary{cursor:pointer;font-weight:600;color:#2463A7}
details{margin:12px 0}
@media print{h2{break-before:page}pre{white-space:pre-wrap}nav{display:none}}
"""


def to_html(text):
    html = markdown.markdown(text, extensions=["tables", "fenced_code", "md_in_html", "sane_lists"])
    return html.replace("<table>", '<div class="table"><table>').replace("</table>", "</table></div>")


def lesson(path):
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"^Next: .*\n?", "", text, flags=re.M)
    text = text.replace("<details>", '<details markdown="1">')
    text = re.sub(r"^(#+ )", r"#\1", text, flags=re.M)  # one level down, under the page title
    title = re.search(r"^## (.+)$", text, flags=re.M).group(1)
    html = to_html(text).replace("<h2>", f'<h2 id="{path.stem}">', 1)

    def embed(match):
        name = match.group(1)
        code = highlight((ROOT / "examples" / name).read_text(encoding="utf-8"), PythonLexer(), FORMATTER)
        return f"</p><details open><summary>Code: {name}</summary>{code}</details><p>"

    html = re.sub(r'<strong>Code:</strong> <a href="\.\./examples/([^"]+)">.*?</a>', embed, html)
    return path.stem, title, html.replace("<p></p>", "")


def build():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    title = readme.splitlines()[0].lstrip("# ")
    intro = readme.split("\n", 1)[1].split("## Read it")[0]
    safety = readme.split("## Safety", 1)[1]
    lessons = [lesson(path) for path in LESSONS]
    links = "".join(f'<li><a href="#{key}">{name}</a></li>' for key, name, _ in lessons)
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{title}</title><style>{CSS}{FORMATTER.get_style_defs('.code')}</style></head><body>"
        f"<header><h1>{title}</h1>{to_html(intro)}</header><nav><ul>{links}</ul></nav><main>"
        f"<h3>Safety</h3>{to_html(safety)}{''.join(html for *_, html in lessons)}</main></body></html>\n"
    )


if __name__ == "__main__":
    (ROOT / "course.html").write_text(build(), encoding="utf-8")
    print("Wrote course.html")
