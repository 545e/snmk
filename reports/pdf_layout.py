"""Shared report layout. Only fixed templates generate Typst code."""
import html
import re
from pathlib import Path
from types import SimpleNamespace

import typst

mm = 72 / 25.4
A4 = (210 * mm, 297 * mm)
letter = (612, 792)


def _color(value):
    return value if re.fullmatch(r"#[a-fA-F0-9]{6}", str(value)) else "#172033"


colors = SimpleNamespace(HexColor=_color, grey="#808080", white="#ffffff", whitesmoke="#f5f5f5")


def _literal(value):
    # Quoted strings never interpolate markup, file paths, or functions.
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "\\n") + '"'


class ParagraphStyle(SimpleNamespace):
    def __init__(self, name, parent=None, **kwargs):
        values = dict(fontSize=10, fontName="", textColor="#172033", alignment=0,
                      spaceBefore=0, spaceAfter=4)
        if parent:
            values.update(vars(parent))
        values.update(kwargs, name=name)
        super().__init__(**values)


def getSampleStyleSheet():
    return {name: ParagraphStyle(name, fontSize=size, fontName="Bold" if size > 10 else "")
            for name, size in (("Title", 20), ("Heading1", 16), ("Heading2", 13),
                               ("Heading3", 11), ("Normal", 10), ("Code", 9))}


class Paragraph:
    def __init__(self, text, style=None):
        self.text = str(text)
        self.style = style or ParagraphStyle("Normal")

    def render(self):
        s = self.style
        raw = re.sub(r"<br\s*/?>", "\n", self.text, flags=re.I)
        raw = html.unescape(re.sub(r"</?(?:b|i|strong|font|u|para|a)(?:\s[^>]*)?>", "", raw, flags=re.I))
        weight = "bold" if "Bold" in s.fontName or self.text.startswith("<b>") else "regular"
        align = {1: "center", 2: "right"}.get(s.alignment, "left")
        level = {"H1": 1, "H2": 2, "Heading1": 1, "Heading2": 2}.get(s.name)
        content = f'#text(size:{float(s.fontSize)}pt,weight:"{weight}",fill:rgb("{_color(s.textColor)}"),{_literal(raw)})'
        if level:
            content = f"#heading(level:{level})[{content}]"
        return f"#block(above:{float(s.spaceBefore)}pt,below:{float(s.spaceAfter)}pt)[#align({align})[{content}]]"


class Spacer:
    def __init__(self, width, height):
        self.height = float(height)

    def render(self):
        return f"#v({self.height}pt)"


class HRFlowable:
    def __init__(self, width="100%", thickness=1, color="#64748b", **kwargs):
        self.stroke = f'{float(thickness)}pt + rgb("{_color(color)}")'

    def render(self):
        return f"#line(length:100%,stroke:{self.stroke})"


class PageBreak:
    def render(self):
        return "#pagebreak(weak:true)"


class TableOfContents:
    def render(self):
        return "#outline(title:none,depth:2)"


class KeepTogether:
    def __init__(self, parts):
        self.parts = parts

    def render(self):
        return "#block(breakable:false)[" + "\n".join(_render(p) for p in self.parts) + "]"


def _render(item):
    if isinstance(item, (list, tuple)):
        return "\n".join(_render(i) for i in item)
    return item.render() if hasattr(item, "render") else "#" + _literal(item)


class TableStyle(list):
    def add(self, *rule):
        self.append(rule)


class Table:
    def __init__(self, data, colWidths=None, repeatRows=0, style=None, **kwargs):
        self.rows = data
        self.widths = colWidths
        self.repeat = repeatRows
        self.rules = style or []

    def setStyle(self, style):
        self.rules = style

    def render(self):
        if not self.rows:
            return ""
        n = len(self.rows[0])
        widths = ",".join(f"{float(w or 1)}fr" for w in (self.widths or [1] * n))
        parts = [f"#table(columns:({widths},),stroke:0.3pt + rgb(\"#cbd5e1\"),inset:4pt,"]
        for y, row in enumerate(self.rows):
            if self.repeat and y == 0:
                parts.append("table.header(")
            for x, item in enumerate(row):
                bg, fg = ("#f1f5f9" if y % 2 else "#ffffff"), "#172033"
                for key, (x0, y0), (x1, y1), *args in self.rules:
                    if not (x0 % n <= x <= x1 % n and y0 % len(self.rows) <= y <= y1 % len(self.rows)):
                        continue
                    if key == "BACKGROUND":
                        bg = _color(args[0])
                    elif key == "ROWBACKGROUNDS":
                        bg = _color(args[0][(y-y0) % len(args[0])])
                    elif key == "TEXTCOLOR":
                        fg = _color(args[0])
                parts.append(f'table.cell(fill:rgb("{bg}"))[#text(fill:rgb("{fg}"))[{_render(item)}]],')
            if y + 1 == self.repeat:
                parts.append("),")
        return "\n".join(parts) + "\n)"


class SimpleDocTemplate:
    def __init__(self, target, pagesize=letter, **kwargs):
        self.target = target
        self.pagesize = pagesize
        self.title = kwargs.get("title", "SNMK")
        self.author = kwargs.get("author", "SNMK")
        self.width = pagesize[0] - kwargs.get("leftMargin", 36) - kwargs.get("rightMargin", 36)
        self.footer = "SNMK   /   CONFIDENTIAL     -     Authorized assessment"

    def build(self, story):
        w, h = self.pagesize
        source = [
            f"#set document(title:{_literal(self.title)},author:{_literal(self.author)})",
            f"#set page(width:{w}pt,height:{h}pt,margin:36pt,"
            f"footer:[#text(size:8pt)[#{_literal(self.footer)} #h(1fr) Page #context counter(page).display() of #context counter(page).final().first()]])",
            "#set text(size:9pt,lang:\"en\",ligatures:false,hyphenate:false)",
            "#set par(justify:false)",
        ]
        source.extend(_render(element) for element in story)
        output = typst.compile("\n\n".join(source).encode(), ignore_system_fonts=True)
        if hasattr(self.target, "write"):
            self.target.write(output)
        else:
            Path(self.target).write_bytes(output)
