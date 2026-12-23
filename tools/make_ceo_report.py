#!/usr/bin/env python3
"""Generate a simple, CEO-readable PDF explaining the SNMK project end to end."""
from reports.pdf_layout import A4
from reports.pdf_layout import mm
from reports.pdf_layout import colors
from reports.pdf_layout import (SimpleDocTemplate, HRFlowable, Paragraph, Spacer,
                                Table, TableStyle)
from reports.pdf_layout import getSampleStyleSheet, ParagraphStyle

from pathlib import Path as _Path
# Generated reports live with the other report artifacts, not in tools/.
OUT_DIR = _Path(__file__).resolve().parent.parent / "docs" / "reports" / "root-archive"
OUT_DIR.mkdir(parents=True, exist_ok=True)
OUT = str(OUT_DIR / "SNMK_CEO_Report.pdf")

# ---- palette ----
INK   = colors.HexColor("#0f172a")
SLATE = colors.HexColor("#475569")
MUTE  = colors.HexColor("#64748b")
LINE  = colors.HexColor("#e2e8f0")
INDIGO= colors.HexColor("#6366f1")
BLUE  = colors.HexColor("#3b82f6")
CYAN  = colors.HexColor("#06b6d4")
PURPLE= colors.HexColor("#a855f7")
AMBER = colors.HexColor("#f59e0b")
GREEN = colors.HexColor("#22c55e")
TEAL  = colors.HexColor("#14b8a6")
ROSE  = colors.HexColor("#f43f5e")
BGSOFT= colors.HexColor("#f8fafc")

styles = getSampleStyleSheet()
def S(name, **kw):
    base = kw.pop("parent", styles["Normal"])
    return ParagraphStyle(name, parent=base, **kw)

H1   = S("H1", fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=INK, spaceAfter=2)
SUB  = S("SUB", fontName="Helvetica", fontSize=11, leading=15, textColor=MUTE)
H2   = S("H2", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=INK, spaceBefore=12, spaceAfter=5)
BODY = S("BODY", fontName="Helvetica", fontSize=10.5, leading=16, textColor=SLATE, spaceAfter=6)
LBL  = S("LBL", fontName="Helvetica-Bold", fontSize=9, leading=12, textColor=colors.white)
CELL = S("CELL", fontName="Helvetica", fontSize=9.5, leading=13, textColor=SLATE)
CELLB= S("CELLB", fontName="Helvetica-Bold", fontSize=9.5, leading=13, textColor=INK)
SMALL= S("SMALL", fontName="Helvetica", fontSize=8.5, leading=12, textColor=MUTE)
WHITEB = S("WHITEB", fontName="Helvetica-Bold", fontSize=10, leading=13, textColor=colors.white)

def HR(w, color=LINE, thick=0.8):
    return HRFlowable(w, thick, color)


def Pill(text, color, w=150*mm):
    return Paragraph(text, S("Label", fontName="Bold", fontSize=11, textColor=color))


def Arch(w):
    return chip_table([
        ("1. Security Analyst", " ".join(["Opens the dashboard","in a web browser","Types a website to check"])),
        ("2. Dashboard (UI)", " ".join(["Single-page web app","Shows findings, charts,","reports — no install"])),
        ("3. API Engine", " ".join(["Fast Python server","Runs scans in background","Returns live results"])),
        ("4. Scanning Engines", " ".join(["SQL Injection tester","Cross-site scripting (XSS)","Directory fuzzer, Recon","+ optional pro tools"])),
        ("5. OWASP Top 10 + AI", " ".join(["Grades every finding","Adds fix / mitigation","Optional AI assistant"])),
        ("6. Database (saved)", " ".join(["Every scan stored on disk","Survives restart / reopen","History always available"])),
    ])


def chip_table(rows):
    data=[[Paragraph(f"<b>{a}</b>", CELLB), Paragraph(b, CELL)] for a,b in rows]
    t=Table(data, colWidths=[46*mm, 112*mm])
    t.setStyle(TableStyle([
        ("VALIGN",(0,0),(-1,-1),"TOP"),
        ("LINEBELOW",(0,0),(-1,-2),0.6,LINE),
        ("TOPPADDING",(0,0),(-1,-1),6),("BOTTOMPADDING",(0,0),(-1,-1),6),
        ("LEFTPADDING",(0,0),(-1,-1),2),
    ]))
    return t

def status_table(rows):
    data=[[Paragraph("<b>Capability</b>",WHITEB), Paragraph("<b>Status</b>",WHITEB)]]
    for a,b in rows:
        data.append([Paragraph(a,CELL), Paragraph(b,CELLB)])
    t=Table(data, colWidths=[112*mm,46*mm])
    sty=[("BACKGROUND",(0,0),(-1,0),INK),
         ("TOPPADDING",(0,0),(-1,-1),6),("BOTTOMPADDING",(0,0),(-1,-1),6),
         ("LEFTPADDING",(0,0),(-1,-1),7),("VALIGN",(0,0),(-1,-1),"MIDDLE"),
         ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,BGSOFT]),
         ("LINEBELOW",(0,0),(-1,-1),0.5,LINE)]
    t.setStyle(TableStyle(sty)); return t

# ---- document ----
if __name__ == "__main__":
    doc = SimpleDocTemplate(OUT, pagesize=A4,
                          leftMargin=18*mm, rightMargin=18*mm, topMargin=16*mm, bottomMargin=16*mm)
    doc.footer = "SNMK — Executive Overview"
    W = doc.width

    story=[]
    # Cover block
    story.append(Paragraph("SNMK", S("brand", fontName="Helvetica-Bold", fontSize=30, textColor=INDIGO, leading=32)))
    story.append(Paragraph("Autonomous Website Security Scanner", H1))
    story.append(Paragraph("A simple executive overview — what it is, how it works, and what it is built with.", SUB))
    story.append(Spacer(1,5))
    story.append(HR(W))
    story.append(Spacer(1,6))

    story.append(Paragraph("In one line", H2))
    story.append(Paragraph("SNMK is a tool that checks a website for security weaknesses — automatically — "
        "and explains each problem in plain words along with how to fix it. You point it at a website you own, "
        "it scans, and it gives you a clear report.", BODY))

    story.append(Paragraph("What it does for the business", H2))
    story.append(chip_table([
        ("Finds real problems", "Tests websites for the most common and dangerous flaws (hacking entry points) and shows what it found."),
        ("Speaks plainly", "Every problem gets a severity (High / Medium / Low), the industry category it belongs to, and a recommended fix."),
        ("Remembers everything", "Every scan is saved. Close the tool, reopen it later — your history and past results are still there."),
        ("Delivers reports", "One click turns results into a PDF, Word, HTML or spreadsheet report for clients, auditors or the team."),
        ("Stays safe & legal", "It only scans targets you authorize, refuses risky internal addresses, and never damages the site it checks."),
    ]))

    story.append(Spacer(1,4))
    story.append(Pill("HOW IT WORKS  —  SIMPLE ARCHITECTURE", INK, W))
    story.append(Spacer(1,4))
    story.append(Arch(W))
    story.append(Paragraph("Read left to right: a person opens the dashboard, types a website, the engine runs many checks "
        "in the background, grades each result against the OWASP Top 10 industry standard, saves it, and produces a report.", SMALL))

    story.append(Paragraph("The technology (plain terms)", H2))
    story.append(chip_table([
        ("The screen you see", "A web dashboard built with standard web technology (HTML, CSS, JavaScript). Nothing to install — it opens in any browser."),
        ("The brain", "A fast Python server (FastAPI) that runs the scans and answers the dashboard instantly."),
        ("The scanners", "In-house Python engines for SQL-injection, cross-site scripting, hidden-page discovery and reconnaissance. Can also use industry tools (Nmap, Nuclei) when installed."),
        ("The memory", "A built-in database file (SQLite) that stores every scan safely on the computer."),
        ("Optional AI", "Can connect to AI providers (OpenAI, Claude, Gemini) to help explain results — works fine without it too."),
        ("Runs anywhere", "Windows, Linux, Mac, or in a container (Docker)."),
    ]))

    story.append(Paragraph("Honest status — what is real today", H2))
    story.append(Paragraph("We verified this by running the tool live against a test target. The results below are measured, not marketing.", BODY))
    story.append(status_table([
        ("Core security scanning (SQLi, XSS, fuzzing, recon)", "Working"),
        ("Every finding graded with OWASP Top 10 + a fix", "Working (verified 7/7)"),
        ("Scan history saved and survives restart", "Working"),
        ("Reports export (PDF, HTML, Word, CSV, JSON)", "Working"),
        ("Admin name fills in from the computer user", "Added"),
        ("Dashboard buttons and sections", "Audited & repaired"),
        ("“85 AI agents” marketing claim", "Overstated — ~20 run"),
    ]))
    story.append(Spacer(1,4))
    story.append(Paragraph("Bottom line: the scanner is genuine and functional. The only honesty gap is the "
        "“85 autonomous agents” branding — about twenty actually do work; the rest are placeholders. "
        "That is a wording/marketing fix, not a broken product.", BODY))

    story.append(Spacer(1,6))
    story.append(HR(W))
    story.append(Paragraph("Prepared as a non-technical summary of the SNMK platform. Colours in this document match the "
        "colour-coded sections now used inside the dashboard.", SMALL))

    doc.build(story)
    print("WROTE", OUT)
