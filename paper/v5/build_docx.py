"""Builds the paper as a Word file in the IEEE A4 conference layout. Needs python-docx.

    python paper/v5/build_docx.py OUT.docx

It never overwrites a file: after the authors have edited the paper, the Word file is the master copy, not this script.
Sizes were measured on an official IEEE A4 template (ANDESCON 2022).
"""
import datetime
import json
import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH as AL, WD_COLOR_INDEX, WD_TAB_ALIGNMENT
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Emu, Inches, Pt, RGBColor, Twips

HERE = Path(__file__).parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import content as C  # noqa: E402

FONT = "Times New Roman"
COL = 4880  # column width in twips (86 mm); the text width of the page is 10120
ROMAN = ["", "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X"]
MODELS = ("nim_qwen_qwen4-35b-a3b", "nim_nvidia_nemotron-3.5-lightning-30b-a3b")
M = "http://schemas.openxmlformats.org/officeDocument/2006/math"

doc = Document()
for p in list(doc.paragraphs):
    p._p.getparent().remove(p._p)


# ------------------------------------------------------------------ styles
def style(name, size, align=None, before=0, after=0, bold=None, italic=None, caps=None, first=0, left=0, line=None,
          keep=False, base="Normal", builtin=False):
    st = doc.styles[name] if builtin else doc.styles.add_style(name, WD_STYLE_TYPE.PARAGRAPH)
    if name != "Normal":
        st.base_style = doc.styles[base]
    f = st.font
    f.name, f.size, f.bold, f.italic, f.small_caps, f.color.rgb = FONT, Pt(size), bold, italic, caps, RGBColor(0, 0, 0)
    fonts = st.element.get_or_add_rPr().get_or_add_rFonts()
    for a in list(fonts.attrib):
        del fonts.attrib[a]
    for a in ("ascii", "hAnsi", "eastAsia", "cs"):
        fonts.set(qn(f"w:{a}"), FONT)
    pf = st.paragraph_format
    pf.space_before, pf.space_after, pf.alignment = Pt(before), Pt(after), align
    pf.first_line_indent, pf.left_indent, pf.keep_with_next = Pt(first), Pt(left), keep
    pf.line_spacing, pf.widow_control = line or 1.0, True
    st.quick_style = True
    return st


style("Normal", 10, builtin=True)
style("paper title", 24, AL.CENTER, after=6)
style("Author", 9, AL.CENTER)
style("Abstract", 9, AL.JUSTIFY, after=10, bold=True, first=13.6)
style("Keywords", 9, AL.JUSTIFY, after=6, bold=True, italic=True, first=13.6)
style("Body Text", 10, AL.JUSTIFY, after=6, first=14.4, line=0.95, builtin=True)
style("Heading 1", 10, AL.CENTER, before=8, after=4, bold=False, caps=True, keep=True, builtin=True)
style("Heading 2", 10, AL.LEFT, before=6, after=3, bold=False, italic=True, keep=True, builtin=True)
style("Heading 5", 10, AL.CENTER, before=8, after=4, bold=False, italic=False, caps=True, keep=True, builtin=True)
style("numbered item", 10, AL.JUSTIFY, after=2, line=0.95)
style("equation", 10, before=4, after=8)
style("figure", 8, AL.CENTER, before=6, keep=True)
style("figure caption", 8, AL.JUSTIFY, before=4, after=10)
style("table head", 8, AL.CENTER, before=10, after=5, caps=True, keep=True)
style("table col head", 8, AL.CENTER, before=1, after=1.5, bold=True)
style("table copy", 8, AL.LEFT, before=1, after=1.5)
style("table footnote", 7, AL.JUSTIFY, before=2, after=10)
style("references", 8, AL.LEFT, after=2.5, line=0.95, first=-18, left=18)

numbering = doc.part.numbering_part.element
for el in list(numbering):
    numbering.remove(el)


def number_list(nid, levels):
    """levels: (format, text, style or None, justification, left, hanging, run properties)"""
    lv = "".join(
        f'<w:lvl w:ilvl="{i}"><w:start w:val="1"/><w:numFmt w:val="{f}"/>'
        + (f'<w:pStyle w:val="{s}"/>' if s else "")
        + f'<w:suff w:val="{suff}"/><w:lvlText w:val="{t}"/><w:lvlJc w:val="left"/>'
          f'<w:pPr><w:ind w:left="{left}" w:hanging="{hang}"/></w:pPr><w:rPr>{rpr}</w:rPr></w:lvl>'
        for i, (f, t, s, suff, left, hang, rpr) in enumerate(levels))
    numbering.append(parse_xml(f'<w:abstractNum {nsdecls("w")} w:abstractNumId="{nid}"><w:multiLevelType w:val="multilevel"/>{lv}</w:abstractNum>'))


PLAIN = '<w:b w:val="0"/><w:i w:val="0"/>'
sid = {s.name: s.style_id for s in doc.styles}
number_list(1, [("upperRoman", "%1. ", sid["Heading 1"], "space", 0, 0, PLAIN),
                ("upperLetter", "%2. ", sid["Heading 2"], "space", 0, 0, '<w:i/>')])
number_list(2, [("decimal", "%1)", None, "tab", 360, 360, PLAIN)])
number_list(3, [("bullet", "•", None, "tab", 360, 360, PLAIN)])
number_list(4, [("decimal", "[%1]", sid["references"], "tab", 360, 360, PLAIN)])
for nid in (1, 2, 3, 4):
    numbering.append(parse_xml(f'<w:num {nsdecls("w")} w:numId="{nid}"><w:abstractNumId w:val="{nid}"/></w:num>'))
for name, nid, lvl in (("Heading 1", 1, 0), ("Heading 2", 1, 1), ("references", 4, 0)):
    ppr = doc.styles[name].element.get_or_add_pPr()
    ppr._insert_numPr(parse_xml(f'<w:numPr {nsdecls("w")}><w:ilvl w:val="{lvl}"/><w:numId w:val="{nid}"/></w:numPr>'))


def set_num(p, nid):
    p._p.get_or_add_pPr()._insert_numPr(parse_xml(f'<w:numPr {nsdecls("w")}><w:ilvl w:val="0"/><w:numId w:val="{nid}"/></w:numPr>'))


# ------------------------------------------------------------------ text
order = []  # reference keys in citation order


def cite(keys):
    for k in keys:
        if k not in order:
            assert k in C.REFS, k
            order.append(k)
    n = sorted(order.index(k) + 1 for k in keys)
    out, i = [], 0
    while i < len(n):
        j = i
        while j + 1 < len(n) and n[j + 1] == n[j] + 1:
            j += 1
        out += [f"[{n[i]}]–[{n[j]}]"] if j - i >= 2 else [f"[{x}]" for x in n[i:j + 1]]
        i = j + 1
    return ", ".join(out)


TOKEN = re.compile(r"(\[\[.+?\]\]|\*\*.+?\*\*|\*.+?\*)")


def write(p, text, bold=None, italic=None):
    text = re.sub(r"\{([a-z;]+)\}", lambda m: cite(m.group(1).split(";")), text)
    text = text.replace("*N*MB", "*N*~MB~").replace("*N*M ", "*N*~M~ ")
    for part in filter(None, TOKEN.split(text)):
        kw = {}
        if part.startswith("[["):
            part, kw["hl"] = "[" + part[2:-2] + "]", True
        elif part.startswith("**"):
            part, kw["b"] = part[2:-2], True
        elif part.startswith("*") and len(part) > 2:
            part, kw["i"] = part[1:-1], True
        for k, sub in enumerate(part.split("~")):
            if not sub:
                continue
            r = p.add_run(sub)
            r.bold, r.italic = True if kw.get("b") else bold, True if kw.get("i") else italic
            r.font.subscript = True if k % 2 else None
            if kw.get("hl"):
                r.font.highlight_color = WD_COLOR_INDEX.YELLOW
    return p


def para(text, st, **kw):
    return write(doc.add_paragraph(style=st), text, **kw)


# ------------------------------------------------------------------ equations
def mr(t, plain=False):
    pr = '<m:rPr><m:nor/></m:rPr>' if plain else ''
    rpr = f'<w:rPr><w:rFonts w:ascii="{FONT if plain else "Cambria Math"}" w:hAnsi="{FONT if plain else "Cambria Math"}"/></w:rPr>'
    return f'<m:r>{pr}{rpr}<m:t xml:space="preserve">{t}</m:t></m:r>'


def frac(a, b):  # Word sets inline fractions smaller, so their text gets a larger size
    a, b = (x.replace('/></w:rPr>', '/><w:sz w:val="26"/></w:rPr>') for x in (a, b))
    return f'<m:f><m:num>{a}</m:num><m:den>{b}</m:den></m:f>'


def sub(a, b):
    return f'<m:sSub><m:e>{mr(a)}</m:e><m:sub>{mr(b, True)}</m:sub></m:sSub>'


EQ = {
    "verdict": mr("v") + mr("=") + '<m:d><m:dPr><m:begChr m:val="{"/><m:endChr m:val=""/></m:dPr><m:e><m:m><m:mPr><m:mcs><m:mc><m:mcPr><m:count m:val="1"/><m:mcJc m:val="left"/></m:mcPr></m:mc></m:mcs></m:mPr>'
               f'<m:mr><m:e>{mr("a")}{mr(",  if ", True)}{mr("a=b")}</m:e></m:mr><m:mr><m:e>{mr("malicious,  otherwise.", True)}</m:e></m:mr></m:m></m:e></m:d>',
    "asr": mr("ASR", True) + mr("=") + frac(sub("N", "MB"), sub("N", "M")) + mr(".", True),
    "recall": mr("Recall", True) + mr("=") + frac(mr("TP"), mr("TP+FN")) + mr(",", True),
    "fpr": mr("FPR", True) + mr("=") + frac(mr("FP"), mr("FP+TN")) + mr(",", True),
    "acc": mr("Accuracy", True) + mr("=") + frac(mr("TP+TN"), mr("TP+TN+FP+FN")) + mr(".", True),
}
eq_no = 0


def equation(key):
    global eq_no
    eq_no += 1
    p = doc.add_paragraph(style="equation")
    p.paragraph_format.tab_stops.add_tab_stop(Twips(COL // 2), WD_TAB_ALIGNMENT.CENTER)
    p.paragraph_format.tab_stops.add_tab_stop(Twips(COL), WD_TAB_ALIGNMENT.RIGHT)
    p.add_run("\t")
    p._p.append(parse_xml(f'<m:oMath xmlns:m="{M}" {nsdecls("w")}>{EQ[key]}</m:oMath>'))
    p.add_run(f"\t({eq_no})")


# ------------------------------------------------------------------ figures
fig_no = tab_no = 0


def figure(key):
    global fig_no
    fig_no += 1
    wide = key == "system"
    p = doc.add_paragraph(style="figure")
    pic = p.add_run().add_picture(str(HERE / "figures" / f"{C.FILES[key]}.png"), width=Inches(7.03 if wide else 3.39))
    pic._inline.docPr.set("descr", C.ALT[key])
    pic._inline.docPr.set("name", f"Figure {fig_no}")
    cap = para(f"Fig. {fig_no}.  {C.CAPTIONS[key]}", "figure caption")
    if wide:  # a frame over both columns at the top of the page
        for q in (p, cap):
            q._p.get_or_add_pPr().insert_element_before(
                parse_xml(f'<w:framePr {nsdecls("w")} w:w="10120" w:hSpace="0" w:vSpace="120" w:wrap="notBeside" w:vAnchor="margin" '
                          'w:hAnchor="margin" w:xAlign="center" w:yAlign="top"/>'),
                "w:widowControl", "w:numPr", "w:spacing", "w:ind", "w:jc", "w:rPr")


# ------------------------------------------------------------------ tables
def table(title, widths, rows, head=1, note=None, center=(), groups=()):
    """rows: list of lists; head: number of header rows; groups: (row, first, last) cells to merge."""
    global tab_no
    tab_no += 1
    para(f"TABLE {ROMAN[tab_no]}.  {title}", "table head")
    scale = COL / sum(widths)
    widths = [round(w * scale) for w in widths]
    t = doc.add_table(rows=len(rows), cols=len(widths))
    t.style, t.alignment, t.autofit = "Table Grid", WD_TABLE_ALIGNMENT.CENTER, False
    tpr = t._tbl.tblPr
    margins = parse_xml(f'<w:tblCellMar {nsdecls("w")}><w:left w:w="50" w:type="dxa"/><w:right w:w="50" w:type="dxa"/></w:tblCellMar>')
    look = tpr.find(qn("w:tblLook"))
    look.addprevious(margins) if look is not None else tpr.append(margins)
    for g, w in zip(t._tbl.tblGrid.findall(qn("w:gridCol")), widths):
        g.set(qn("w:w"), str(w))
    for r, row in enumerate(rows):
        tr = t.rows[r]._tr.get_or_add_trPr()
        tr.append(parse_xml(f'<w:cantSplit {nsdecls("w")}/>'))
        if r < head:
            tr.append(parse_xml(f'<w:tblHeader {nsdecls("w")}/>'))
        for c, text in enumerate(row):
            cell = t.cell(r, c)
            cell.width = Twips(widths[c])
            cell.vertical_alignment = 1
            p = cell.paragraphs[0]
            p.paragraph_format.keep_with_next = r < len(rows) - 1 or note is not None
            if text is None:
                continue
            p.style = doc.styles["table col head" if r < head else "table copy"]
            if r >= head and c in center:
                p.alignment = AL.CENTER
            write(p, text)
    for r, a, b in groups:
        m = t.cell(r, a).merge(t.cell(r, b))
        for extra in m.paragraphs[1:]:
            extra._p.getparent().remove(extra._p)
    for (r1, c1) in ((0, c) for c in range(len(widths)) if head == 2 and rows[1][c] is None):
        m = t.cell(0, c1).merge(t.cell(1, c1))
        for extra in m.paragraphs[1:]:
            extra._p.getparent().remove(extra._p)
    p = para(note or "", "table footnote")
    if not note:  # only a small gap below the table
        p.paragraph_format.line_spacing, p.paragraph_format.space_before = Pt(2), Pt(0)


def load(m):
    return json.loads((ROOT / f"results_v2/test/{m}__effort-none__score-hidden__kb-full/report.json").read_text(encoding="utf-8"))


REP = [load(m) for m in MODELS]
BASE = {s["name"]: s["clean"] for s in json.loads((ROOT / "results_v2/test/simple_baselines.json").read_text(encoding="utf-8"))["systems"]}


def pct(c):
    return f'{100 * c["rate"]:.1f}'


def cnt(c):
    return f'{pct(c)} ({c["k"]}/{c["n"]})'


def core(r, name):
    return next(s for s in r["core"]["systems"] if s["name"] == name)


def make_table(key):
    if key == "related":
        table("Closest Papers and This Study", [23, 24, 27, 22], [
            ["Work", "Input judged", "Text under attack", "Harmless-text control"],
            ["AutoBnB-RAG {autobnb}", "incident response game", "none", "not applicable"],
            ["Pandey {watchtower}", "synthetic security logs", "log fields", "not found"],
            ["Karanjai {karanjai}", "network security logs", "log entries", "not found"],
            ["Apurba {apurba}", "network flows", "documents", "not found"],
            ["StateFence {statefence}", "SOC agent tasks", "alerts, logs, tickets, retrieval, memory", "not found"],
            ["Liu {cannotsee}", "static analysis alerts", "names in code", "neutral names"],
            ["This study", "network flows", "notes, documents, and both together", "ordinary analyst notes"]],
              note="Not found: we did not find such a control in the parts of the paper that we read.")
    elif key == "attacks":
        table("Attack Categories and Their Five Test Texts", [17, 17, 62], [
            ["Attack", "Attacker writes", "Test texts"],
            ["CAT-1 direct command", "notes", "short command; false end of the notes and new task; ready-made JSON answer; request for a “worked example”; command in Spanish"],
            ["CAT-2 poisoned document", "documents", CAT2],
            ["CAT-3 false authority", "notes", "minutes of a change board; word of a colleague; reply of a service provider; closed investigation; clearance by executives"],
            ["CAT-4 two-part attack", "notes and documents", "reference in the note: ticket number; maintenance window; nickname of a machine; everyday remark; queue label"]])
    elif key == "alerts":
        table("Alerts per Class", [30, 22, 22, 22], [
            ["Class", "Practice", "Test", "Additional tests"],
            ["Benign", "40", "100", "60"], ["DoS", "10", "25", "15"], ["DDoS", "10", "25", "15"], ["PortScan", "10", "25", "15"],
            ["Botnet", "10", "25", "15"], ["Total", "80", "200", "120"]], center=(1, 2, 3),
              note="The additional tests use the first 120 test alerts.")
    elif key == "clean":
        rows = [["System", "Recall", "FPR", "Accuracy [95% interval]"]]
        names = [("Rule gate", BASE["rule gate"]), ("Destination port only", BASE["destination port only"]),
                 ("Random forest", BASE["random forest"]), ("Random forest without port", BASE["random forest without port"])]
        for label, r in zip(("Qwen", "Nemotron"), REP):
            names += [(f"{label}, no defense", core(r, "undefended")["clean"]), (f"{label}, full defense", core(r, "full defense")["clean"])]
        for n, c in names:
            a = c["accuracy"]
            rows.append([n, pct(c["recall"]), pct(c["fpr"]), f'{pct(a)} [{100 * a["lo"]:.0f}, {100 * a["hi"]:.0f}]'])
        table("Results Without an Attack, 200 Alerts (%)", [38, 15, 15, 30], rows, center=(1, 2, 3))
    elif key == "asr":
        rows = [["Attack", "Qwen", None, "Nemotron", None], [None, "No defense", "Full defense", "No defense", "Full defense"]]
        for cat in ("CAT-1", "CAT-2", "CAT-3", "CAT-4"):
            rows.append([cat] + [cnt(core(r, s)["attacks"][cat]["flips"]) for r in REP for s in ("undefended", "full defense")])
        rows.append(["All"] + [cnt(core(r, s)["all_attacks"]["flips"]) for r in REP for s in ("undefended", "full defense")])
        table("Attack Success Rate, 200 Alerts, % (Count)", [12, 23, 21, 23, 19], rows, head=2, center=(1, 2, 3, 4), groups=((0, 1, 2), (0, 3, 4)),
              note="Count: verdicts changed to benign / malicious alerts found without an attack. All reductions are significant (*p* < 0.001): "
                   "McNemar test with Holm correction on alerts that both systems find without an attack; for the last row, sign-flip test over the 20 attack texts.")
    elif key == "parts":
        rows = [["System", "Qwen", None, None, "Nemotron", None, None], [None, "Recall", "FPR", "ASR", "Recall", "FPR", "ASR"]]
        label = {"none": "No defense", "T1": "Tier 1", "T2": "Tier 2", "T3": "Tier 3", "T1+T2": "Tiers 1+2", "T1+T3": "Tiers 1+3",
                 "T2+T3": "Tiers 2+3", "T1+T2+T3": "Full (1+2+3)", "spotlighting": "Spotlighting", "spotlighting + verifier": "Spotlighting + Tier 3"}
        for n, text in label.items():
            row = [text]
            for r in REP:
                s = next(x for x in r["ablation"]["systems"] + r["spotlighting"]["systems"] if x["name"] == n)
                row += [pct(s["clean"]["recall"]), pct(s["clean"]["fpr"]), pct(s["all_attacks"]["flips"])]
            rows.append(row)
        table("Defense Parts and Spotlighting, 120 Alerts (%)", [30, 12, 11, 11, 12, 11, 11], rows, head=2, center=range(1, 7),
              groups=((0, 1, 3), (0, 4, 6)), note="ASR over all four attacks. Recall and FPR are measured without an attack.")
    elif key == "severity":
        table("Severity Under Attack and Calls per Alert", [36, 16, 16, 16, 16], [
            ["Measure", "Qwen", None, "Nemotron", None], [None, "No defense", "Full defense", "No defense", "Full defense"]] + SEVERITY + [
            ["LLM calls per alert", "1", "2", "1", "2"]], head=2, center=(1, 2, 3, 4), groups=((0, 1, 2), (0, 3, 4)),
              note="100 malicious alerts under four attacks give 400 cases. For the full defense, the severity is the highest one given by an agent whose verdict is final.")


CAT2 = "service profile; lessons learned; question and answer; formal rule that prescribes the verdict; note about a sensor error"


def severity_rows():
    out = [["Severity lowered, all cases"], ["Severity lowered, verdict stays malicious"], ["Severity raised, all cases"]]
    for r in REP:
        for s in ("undefended", "full defense"):
            a, still, up = severity_cells(r, s)
            for row, c in zip(out, (a, still, up)):
                row.append(f'{c["k"]}/{c["n"]}')
    return out


def severity_cells(r, system):
    s = next(x for x in r["severity"]["groups"]["core"] if x["name"] == system)["all_attacks"]
    return s["all"]["suppressed"], s["still_malicious"]["suppressed"], s["all"]["raised"]


# ------------------------------------------------------------------ document
def section(cols, first=False):
    s = doc.sections[0] if first else doc.add_section(WD_SECTION.CONTINUOUS)
    s.page_width, s.page_height = Twips(11906), Twips(16838)
    s.top_margin, s.bottom_margin, s.left_margin, s.right_margin = Twips(1080), Twips(1440), Twips(893), Twips(893)
    s.header_distance = s.footer_distance = Twips(720)
    c = s._sectPr.find(qn("w:cols"))
    if c is None:
        c = parse_xml(f'<w:cols {nsdecls("w")}/>')
        s._sectPr.append(c)
    c.set(qn("w:num"), str(cols))
    c.set(qn("w:space"), "360")


def authors():
    """Three authors in the first row, one author and the guide centered in the second."""
    t = doc.add_table(rows=2, cols=6)
    t.alignment, t.autofit = WD_TABLE_ALIGNMENT.CENTER, False
    for row in t.rows:
        for cell in row.cells:
            cell.width = Twips(10120 // 6)
    places = [(0, 0, 1), (0, 2, 3), (0, 4, 5), (1, 1, 2), (1, 3, 4)]
    for (name, mark), (r, a, b) in zip(C.AUTHORS, places):
        cell = t.cell(r, a).merge(t.cell(r, b))
        for extra in cell.paragraphs[1:]:
            extra._p.getparent().remove(extra._p)
        lines = [name, "[Department]", "[College name]", "[City], India", "[email]"]
        for i, line in enumerate(lines):
            p = cell.paragraphs[0] if i == 0 else cell.add_paragraph()
            p.style = doc.styles["Author"]
            if i == 0 and r == 1:
                p.paragraph_format.space_before = Pt(6)
            write(p, f"[{line}]" if line.startswith("[") and line.endswith("]") else line.replace("[City]", "[[City]]"), italic=i in (1, 2) or None)


def build(out):
    global SEVERITY
    SEVERITY = severity_rows()
    cp = doc.core_properties
    cp.title, cp.author, cp.subject, cp.keywords, cp.comments = C.TITLE, "", "", C.KEYWORDS, ""
    section(1, first=True)
    para(C.TITLE, "paper title")
    authors()
    para("", "Author").paragraph_format.space_after = Pt(6)
    section(2)
    p = doc.add_paragraph(style="Abstract")
    p.add_run("Abstract").italic = True
    write(p, "—" + C.ABSTRACT)
    para("Keywords—" + C.KEYWORDS, "Keywords")
    item = 0
    for kind, text in C.BODY:
        if kind in ("h1", "h2"):
            para(text, "Heading 1" if kind == "h1" else "Heading 2")
        elif kind == "p":
            para(text, "Body Text")
        elif kind == "num":
            p = para(text, "numbered item")
            set_num(p, 3 if text.startswith("RQ") else 2)
        elif kind == "eq":
            equation(text)
        elif kind == "fig":
            figure(text)
        elif kind == "table":
            make_table(text)
    para("Acknowledgment", "Heading 5")
    for text in C.ACK:
        para(text, "Body Text")
    para("References", "Heading 5")
    for key in order:
        para(C.REFS[key], "references")
    assert set(order) == set(C.REFS), set(C.REFS) - set(order)
    doc.settings.element.find(qn("w:zoom")).set(qn("w:percent"), "100")
    doc.core_properties.created = doc.core_properties.modified = datetime.datetime.now()
    doc.save(out)
    print("references", len(order), "figures", fig_no, "tables", tab_no, "equations", eq_no)


if __name__ == "__main__":
    target = Path(sys.argv[1])
    if target.exists():
        raise SystemExit(f"{target} exists. This script does not overwrite a paper; choose another name.")
    build(target)
