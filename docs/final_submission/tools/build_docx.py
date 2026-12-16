"""Build the four graduation-submission DOCX files from the Markdown sources in docs/.

    python build_docx.py            # needs python-docx; diagrams rendered first with render_mermaid.py

Format (owner brief, part 6): A4, margins left 3 cm / right 2 cm / top 2 cm / bottom 2 cm, Times New Roman 13 pt, line
spacing 1.3, justified; Word styles Title / Subtitle / Heading 1-3 / Normal / Caption; cover page without a page number;
header with the short title, footer with an automatic page number; TOC, list of figures and list of tables as Word fields
(updated by Word: open the file and press F9, or run update_fields.ps1). Mermaid blocks become the PNG rendered from the
same source (figures/mmd_<sha256-16>.png); a missing image fails the build instead of leaking raw Mermaid source.
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[3]
DOCS = ROOT / "docs"
OUT = DOCS / "final_submission"
FIG = OUT / "figures"
FONT = "Times New Roman"
MONO = "Consolas"
TEXT_W_CM = 21.0 - 3.0 - 2.0
MAX_IMG_H_CM = 19.5

ABBREVIATIONS = [
    ("AI", "Artificial Intelligence — trí tuệ nhân tạo"),
    ("API", "Application Programming Interface — giao diện lập trình ứng dụng"),
    ("AR", "Active Response — phản ứng chủ động của Wazuh"),
    ("BM25", "Best Matching 25 — hàm xếp hạng truy xuất từ vựng"),
    ("CA", "Certificate Authority — tổ chức cấp chứng chỉ"),
    ("DLQ", "Dead-Letter Queue — hàng đợi chết"),
    ("ECE", "Expected Calibration Error — sai số hiệu chuẩn kỳ vọng"),
    ("EDR", "Endpoint Detection and Response — phát hiện và phản ứng tại điểm cuối"),
    ("ERD", "Entity-Relationship Diagram — sơ đồ quan hệ thực thể"),
    ("HMAC", "Hash-based Message Authentication Code — mã xác thực thông điệp dựa trên băm"),
    ("IAM", "Identity and Access Management — quản lý định danh và truy cập"),
    ("L1 / L2", "chuyên viên SOC cấp 1 / cấp 2"),
    ("LLM", "Large Language Model — mô hình ngôn ngữ lớn"),
    ("MITRE ATT&CK", "khung tri thức chiến thuật và kỹ thuật tấn công của MITRE"),
    ("MRR", "Mean Reciprocal Rank — hạng nghịch đảo trung bình"),
    ("MTTA / MTTI", "thời gian trung bình tới khi nhận xử lý / tới khi điều tra xong"),
    ("NDCG", "Normalized Discounted Cumulative Gain"),
    ("OSG / SKG", "Operational Security Graph / Security Knowledge Graph"),
    ("RAG", "Retrieval-Augmented Generation — sinh có tăng cường truy xuất"),
    ("RBAC", "Role-Based Access Control — kiểm soát truy cập theo vai trò"),
    ("SIEM", "Security Information and Event Management"),
    ("SOAR", "Security Orchestration, Automation and Response"),
    ("SOC", "Security Operations Center — trung tâm điều hành an ninh"),
    ("SoD", "Separation of Duties — tách bạch nhiệm vụ"),
    ("TLS", "Transport Layer Security"),
    ("TTL", "Time To Live — thời hạn hiệu lực"),
]

DOCS_TO_BUILD = [
    dict(src="FINAL_GRADUATION_REPORT.md", out="Bao_Cao_Tong_Quan_He_Thong_SOC_AIsoar_HybridRAG.docx",
         kind="BÁO CÁO TỔNG KẾT HỆ THỐNG", header="SOC-AIsoar-HybridRAG — Báo cáo tổng kết hệ thống",
         chapter_breaks=True, lists=True, abbreviations=True),
    dict(src="DEFENSE_DEMO_SCRIPT.md", out="Kich_Ban_Bao_Ve_Do_An.docx",
         kind="KỊCH BẢN THUYẾT TRÌNH VÀ DEMO BẢO VỆ ĐỒ ÁN", header="SOC-AIsoar-HybridRAG — Kịch bản bảo vệ",
         chapter_breaks=True, lists=False, abbreviations=False),
    dict(src="DEFENSE_QA.md", out="Bo_Cau_Hoi_Phan_Bien_Va_Tra_Loi.docx",
         kind="BỘ CÂU HỎI PHẢN BIỆN VÀ TRẢ LỜI", header="SOC-AIsoar-HybridRAG — Câu hỏi phản biện",
         chapter_breaks=False, lists=False, abbreviations=False),
    dict(src="DEPLOYMENT_RUNBOOK.md", out="Huong_Dan_Cai_Dat_Va_Van_Hanh.docx",
         kind="HƯỚNG DẪN CÀI ĐẶT, TRIỂN KHAI VÀ VẬN HÀNH", header="SOC-AIsoar-HybridRAG — Hướng dẫn cài đặt và vận hành",
         chapter_breaks=False, lists="tables", abbreviations=False),
]


# ── low-level helpers ────────────────────────────────────────────────────────────────────────────────────────────────
def set_font(run_or_style, name=FONT, size=None, bold=None, italic=None, color=None):
    f = run_or_style.font
    f.name = name
    rpr = run_or_style.element.get_or_add_rPr() if hasattr(run_or_style, "element") else None
    if rpr is not None:
        rfonts = rpr.find(qn("w:rFonts"))
        if rfonts is None:
            rfonts = OxmlElement("w:rFonts")
            rpr.insert(0, rfonts)
        for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            rfonts.attrib.pop(qn(attr), None)  # a theme font would override the explicit font
        for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            rfonts.set(qn(attr), name)
    if size is not None:
        f.size = Pt(size)
    if bold is not None:
        f.bold = bold
    if italic is not None:
        f.italic = italic
    if color is not None:
        f.color.rgb = RGBColor(*color)


def add_field(paragraph, instr: str, placeholder: str = ""):
    """Insert a Word field (TOC, PAGE, …); Word computes it when fields are updated."""
    def el(tag, **attrs):
        e = OxmlElement(tag)
        for k, v in attrs.items():
            e.set(qn(k), v)
        return e
    r1 = paragraph.add_run()
    r1._r.append(el("w:fldChar", **{"w:fldCharType": "begin", "w:dirty": "true"}))
    r2 = paragraph.add_run()
    it = el("w:instrText", **{"xml:space": "preserve"})
    it.text = f" {instr} "
    r2._r.append(it)
    r3 = paragraph.add_run()
    r3._r.append(el("w:fldChar", **{"w:fldCharType": "separate"}))
    r4 = paragraph.add_run(placeholder)
    r5 = paragraph.add_run()
    r5._r.append(el("w:fldChar", **{"w:fldCharType": "end"}))
    return r4


def shade(cell_or_par, hex_fill: str):
    tcpr = cell_or_par._tc.get_or_add_tcPr() if hasattr(cell_or_par, "_tc") else cell_or_par._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tcpr.append(shd)


def keep_with_next(p, on=True):
    p.paragraph_format.keep_with_next = on


# ── styles and page setup ────────────────────────────────────────────────────────────────────────────────────────────
def setup(doc: Document, header_text: str):
    sec = doc.sections[0]
    sec.orientation = WD_ORIENT.PORTRAIT
    sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
    sec.left_margin, sec.right_margin = Cm(3.0), Cm(2.0)
    sec.top_margin, sec.bottom_margin = Cm(2.0), Cm(2.0)
    sec.header_distance, sec.footer_distance = Cm(1.0), Cm(1.0)
    sec.different_first_page_header_footer = True  # cover page: no header, no page number

    st = doc.styles
    # document defaults (also used by empty runs, TOC tab leaders and theme-font fallbacks): Times New Roman
    rpr_default = st.element.find(qn("w:docDefaults")).find(qn("w:rPrDefault")).find(qn("w:rPr"))
    rf = rpr_default.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts")
        rpr_default.insert(0, rf)
    for attr in list(rf.attrib):
        del rf.attrib[attr]
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rf.set(qn(attr), FONT)
    for s in st:
        try:
            if s.type == 1 and s.name.startswith(("TOC", "Table of Figures", "Header", "Footer", "Title", "Subtitle")):
                set_font(s)
        except (AttributeError, ValueError):
            pass
    normal = st["Normal"]
    set_font(normal, size=13)
    pf = normal.paragraph_format
    pf.line_spacing_rule = WD_LINE_SPACING.MULTIPLE
    pf.line_spacing = 1.3
    pf.space_after = Pt(6)
    pf.space_before = Pt(0)
    pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    pf.widow_control = True

    for name, size, bold, italic, before, after in (("Heading 1", 16, True, False, 12, 10),
                                                    ("Heading 2", 14, True, False, 10, 6),
                                                    ("Heading 3", 13, True, True, 8, 4)):
        s = st[name]
        set_font(s, size=size, bold=bold, italic=italic, color=(0x1F, 0x3A, 0x5F))
        s.paragraph_format.space_before = Pt(before)
        s.paragraph_format.space_after = Pt(after)
        s.paragraph_format.keep_with_next = True
        s.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
        s.paragraph_format.line_spacing = 1.15
    for name, size, bold in (("Title", 22, True), ("Subtitle", 15, False)):
        s = st[name]
        set_font(s, size=size, bold=bold, color=(0x1F, 0x3A, 0x5F))
        s.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
        s.paragraph_format.space_after = Pt(8)
    cap = st["Caption"]
    set_font(cap, size=11.5, bold=False, italic=True, color=(0x33, 0x33, 0x33))
    cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_after = Pt(10)
    for name in ("Figure Caption", "Table Caption"):
        s = st.add_style(name, 1)
        s.base_style = cap
        s.quick_style = True
    st["Table Caption"].paragraph_format.keep_with_next = True
    st["Table Caption"].paragraph_format.space_before = Pt(6)
    st["Table Caption"].paragraph_format.space_after = Pt(4)
    for name in ("List Bullet", "List Bullet 2", "List Number"):
        s = st[name]
        set_font(s, size=13)
        s.paragraph_format.space_after = Pt(3)
        s.paragraph_format.line_spacing = 1.3
    code = st.add_style("Code Block", 1)
    set_font(code, name=MONO, size=9.5)
    code.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    code.paragraph_format.line_spacing = 1.0
    code.paragraph_format.space_after = Pt(0)
    code.paragraph_format.left_indent = Cm(0.3)
    quote = st.add_style("Note Block", 1)
    set_font(quote, size=12, italic=True)
    quote.paragraph_format.left_indent = Cm(0.6)
    quote.paragraph_format.right_indent = Cm(0.3)

    hp = sec.header.paragraphs[0]
    hp.text = ""
    r = hp.add_run(header_text)
    set_font(r, size=10, italic=True, color=(0x55, 0x55, 0x55))
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    bottom = OxmlElement("w:pBdr")
    b = OxmlElement("w:bottom")
    for k, v in (("w:val", "single"), ("w:sz", "4"), ("w:space", "1"), ("w:color", "999999")):
        b.set(qn(k), v)
    bottom.append(b)
    hp._p.get_or_add_pPr().append(bottom)
    fp = sec.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = fp.add_run("Trang ")
    set_font(r, size=11)
    set_font(add_field(fp, "PAGE", "1"), size=11)


# ── cover and front matter ───────────────────────────────────────────────────────────────────────────────────────────
def cover(doc: Document, kind: str, version: str):
    def line(text, size, bold=False, italic=False, before=0, after=4, align=WD_ALIGN_PARAGRAPH.CENTER):
        p = doc.add_paragraph()
        p.alignment = align
        p.paragraph_format.space_before = Pt(before)
        p.paragraph_format.space_after = Pt(after)
        r = p.add_run(text)
        set_font(r, size=size, bold=bold, italic=italic)
        return p
    line("HỌC VIỆN CÔNG NGHỆ BƯU CHÍNH VIỄN THÔNG", 14, bold=True)
    line("[Khoa / Bộ môn]", 13, bold=True)
    line("NGÀNH AN TOÀN THÔNG TIN", 13, bold=True, after=40)
    line("ĐỒ ÁN TỐT NGHIỆP", 16, bold=True, before=30, after=10)
    t = doc.add_paragraph(style="Title")
    t.paragraph_format.space_before = Pt(10)
    set_font(t.add_run("SOC-AIsoar-HybridRAG"), size=26, bold=True, color=(0x1F, 0x3A, 0x5F))
    s = doc.add_paragraph(style="Subtitle")
    set_font(s.add_run("Tự động hoá vận hành SOC bằng trí tuệ nhân tạo và truy xuất tăng cường lai (Hybrid RAG)"),
             size=15, color=(0x1F, 0x3A, 0x5F))
    line(kind, 15, bold=True, before=24, after=60)
    for label, value in (("Sinh viên thực hiện", "[Họ và tên]"), ("Mã sinh viên", "[Mã sinh viên]"), ("Lớp", "[Lớp]"),
                         ("Giảng viên hướng dẫn", "[Tên giảng viên]")):
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(3.0)
        p.paragraph_format.space_after = Pt(2)
        set_font(p.add_run(f"{label}: "), size=13, bold=True)
        set_font(p.add_run(value), size=13)
    line(version, 11, italic=True, before=30, after=2)
    line("Hà Nội, 2026", 13, bold=True, before=30)
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def front_lists(doc: Document, lists: bool, abbreviations: bool):
    h = doc.add_paragraph("MỤC LỤC", style="Title")
    set_font(h.runs[0], size=16, bold=True, color=(0x1F, 0x3A, 0x5F))
    add_field(doc.add_paragraph(), 'TOC \\o "1-3" \\h \\z \\u', "Mục lục sẽ hiện sau khi cập nhật trường (F9).")
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    if lists:
        kinds = (("DANH SÁCH HÌNH", "Figure Caption"), ("DANH SÁCH BẢNG", "Table Caption"))
        for title, style in (kinds[1:] if lists == "tables" else kinds):  # no empty "list of figures"
            h = doc.add_paragraph(title, style="Title")
            set_font(h.runs[0], size=16, bold=True, color=(0x1F, 0x3A, 0x5F))
            add_field(doc.add_paragraph(), f'TOC \\h \\z \\t "{style},1"', "Danh sách sẽ hiện sau khi cập nhật trường (F9).")
        doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    if abbreviations:
        h = doc.add_paragraph("DANH MỤC TỪ VIẾT TẮT", style="Title")
        set_font(h.runs[0], size=16, bold=True, color=(0x1F, 0x3A, 0x5F))
        tb = doc.add_table(rows=1, cols=2)
        tb.style = "Table Grid"
        hdr = tb.rows[0].cells
        for c, txt in zip(hdr, ("Viết tắt", "Ý nghĩa")):
            c.text = ""
            set_font(c.paragraphs[0].add_run(txt), size=11.5, bold=True)
            shade(c, "D9E2F3")
        for a, m in ABBREVIATIONS:
            row = tb.add_row().cells
            set_font(row[0].paragraphs[0].add_run(a), size=11.5, bold=True)
            set_font(row[1].paragraphs[0].add_run(m), size=11.5)
        widths(tb, [3.5, TEXT_W_CM - 3.5])
        doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


# ── inline Markdown ──────────────────────────────────────────────────────────────────────────────────────────────────
INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*|\[[^\]]+\]\([^)]+\))")


def add_inline(p, text: str, size=None, base_bold=False):
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            set_font(p.add_run(part[2:-2]), size=size, bold=True)
        elif part.startswith("`") and part.endswith("`"):
            set_font(p.add_run(part[1:-1]), name=MONO, size=(size or 13) - 2.5, color=(0x7A, 0x1F, 0x3A))
        elif part.startswith("[") and "](" in part:
            label, url = re.match(r"\[([^\]]+)\]\(([^)]+)\)", part).groups()
            r = p.add_run(label + (f" ({url})" if url.startswith("http") else ""))
            set_font(r, size=size, bold=base_bold)
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            set_font(p.add_run(part[1:-1]), size=size, italic=True, bold=base_bold)
        else:
            set_font(p.add_run(part), size=size, bold=base_bold)


def widths(table, cms):
    for row in table.rows:
        for c, w in zip(row.cells, cms):
            c.width = Cm(w)


# ── blocks ───────────────────────────────────────────────────────────────────────────────────────────────────────────
class Builder:
    def __init__(self, doc, cfg):
        self.doc, self.cfg = doc, cfg
        self.chapter = 0
        self.table_no = 0
        self.current_heading = ""
        self.pending_caption = None
        self.first_h1 = True

    def caption(self, text, style):
        p = self.doc.add_paragraph(style=style)
        add_inline(p, text)
        return p

    def heading(self, level, text):
        m = re.match(r"CHƯƠNG\s+(\d+)", text)
        if m:
            self.chapter = int(m.group(1))
            self.table_no = 0
        p = self.doc.add_paragraph(style=f"Heading {level}")
        if level == 1 and self.cfg["chapter_breaks"] and not self.first_h1:
            p.paragraph_format.page_break_before = True  # never an extra blank page (explicit breaks could add one)
        self.first_h1 = self.first_h1 and level != 1
        add_inline(p, text)
        self.current_heading = re.sub(r"^[\d.]+\s*", "", re.sub(r"[*`]", "", text))

    def image(self, path: Path, alt: str):
        if not path.exists():
            raise SystemExit(f"missing image {path}")
        import struct
        data = path.read_bytes()[:24]
        w, h = struct.unpack(">II", data[16:24])
        width_cm = TEXT_W_CM
        if h / w * width_cm > MAX_IMG_H_CM:
            width_cm = MAX_IMG_H_CM * w / h
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.keep_with_next = True
        p.paragraph_format.line_spacing = 1.0
        p.add_run().add_picture(str(path), width=Cm(width_cm))

    def table(self, rows):
        self.table_no += 1
        label = f"{self.chapter}.{self.table_no}" if self.chapter else str(self.table_no)
        self.caption(f"Bảng {label}: {self.current_heading}", "Table Caption")
        ncol = len(rows[0])
        tb = self.doc.add_table(rows=0, cols=ncol)
        tb.style = "Table Grid"
        tb.alignment = WD_TABLE_ALIGNMENT.CENTER
        size = 11 if ncol <= 3 else (10 if ncol <= 5 else 9.5)
        for i, row in enumerate(rows):
            cells = tb.add_row().cells
            for c, txt in zip(cells, row + [""] * (ncol - len(row))):
                c.text = ""
                par = c.paragraphs[0]
                par.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
                par.paragraph_format.line_spacing = 1.1
                par.paragraph_format.space_after = Pt(1)
                add_inline(par, txt.strip(), size=size, base_bold=(i == 0))
                if i == 0:
                    shade(c, "D9E2F3")
            trpr = tb.rows[-1]._tr.get_or_add_trPr()
            cant = OxmlElement("w:cantSplit")
            trpr.append(cant)
            if i == 0:
                hdr = OxmlElement("w:tblHeader")
                trpr.append(hdr)
        lens = [max(len(re.sub(r"[*`]", "", r[j])) if j < len(r) else 0 for r in rows) for j in range(ncol)]
        lens = [min(max(l, 6), 60) for l in lens]
        tot = sum(lens)
        widths(tb, [TEXT_W_CM * l / tot for l in lens])
        sp = self.doc.add_paragraph()
        sp.paragraph_format.space_after = Pt(2)

    def code(self, lines):
        for i, ln in enumerate(lines):
            p = self.doc.add_paragraph(style="Code Block")
            set_font(p.add_run(ln if ln else " "), name=MONO, size=9.5)
            shade(p, "F2F2F2")
            p.paragraph_format.keep_together = True
            if i < len(lines) - 1:
                p.paragraph_format.keep_with_next = True
        self.doc.add_paragraph().paragraph_format.space_after = Pt(2)

    def mermaid(self, src):
        key = hashlib.sha256(src.strip().encode("utf-8")).hexdigest()[:16]
        self.image(FIG / f"mmd_{key}.png", "diagram")
        if self.pending_caption:
            self.caption(self.pending_caption, "Figure Caption")
            self.pending_caption = None

    def run(self, md: str):
        lines = md.splitlines()
        # drop the H1 title and the metadata paragraph (they are on the cover)
        i = 0
        while i < len(lines) and not lines[i].startswith("## "):
            i += 1
        para: list[str] = []

        def flush():
            if para:
                text = " ".join(s.strip() for s in para)
                cap = re.fullmatch(r"\*(Hình [^*]+)\*", text)
                if cap:
                    self.pending_caption = cap.group(1)
                else:
                    p = self.doc.add_paragraph()
                    add_inline(p, text)
                para.clear()

        while i < len(lines):
            ln = lines[i]
            if ln.startswith("```"):
                flush()
                lang = ln[3:].strip()
                j = i + 1
                block = []
                while j < len(lines) and not lines[j].startswith("```"):
                    block.append(lines[j])
                    j += 1
                if lang == "mermaid":
                    self.mermaid("\n".join(block) + "\n")
                else:
                    self.code(block)
                i = j + 1
                continue
            m = re.match(r"^(#{2,4})\s+(.*)", ln)
            if m:
                flush()
                self.heading(len(m.group(1)) - 1, m.group(2).strip())
                i += 1
                continue
            if ln.startswith("|"):
                flush()
                rows = []
                while i < len(lines) and lines[i].startswith("|"):
                    cells = [c for c in re.split(r"(?<!\\)\|", lines[i].strip())[1:-1]]
                    if not all(re.fullmatch(r"\s*:?-{2,}:?\s*", c) for c in cells):
                        rows.append([c.replace("\\|", "|") for c in cells])
                    i += 1
                self.table(rows)
                continue
            img = re.match(r"!\[([^\]]*)\]\(([^)]+)\)", ln.strip())
            if img:
                flush()
                self.image((DOCS / img.group(2)).resolve(), img.group(1))
                # the caption line follows the image in the Markdown
                k = i + 1
                while k < len(lines) and not lines[k].strip():
                    k += 1
                cap = re.fullmatch(r"\*(Hình [^*]+)\*", lines[k].strip()) if k < len(lines) else None
                if cap:
                    self.caption(cap.group(1), "Figure Caption")
                    i = k + 1
                else:
                    i += 1
                continue
            lm = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)", ln)
            if lm:
                flush()
                indent, marker, text = lm.groups()
                j = i + 1
                while j < len(lines) and lines[j].startswith("  ") and not re.match(r"^\s*([-*]|\d+\.)\s", lines[j]):
                    text += " " + lines[j].strip()
                    j += 1
                style = "List Number" if marker[0].isdigit() else ("List Bullet 2" if len(indent) >= 2 else "List Bullet")
                p = self.doc.add_paragraph(style=style)
                if marker[0].isdigit():
                    text = f"{marker} {text}"
                    p.style = self.doc.styles["Normal"]
                    p.paragraph_format.left_indent = Cm(0.6)
                    p.paragraph_format.first_line_indent = Cm(-0.6)
                    p.paragraph_format.space_after = Pt(3)
                add_inline(p, text)
                i = j
                continue
            if ln.startswith(">"):
                flush()
                block = []
                while i < len(lines) and lines[i].startswith(">"):
                    block.append(lines[i].lstrip("> ").strip())
                    i += 1
                p = self.doc.add_paragraph(style="Note Block")
                add_inline(p, " ".join(block))
                shade(p, "EEF3FA")
                continue
            if ln.strip() in ("---", "***"):
                flush()
                i += 1
                continue
            if not ln.strip():
                flush()
                i += 1
                continue
            para.append(ln)
            i += 1
        flush()


def build(cfg) -> Path:
    md = (DOCS / cfg["src"]).read_text(encoding="utf-8")
    version = (f"Phiên bản tài liệu: 04/12/2026 · nguồn: docs/{cfg['src']} · nhánh release/2026-11-28-baseline")
    doc = Document()
    setup(doc, cfg["header"])
    cover(doc, cfg["kind"], version)
    front_lists(doc, cfg["lists"], cfg["abbreviations"])
    Builder(doc, cfg).run(md)
    doc.core_properties.title = f"SOC-AIsoar-HybridRAG — {cfg['kind'].capitalize()}"
    doc.core_properties.author = "[Họ và tên sinh viên]"
    doc.core_properties.subject = "Đồ án tốt nghiệp ngành An toàn thông tin"
    out = OUT / cfg["out"]
    doc.save(out)
    return out


def main() -> int:
    for cfg in DOCS_TO_BUILD:
        print("built", build(cfg).relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
