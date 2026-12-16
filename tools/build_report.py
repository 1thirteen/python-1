"""
tools/build_report.py
=====================
生成《Python编程》程序设计报告（任务 I —— AES 加解密算法）的 Word 文档。

运行（项目根目录）：
    python tools/build_report.py
输出：
    AES加解密算法_程序设计报告.docx
"""

from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
OUT_DOCX = ROOT / "AES加解密算法_程序设计报告.docx"
DOCS = ROOT / "docs"

BODY_EAST = "宋体"
HEAD_EAST = "黑体"
CODE_ASCII = "Consolas"
BODY_ASCII = "Times New Roman"
INK = "1F2A37"
MUTED = "666666"
ACCENT = "1F4E79"
HEADER_FILL = "DCE6F1"
CODE_FILL = "F4F6F8"


# ---------------------------------------------------------------------------
# 低层格式工具
# ---------------------------------------------------------------------------
def set_run_font(run, size: float = 10.5, bold: bool | None = None,
                 east: str = BODY_EAST, ascii_font: str = BODY_ASCII,
                 color: str | None = None) -> None:
    run.font.name = ascii_font
    run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if color:
        run.font.color.rgb = RGBColor.from_string(color)
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    rfonts.set(qn("w:ascii"), ascii_font)
    rfonts.set(qn("w:hAnsi"), ascii_font)
    rfonts.set(qn("w:eastAsia"), east)


def set_style_font(style, size: float, east: str, ascii_font: str,
                   bold: bool | None = None, color: str | None = None) -> None:
    style.font.name = ascii_font
    style.font.size = Pt(size)
    if bold is not None:
        style.font.bold = bold
    if color:
        style.font.color.rgb = RGBColor.from_string(color)
    rpr = style.element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    rfonts.set(qn("w:ascii"), ascii_font)
    rfonts.set(qn("w:hAnsi"), ascii_font)
    rfonts.set(qn("w:eastAsia"), east)


def shade_cell(cell, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def keep_row_together(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    cant = OxmlElement("w:cantSplit")
    tr_pr.append(cant)


def repeat_header(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    hdr = OxmlElement("w:tblHeader")
    hdr.set(qn("w:val"), "true")
    tr_pr.append(hdr)


def set_cell_text(cell, text: str, size: float, bold: bool = False,
                  align=WD_ALIGN_PARAGRAPH.LEFT, color: str | None = None) -> None:
    cell.text = ""
    p = cell.paragraphs[0]
    p.alignment = align
    p.paragraph_format.space_before = Pt(1)
    p.paragraph_format.space_after = Pt(1)
    p.paragraph_format.line_spacing = 1.15
    run = p.add_run(str(text))
    set_run_font(run, size=size, bold=bold, color=color)


def add_table(doc, caption: str, headers: list[str], rows: list[list[str]],
              widths_cm: list[float], size: float = 9.0) -> None:
    cap = doc.add_paragraph()
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_before = Pt(4)
    cap.paragraph_format.space_after = Pt(3)
    cap.paragraph_format.keep_with_next = True
    r = cap.add_run(caption)
    set_run_font(r, size=9, bold=True, color=INK)

    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False

    header_cells = table.rows[0].cells
    for i, title in enumerate(headers):
        set_cell_text(header_cells[i], title, size, bold=True,
                      align=WD_ALIGN_PARAGRAPH.CENTER, color=INK)
        shade_cell(header_cells[i], HEADER_FILL)
        header_cells[i].vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
    repeat_header(table.rows[0])
    keep_row_together(table.rows[0])

    for row_values in rows:
        cells = table.add_row().cells
        keep_row_together(table.rows[-1])
        for i, value in enumerate(row_values):
            first_col_center = i == 0 and len(headers) > 3
            set_cell_text(
                cells[i], value, size,
                align=WD_ALIGN_PARAGRAPH.CENTER if first_col_center else WD_ALIGN_PARAGRAPH.LEFT,
            )
            cells[i].vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER

    for row in table.rows:
        for i, cell in enumerate(row.cells):
            cell.width = Cm(widths_cm[i])
    for i, width in enumerate(widths_cm):
        table.columns[i].width = Cm(width)

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(0)
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.line_spacing = 1.0
    sr = spacer.add_run("")
    set_run_font(sr, size=4)


def add_body(doc, text: str, indent: bool = True, size: float = 10.5,
             color: str | None = INK):
    p = doc.add_paragraph()
    p.paragraph_format.line_spacing = 1.45
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(3)
    if indent:
        p.paragraph_format.first_line_indent = Pt(size * 2)
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    run = p.add_run(text)
    set_run_font(run, size=size, color=color)
    return p


def add_bullet(doc, text: str, size: float = 10.5, level: int = 0) -> None:
    p = doc.add_paragraph(style="List Bullet")
    if level:
        p.paragraph_format.left_indent = Cm(1.2 + 0.6 * level)
    p.paragraph_format.line_spacing = 1.4
    p.paragraph_format.space_after = Pt(2)
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    run = p.add_run(text)
    set_run_font(run, size=size, color=INK)
    # 让项目符号也使用中文字体
    ppr = p._p.get_or_add_pPr()
    for rpr in ppr.iter(qn("w:rPr")):
        rfonts = rpr.find(qn("w:rFonts"))
        if rfonts is None:
            rfonts = OxmlElement("w:rFonts")
            rpr.append(rfonts)
        rfonts.set(qn("w:eastAsia"), BODY_EAST)


def add_steps(doc, items: list[str], size: float = 10.5) -> None:
    for idx, text in enumerate(items, 1):
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.9)
        p.paragraph_format.first_line_indent = Cm(-0.5)
        p.paragraph_format.line_spacing = 1.4
        p.paragraph_format.space_after = Pt(2)
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        run = p.add_run(f"（{idx}）{text}")
        set_run_font(run, size=size, color=INK)


def add_code_block(doc, text: str, size: float = 8.2) -> None:
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    cell = table.cell(0, 0)
    cell.width = Cm(14.6)
    shade_cell(cell, CODE_FILL)
    # 防止代码块被分页拆开
    keep_row_together(table.rows[0])
    p = cell.paragraphs[0]
    p.paragraph_format.line_spacing = 1.05
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.left_indent = Cm(0.15)
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if i:
            p.add_run().add_break()
        run = p.add_run(line if line else " ")
        set_run_font(run, size=size, east="宋体", ascii_font=CODE_ASCII, color=INK)
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(0)
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.line_spacing = 1.0
    spacer.add_run("")


def add_figure(doc, path: Path, caption: str, width_cm: float = 14.6) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(2)
    run = p.add_run()
    run.add_picture(str(path), width=Cm(width_cm))

    cap = doc.add_paragraph()
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_after = Pt(8)
    r = cap.add_run(caption)
    set_run_font(r, size=9, color=MUTED)


def add_page_number_footer(paragraph) -> None:
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r1 = paragraph.add_run()
    fc1 = OxmlElement("w:fldChar")
    fc1.set(qn("w:fldCharType"), "begin")
    r1._r.append(fc1)
    r2 = paragraph.add_run()
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = "PAGE"
    r2._r.append(instr)
    r3 = paragraph.add_run()
    fc2 = OxmlElement("w:fldChar")
    fc2.set(qn("w:fldCharType"), "end")
    r3._r.append(fc2)
    for run in (r1, r2, r3):
        set_run_font(run, size=8.5, color=MUTED)


def add_bottom_border(paragraph, color: str = "C9D3E0") -> None:
    ppr = paragraph._p.get_or_add_pPr()
    pbdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "4")
    bottom.set(qn("w:space"), "1")
    bottom.set(qn("w:color"), color)
    pbdr.append(bottom)
    ppr.append(pbdr)


# ---------------------------------------------------------------------------
# 文档组装
# ---------------------------------------------------------------------------
def build_cover(doc: Document) -> None:
    for _ in range(5):
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)

    def line(text: str, size: float, bold: bool = True, space_before: int = 10,
             space_after: int = 4) -> None:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(space_before)
        p.paragraph_format.space_after = Pt(space_after)
        run = p.add_run(text)
        set_run_font(run, size=size, bold=bold, east=HEAD_EAST,
                     ascii_font="Times New Roman", color=INK)

    line("《Python 编程》", 30, space_before=30, space_after=14)
    line("程序设计报告", 26, space_before=10, space_after=14)
    line("任务 I —— AES 加解密算法", 21, space_before=16, space_after=20)

    for _ in range(4):
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)

    for label in ("班　　级：＿＿＿＿＿＿＿＿＿＿＿",
                  "学　　号：＿＿＿＿＿＿＿＿＿＿＿",
                  "姓　　名：＿＿＿＿＿＿＿＿＿＿＿"):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(10)
        p.paragraph_format.space_after = Pt(10)
        run = p.add_run(label)
        set_run_font(run, size=15, east=BODY_EAST, ascii_font=BODY_ASCII, color=INK)

    for _ in range(4):
        doc.add_paragraph()

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("2026 年 12 月")
    set_run_font(run, size=12, color=MUTED)

    doc.add_page_break()


def build_header_footer(section) -> None:
    section.different_first_page_header_footer = True
    header = section.header
    hp = header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hr = hp.add_run("《Python 编程》程序设计报告 · 任务 I  AES 加解密算法")
    set_run_font(hr, size=8.5, color=MUTED)
    add_bottom_border(hp)

    add_page_number_footer(section.footer.paragraphs[0])


def heading(doc: Document, text: str, level: int) -> None:
    p = doc.add_heading(text, level=level)
    for run in p.runs:
        if level == 1:
            set_run_font(run, size=16, bold=True, east=HEAD_EAST, color=INK)
        elif level == 2:
            set_run_font(run, size=13, bold=True, east=HEAD_EAST, color=INK)
        else:
            set_run_font(run, size=11.5, bold=True, east=HEAD_EAST, color=INK)


def build_body(doc: Document) -> None:
    # =====================================================================
    # 1 任务概述
    # =====================================================================
    heading(doc, "1  任务概述", 1)
    add_body(
        doc,
        "本次任务要求利用 Python 编程实现 AES 加解密算法。程序需要接收密钥与一个明文文件，"
        "加密生成相应的密文文件，并且基于相同的密钥能正确解密密文文件；界面可采用字符界面，"
        "有条件时可选择实现图形用户界面。本程序在满足上述基本要求的前提下完成了以下工作：",
    )
    add_bullet(doc, "使用纯 Python 自行实现 AES 分组算法（AES-128/192/256）、PKCS#7 填充，以及 "
                    "CBC、ECB、CFB、OFB、CTR 五种工作模式，不依赖任何第三方密码库；")
    add_bullet(doc, "同时提供 tkinter 图形界面（aes_gui.py）与命令行界面（aes_cli.py），两者共用同一套核心模块；")
    add_bullet(doc, "设计了自描述的密文文件格式，把工作模式、密钥长度、盐值与 IV 写入文件头，"
                    "解密时只需提供同一密钥即可自动还原算法参数；")
    add_bullet(doc, "引入 PBKDF2-HMAC-SHA256 口令派生与 HMAC-SHA256 完整性校验，能够识别错误密钥与文件篡改；")
    add_bullet(doc, "编写了 28 个自动化测试用例，并借助 FIPS-197、NIST SP 800-38A 官方测试向量验证算法正确性。")

    add_table(
        doc,
        "表 1  任务要求与实现对照",
        ["任务要求", "本程序的实现方式"],
        [
            ["输入密钥与明文文件，加密生成密文文件",
             "图形界面 / 命令行选择文件并输入口令或十六进制密钥，输出 .aes 密文文件"],
            ["基于相同密钥能正确解密密文文件",
             "从文件头还原模式、盐值与 IV，SHA-256 摘要与原文完全一致"],
            ["界面可采用字符界面，GUI 可选",
             "同时提供 tkinter 图形界面与命令行两种入口"],
            ["可基于相关密码库实现",
             "未使用第三方密码库，AES 算法与工作模式全部自行实现，仅依赖 Python 标准库"],
        ],
        widths_cm=[5.0, 10.0],
        size=9,
    )

    # =====================================================================
    # 2 AES 加密算法的基本原理
    # =====================================================================
    heading(doc, "2  AES 加密算法的基本原理", 1)

    heading(doc, "2.1  对称密码与分组密码", 2)
    add_body(
        doc,
        "密码学按密钥使用方式分为对称密码与非对称密码。对称密码的加密与解密使用同一密钥，"
        "运算速度快、适合加密大量数据，但密钥的分发和管理较为复杂。对称密码又可分为流密码与分组密码："
        "流密码逐位或逐字节地将明文与密钥流异或；分组密码则把明文划分为固定长度的块，"
        "在密钥控制下经过多轮替换与置换得到密文块。",
    )
    add_body(
        doc,
        "AES（Advanced Encryption Standard，高级加密标准）是 NIST 于 2001 年发布的分组密码标准，"
        "用于取代密钥长度只有 56 位的 DES。AES 的分组长度固定为 128 位（16 字节），"
        "支持 128 位、192 位、256 位三种密钥长度，对应的加密轮数分别为 10、12、14 轮。"
        "AES 本身只定义“一个 16 字节分组如何加密”，当数据超过一个分组时，必须配合工作模式与填充方案使用。",
    )

    heading(doc, "2.2  AES 的整体结构", 2)
    add_body(
        doc,
        "AES 把 16 字节的分组组织成一个 4×4 的字节矩阵，称为状态（State）。"
        "输入块的 16 个字节按列优先填入状态：字节 0 位于第 0 列第 0 行，字节 1 位于第 0 列第 1 行，"
        "依次类推。AES 的参数与轮数如下表所示。",
    )
    add_table(
        doc,
        "表 2  AES 三种密钥长度的参数",
        ["参数", "AES-128", "AES-192", "AES-256"],
        [
            ["密钥长度", "128 位", "192 位", "256 位"],
            ["密钥字数 Nk", "4", "6", "8"],
            ["加密轮数 Nr", "10", "12", "14"],
            ["子密钥组数 Nr+1", "11", "13", "15"],
        ],
        widths_cm=[4.0, 3.5, 3.5, 3.5],
        size=9,
    )
    add_body(
        doc,
        "加密时先进行一次初始轮密钥加，然后执行 Nr−1 个相同结构的主轮，最后执行一个省略列混淆的最终轮。"
        "主轮的顺序为：字节替换（SubBytes）→ 行移位（ShiftRows）→ 列混淆（MixColumns）→ 轮密钥加（AddRoundKey）；"
        "最终轮只保留 SubBytes、ShiftRows 和 AddRoundKey。",
    )

    heading(doc, "2.3  轮函数的四个基本变换", 2)
    add_body(
        doc,
        "SubBytes（字节替换）  对状态中的每个字节查 S 盒做非线性替换，提供“混淆”。"
        "S 盒可看作“先在有限域 GF(2^8) 上求乘法逆元，再做一次仿射变换并异或常数 0x63”。"
        "本程序不硬编码 256 项常量表，而是利用 GF(2^8) 中 p 与 q 互为乘法逆元的递推关系，"
        "在导入时现场生成 S 盒与逆 S 盒，代码更短也避免了抄写错误。",
    )
    add_body(
        doc,
        "ShiftRows（行移位）  第 r 行（r = 0,1,2,3）循环左移 r 个字节。"
        "它与列混淆配合，使一个字节的变化能扩散到多个字节，提供“扩散”。",
    )
    add_body(
        doc,
        "MixColumns（列混淆）  把状态的每一列看作 GF(2^8) 上的 4 维向量，左乘固定矩阵："
        "[02 03 01 01；01 02 03 01；01 01 02 03；03 01 01 02]。"
        "矩阵乘法中的加法为异或，乘法是在不可约多项式 x^8+x^4+x^3+x+1（0x11B）下的有限域乘法；"
        "解密使用系数为 14、11、13、9 的逆矩阵。",
    )
    add_body(
        doc,
        "AddRoundKey（轮密钥加）  把状态与当前轮子密钥逐字节异或。由于异或是自身的逆运算，"
        "解密时执行同样的操作即可还原。解密过程整体上是加密的逆序：先执行最后一组轮密钥加，"
        "然后重复执逆行移位、逆字节替换、轮密钥加、逆列混淆，最后一轮不再执行逆列混淆。",
    )

    heading(doc, "2.4  密钥扩展", 2)
    add_body(
        doc,
        "密钥扩展把 128/192/256 位初始密钥扩展为 Nr+1 个 16 字节子密钥，以 32 位（4 字节）为一个字。"
        "设初始密钥包含 Nk 个字，则共需 4(Nr+1) 个字。对第 i 个字 w[i]：",
    )
    add_bullet(doc, "若 i 是 Nk 的倍数：先将前一个字循环左移一个字节（RotWord），再逐字节查 S 盒（SubWord），"
                    "最后异或轮常数 Rcon[i/Nk]；")
    add_bullet(doc, "若使用 AES-256 且 i ≡ 4 (mod Nk)：只做一次 SubWord；")
    add_bullet(doc, "其余情况：w[i] = w[i−Nk] 异或上述临时字。")
    add_body(
        doc,
        "轮常数由 2 在 GF(2^8) 中逐次乘 2 得到（0x01、0x02、0x04……0x36），共需 7 个。",
    )

    heading(doc, "2.5  分组工作模式", 2)
    add_body(
        doc,
        "AES 一次只能处理 16 字节，而实际数据长度任意，因此需要工作模式来决定多个分组如何串接。"
        "课程中介绍了五种常见模式，本程序全部实现，其特点对比如下。",
    )
    add_table(
        doc,
        "表 3  五种分组工作模式对比",
        ["模式", "原理简述", "需要 IV", "需要填充", "并行性", "特点与适用场景"],
        [
            ["ECB", "每个明文块独立加密", "否", "是", "可并行",
             "相同明文块产生相同密文块，容易泄露数据模式，不适合结构化数据"],
            ["CBC", "明文块先与前一个密文块异或再加密，第一块与 IV 异或", "是", "是",
             "加密不可并行，解密可并行", "最常用，安全性较高，要求 IV 随机且唯一"],
            ["CFB", "把 AES 当作流密码，前一个密文块经 AES 加密后与明文异或", "是", "否",
             "加密不可并行，解密可并行", "适合实时流数据，错误会扩散到后续块"],
            ["OFB", "对 IV 反复加密产生密钥流，再与明文异或", "是", "否", "可并行",
             "适合噪声信道，错误只影响对应位，不扩散"],
            ["CTR", "对递增计数器加密产生密钥流，再与明文异或", "是（初始计数器）", "否",
             "可并行、可随机访问", "性能最好，要求计数器不重复"],
        ],
        widths_cm=[1.35, 3.6, 1.4, 1.25, 2.2, 4.7],
        size=8.2,
    )

    heading(doc, "2.6  填充与初始向量", 2)
    add_body(
        doc,
        "CBC 与 ECB 模式要求明文长度是 16 字节的整数倍，因此需要填充。本程序采用 PKCS#7 填充："
        "若明文还差 n 个字节才凑满一个分组，就补上 n 个值为 n 的字节；即使明文长度恰好是 16 的倍数，"
        "也额外补一整块 0x10，这样解密时才能无歧义地去掉填充。CFB、OFB、CTR 按流的方式工作，"
        "密文与明文等长，不需要填充。",
    )
    add_body(
        doc,
        "初始向量 IV 的作用是让相同明文在相同密钥下产生不同密文。本程序在 CBC/CFB/OFB/CTR 加密时"
        "使用 secrets 模块生成 16 字节密码学安全随机数作为 IV，并将其写入密文文件头，供解密时使用。",
    )

    # =====================================================================
    # 3 程序设计思路与实现方案
    # =====================================================================
    heading(doc, "3  程序设计思路与实现方案", 1)

    heading(doc, "3.1  设计目标", 2)
    add_bullet(doc, "正确性：算法结果必须与 FIPS-197、NIST SP 800-38A 等标准测试向量一致；")
    add_bullet(doc, "易用性：提供图形界面，操作步骤直观，同时保留命令行入口以便批量处理；")
    add_bullet(doc, "零依赖：仅使用 Python 标准库，不依赖第三方密码库，便于在任意机器上运行与演示；")
    add_bullet(doc, "安全性：口令派生、随机 IV、完整性校验等按现代密码工程实践进行设计；")
    add_bullet(doc, "可测试、可维护：分层清晰，核心逻辑与界面解耦，配套自动化测试。")

    heading(doc, "3.2  模块划分与调用关系", 2)
    add_body(doc, "程序按“算法层—模式层—文件层—界面层”四层组织，各模块职责如下表所示。")
    add_table(
        doc,
        "表 4  模块划分与职责",
        ["文件", "层次", "主要职责"],
        [
            ["aes_core.py", "算法层",
             "AES 分组算法：GF(2^8) 运算与 S 盒生成、密钥扩展、四个基本变换及逆变换、单分组加解密"],
            ["aes_cipher.py", "模式层",
             "PKCS#7 填充；ECB/CBC/CFB/OFB/CTR 五种模式的字节流加解密；进度回调与取消检查"],
            ["aes_file.py", "文件层",
             "46 字节文件头封装与解析；PBKDF2 口令派生；HMAC-SHA256 完整性校验；文件级加解密"],
            ["aes_gui.py", "界面层",
             "tkinter 图形界面：文件选择、参数输入、后台线程、进度条、日志显示、SHA-256 自动比对"],
            ["aes_cli.py", "界面层",
             "命令行入口：encrypt / decrypt / info 三个子命令"],
            ["tests/test_aes.py", "测试",
             "28 个单元测试：标准向量、往返一致、文件格式与安全特性"],
        ],
        widths_cm=[3.4, 1.6, 10.0],
        size=8.8,
    )
    p_intro = add_body(doc, "各层之间的调用关系如下：")
    p_intro.paragraph_format.keep_with_next = True
    layers = [
        ("aes_gui.py / aes_cli.py", "界面层：收集参数、展示结果"),
        ("aes_file.py", "文件层：文件头、PBKDF2、HMAC、进度与取消"),
        ("aes_cipher.py", "模式层：PKCS#7 填充、五种工作模式"),
        ("aes_core.py", "算法层：AES 单分组加解密"),
    ]
    diagram_lines = []
    for i, (module, desc) in enumerate(layers):
        diagram_lines.append(f"{module.ljust(24)} {desc}")
        if i < len(layers) - 1:
            diagram_lines.append(" " * 10 + "│")
            diagram_lines.append(" " * 10 + "▼")
    add_code_block(doc, "\n".join(diagram_lines))
    add_body(
        doc,
        "这样分层的好处是：aes_core 不知道文件的存在，aes_cipher 不关心文件头细节，"
        "界面层也不涉及密码算法本身；图形界面与命令行复用同一个文件层接口，行为与文件格式完全一致。",
    )

    heading(doc, "3.3  关键设计", 2)
    add_body(
        doc,
        "（1）状态扁平化与查表加速。AES 的状态本质是 4×4 矩阵。为减少 Python 的二维列表操作开销，"
        "程序把状态压平成长度为 16 的列表，下标 i 对应第 i%4 行、第 i//4 列，与输入块的字节顺序天然一致。"
        "这样 ShiftRows 退化为一次下标重排；MixColumns 预先计算了 GF(2^8) 上乘以 2、3、9、11、13、14 "
        "的六张乘法表，轮函数中只需查表与异或。此外每处理若干个分组才回调一次进度，避免界面刷新过于频繁。",
    )
    add_body(
        doc,
        "（2）自描述的密文文件格式。为了让解密只需要“同一密钥 + 密文文件”，程序在密文前放置固定 "
        "46 字节的文件头，格式如下：",
    )
    add_table(
        doc,
        "表 5  密文文件格式",
        ["偏移", "长度", "字段", "说明"],
        [
            ["0", "5 字节", "magic", "固定为 ASCII 字符串 AESPY，用于识别本程序生成的密文"],
            ["5", "1 字节", "version", "格式版本号，当前为 1"],
            ["6", "1 字节", "mode", "分组模式：1=ECB，2=CBC，3=CFB，4=OFB，5=CTR"],
            ["7", "1 字节", "key_size", "AES 密钥字节数：16 / 24 / 32"],
            ["8", "1 字节", "kdf", "密钥来源：0 = 十六进制原始密钥，1 = PBKDF2 口令派生"],
            ["9", "4 字节", "iterations", "PBKDF2 迭代次数（大端 32 位整数）"],
            ["13", "1 字节", "flags", "位标志，bit0 = 1 表示文件尾附带 HMAC-SHA256"],
            ["14", "16 字节", "salt", "PBKDF2 随机盐，kdf=0 时全 0"],
            ["30", "16 字节", "iv", "初始向量，ECB 模式时全 0"],
            ["46", "变长", "ciphertext", "密文正文"],
            ["末尾", "32 字节", "mac", "HMAC-SHA256，覆盖“文件头 + 密文”，flags 第 0 位置位时存在"],
        ],
        widths_cm=[1.2, 1.7, 2.2, 9.9],
        size=8.8,
    )
    add_body(
        doc,
        "（3）口令派生与完整性保护。口令不直接作为密钥，而是使用 PBKDF2-HMAC-SHA256 迭代 200 000 次、"
        "配合 16 字节随机盐，一次派生 key_size+32 字节：前段作为 AES 密钥，后段作为 HMAC 密钥，"
        "实现加密密钥与校验密钥分离。程序也支持“十六进制原始密钥”方式：输入 32/48/64 个十六进制字符，"
        "直接作为 16/24/32 字节 AES 密钥，HMAC 密钥由 HMAC-SHA256(key, “AESPY-MAC-KEY”) 导出。"
        "解密时先验证 HMAC 再解密（先验后解），任何一字节被改动或密钥错误都会在解密前被拒绝，"
        "不会产生乱码文件。为防止纯 Python 实现处理过大文件耗时过长，程序还对超过 64 MB 的文件给出提示。",
    )
    add_body(
        doc,
        "（4）图形界面的线程模型。加解密属于耗时操作，为保证窗口不卡顿，程序把计算放在工作线程中，"
        "主线程通过 queue 与 after 轮询接收进度和结果；使用 threading.Event 实现“取消”："
        "工作线程每处理一个分组前检查该事件，若已置位则抛出 OperationCancelled，界面给出提示。"
        "任务运行期间加密、解密按钮禁用，取消按钮启用，结束后恢复。",
    )
    add_body(
        doc,
        "（5）两种入口共用一套核心。命令行与图形界面都只是对 aes_file.encrypt_file 与 "
        "aes_file.decrypt_file 的封装。命令行用 argparse 提供 encrypt/decrypt/info 三个子命令，"
        "图形界面负责交互与展示，这保证了两种入口的行为、文件格式与安全性完全一致。",
    )

    heading(doc, "3.4  加解密流程", 2)
    add_body(doc, "加密流程：")
    add_steps(doc, [
        "校验路径：明文文件必须存在、输入与输出不能相同、输出已存在时询问是否覆盖；",
        "读取明文文件；",
        "生成 16 字节随机盐与 IV；口令模式下用 PBKDF2 派生密钥，原始密钥模式下解析十六进制密钥；",
        "组装 46 字节文件头；",
        "按所选模式加密：CBC/ECB 先做 PKCS#7 填充，CFB/OFB/CTR 不做填充；",
        "对“文件头 + 密文”计算 HMAC-SHA256，写入文件末尾；",
        "写出密文文件，并显示大小、耗时、IV 与 SHA-256 等统计信息。",
    ])
    add_body(doc, "解密流程：")
    add_steps(doc, [
        "校验路径并读取密文文件，解析文件头，得到模式、密钥长度、KDF 方式、盐值与 IV；",
        "按文件头还原密钥（口令派生或十六进制原始密钥），并校验密钥长度是否匹配；",
        "若 flags 置位，先计算并比较 HMAC；不一致则报“完整性校验失败：密钥不正确，或密文文件已被篡改/损坏”；",
        "用文件头记录的模式与 IV 解密；分组模式去除 PKCS#7 填充；",
        "写出明文文件；若能找到原始明文文件，自动比对 SHA-256 并在日志中给出结论。",
    ])

    heading(doc, "3.5  界面设计", 2)
    add_body(doc, "图形界面基于 tkinter/ttk 实现，窗口分为四个区域：")
    add_bullet(doc, "标题栏：显示工具名称与功能摘要（支持的算法、模式与校验方式）；")
    add_bullet(doc, "“文件”区：选择输入文件与输出文件，提供“浏览…”与“另存为…”按钮；"
                    "选择输入文件后自动推荐输出文件名（加密追加 .aes，解密去掉 .aes 或追加 .dec）；")
    add_bullet(doc, "“密钥与算法参数”区：密钥输入框（默认掩码显示，可勾选“显示”）、密钥格式单选"
                    "（文本口令 / 十六进制原始密钥）、AES 强度下拉框、分组模式下拉框，"
                    "下方提示栏说明当前选择的含义；")
    add_bullet(doc, "操作区：“加密”“解密”“取消”按钮、进度条与百分比显示；"
                    "“运行日志”区：带时间戳的日志，用不同颜色区分提示、成功与错误信息。")
    add_body(
        doc,
        "解密时会先读取并显示文件头中的真实参数（算法、模式、KDF 方式、IV），"
        "并把界面上的强度与模式同步为文件中的参数，避免与加密时的选择混淆。",
    )

    heading(doc, "3.6  测试方案", 2)
    add_body(
        doc,
        "自动化测试位于 tests/test_aes.py，使用标准库 unittest 编写，共 28 个测试方法，分为以下几类：",
    )
    add_table(
        doc,
        "表 6  自动化测试覆盖范围",
        ["类别", "测试内容", "代表性用例"],
        [
            ["标准向量", "FIPS-197 AES-128/192/256 加解密；NIST SP 800-38A 五种模式密文",
             "test_encrypt_vectors、test_modes_match_vectors"],
            ["S 盒", "S 盒已知值、S 盒与逆 S 盒互为双射",
             "test_known_values、test_sbox_is_bijection"],
            ["填充", "各种长度填充后去填充还原、固定增加一个分组、非法填充报错",
             "test_pad_lengths、test_invalid_padding_raises"],
            ["往返一致", "3 种密钥长度 × 5 种模式 × 8 种数据长度的随机数据往返",
             "test_all_modes_and_key_sizes"],
            ["模式特性", "流模式密文与明文等长；CBC 消除重复块；不同 IV 密文不同；缺 IV 报错",
             "test_cbc_hides_repetition、test_iv_changes_ciphertext"],
            ["文件格式与安全", "文件头字段；口令与原始密钥往返；五种模式文件往返；错误口令；篡改密文/文件头；截断；密钥长度不匹配",
             "test_wrong_password_rejected、test_tampered_ciphertext_rejected 等"],
        ],
        widths_cm=[2.1, 7.6, 5.3],
        size=8.6,
    )

    # =====================================================================
    # 4 运行结果展示
    # =====================================================================
    heading(doc, "4  运行结果展示", 1)

    heading(doc, "4.1  图形界面加密运行结果", 2)
    add_body(
        doc,
        "图 1 为图形界面加密的运行结果。输入文件为 samples/plaintext.txt（1683 字节，内容包含中文、"
        "英文、数字与符号），密钥为文本口令，经 PBKDF2 派生；算法选择 AES-256，分组模式选择 CBC。"
        "点击“加密”后，界面显示进度并输出日志：",
    )
    add_bullet(doc, "明文 1683 字节 → 密文文件 1774 字节，其中 46 字节文件头 + 1696 字节密文正文 + 32 字节 HMAC-SHA256；")
    add_bullet(doc, "耗时约 0.12 秒（对约 1.7 KB 的文件而言，主要开销来自 20 万次 PBKDF2 迭代）；")
    add_bullet(doc, "日志同时给出本次加密使用的 IV 与明文、密文的 SHA-256 摘要。")
    add_figure(doc, DOCS / "运行结果-1-加密.png", "图 1  图形界面加密运行结果")
    add_body(
        doc,
        "由于每次加密都会生成新的随机盐与随机 IV，同一明文每次加密得到的密文都不同，"
        "但这些参数都记录在文件头中，解密时无需手工填写。",
    )

    heading(doc, "4.2  图形界面解密运行结果", 2)
    add_body(
        doc,
        "图 2 为使用相同口令对 .aes 文件解密的运行结果。程序从文件头读出 AES-256 / CBC / PBKDF2 "
        "与 HMAC 信息，验证通过后进行解密并写出 samples/plaintext.dec.txt。日志显示：",
    )
    add_bullet(doc, "密文 1774 字节 → 明文 1683 字节；")
    add_bullet(doc, "输出摘要 b886eb08…1a8e6 与原始明文 SHA-256 完全一致；")
    add_bullet(doc, "日志结尾给出“✔ 与原始文件 plaintext.txt 的 SHA-256 完全一致，解密结果正确”。")
    add_figure(doc, DOCS / "运行结果-2-解密.png", "图 2  图形界面解密运行结果")

    heading(doc, "4.3  使用错误密钥的拦截效果", 2)
    add_body(
        doc,
        "图 3 展示使用错误口令尝试解密的结果。程序在 HMAC 校验阶段即判定失败，日志以红色显示"
        "“解密失败：完整性校验失败：密钥不正确，或密文文件已被篡改/损坏”，状态栏变为“失败”，"
        "且不会生成输出文件。这说明程序不会把错误解密产生的乱码写入磁盘，也不会误报成功。",
    )
    add_figure(doc, DOCS / "运行结果-3-密钥错误.png", "图 3  错误密钥被完整性校验拦截")

    heading(doc, "4.4  命令行运行结果", 2)
    p = add_body(
        doc,
        "命令行版与图形界面使用相同的核心模块。加密时执行命令 python aes_cli.py encrypt "
        "-i samples\\plaintext.txt -o samples\\plaintext.txt.aes -p \"Python2026-期末考核\" -f -q，"
        "程序输出为：",
    )
    p.paragraph_format.keep_with_next = True
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    add_code_block(
        doc,
        "加密 samples\\plaintext.txt → samples\\plaintext.txt.aes\n"
        "    加密完成\n"
        "    算法      : AES-256 / CBC / PBKDF2 口令派生\n"
        "    文件大小  : 1.7 KB → 1.6 KB\n"
        "    耗时      : 0.236 秒\n"
        "    IV        : 8a2843b25453ef1c3586a129bd93e68d\n"
        "    输入摘要  : b886eb08ee8eee00f392c02f79515914f5df7141ce540f88aa4c81a7fbd1a8e6\n"
        "    输出摘要  : 23644f933f13615c4e01be7b6b0f933bdfe099e84db5a9ad825703811bfc09bb\n"
        "    输出文件  : samples\\plaintext.txt.aes",
        size=8.0,
    )
    p = add_body(
        doc,
        "解密时执行命令 python aes_cli.py decrypt -i samples\\plaintext.txt.aes "
        "-o samples\\plaintext.dec.txt -p \"Python2026-期末考核\" -f -q，程序读取文件头并输出：",
    )
    p.paragraph_format.keep_with_next = True
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    add_code_block(
        doc,
        "解密 samples\\plaintext.txt.aes → samples\\plaintext.dec.txt\n"
        "    文件头    : AES-256 / CBC / PBKDF2 口令派生\n"
        "    解密完成\n"
        "    算法      : AES-256 / CBC / PBKDF2 口令派生\n"
        "    文件大小  : 1.7 KB → 1.6 KB\n"
        "    耗时      : 0.221 秒\n"
        "    IV        : 8a2843b25453ef1c3586a129bd93e68d\n"
        "    输入摘要  : 23644f933f13615c4e01be7b6b0f933bdfe099e84db5a9ad825703811bfc09bb\n"
        "    输出摘要  : b886eb08ee8eee00f392c02f79515914f5df7141ce540f88aa4c81a7fbd1a8e6\n"
        "    输出文件  : samples\\plaintext.dec.txt\n"
        "    原文对比  : 一致 ✓（plaintext.txt）",
        size=8.0,
    )
    add_body(
        doc,
        "此外，命令行还提供 info 子命令读取密文文件头，便于查看某个密文文件所用的算法、模式、"
        "迭代次数、盐值与 IV。",
    )

    heading(doc, "4.5  自动化测试结果", 2)
    p = add_body(doc, "执行 python -m unittest discover -s tests，28 个测试全部通过：")
    p.paragraph_format.keep_with_next = True
    add_code_block(
        doc,
        "............................\n"
        "----------------------------------------------------------------------\n"
        "Ran 28 tests in 4.599s\n"
        "\n"
        "OK",
        size=8.5,
    )
    add_body(
        doc,
        "其中 FIPS-197 官方向量验证了 AES-128/192/256 三种密钥长度的加解密结果，"
        "NIST SP 800-38A 向量验证了 ECB/CBC/CFB/OFB/CTR 五种模式的密文，"
        "120 组随机数据的加解密往返结果全部一致。",
    )

    # =====================================================================
    # 5 总结与改进方向
    # =====================================================================
    heading(doc, "5  总结与改进方向", 1)

    heading(doc, "5.1  总结", 2)
    add_body(doc, "本次任务用 Python 完整实现了一个 AES 文件加解密程序，主要工作与收获如下：")
    add_bullet(doc, "从零实现了 AES 分组算法，包括 GF(2^8) 运算、S 盒生成、密钥扩展与四个基本变换，"
                    "并通过 FIPS-197 官方测试向量验证正确；")
    add_bullet(doc, "实现了 ECB/CBC/CFB/OFB/CTR 五种工作模式与 PKCS#7 填充，并通过 NIST SP 800-38A "
                    "标准向量验证；")
    add_bullet(doc, "设计并实现了自描述密文文件格式，配合 PBKDF2 口令派生与 HMAC-SHA256 完整性校验，"
                    "使解密只需同一密钥即可正确还原文件，并能识别错误密钥与文件篡改；")
    add_bullet(doc, "完成了 tkinter 图形界面与命令行两种入口，图形界面支持进度显示、后台线程计算、"
                    "取消操作与 SHA-256 自动比对；")
    add_bullet(doc, "编写了 28 个自动化测试用例，覆盖标准向量、往返一致性与文件安全特性。")
    add_body(
        doc,
        "通过本任务，进一步理解了分组密码“混淆与扩散”的设计思想、有限域运算在密码算法中的应用，"
        "以及工作模式、填充、IV、口令派生和消息认证码等工程概念；同时也实践了分层设计、异常处理、"
        "多线程界面和自动化测试等软件工程方法。程序不依赖任何第三方密码库，在常见 Python 环境下即可运行。",
    )

    heading(doc, "5.2  不足与改进方向", 2)
    add_steps(doc, [
        "性能方面：纯 Python 逐字节运算对 1 MB 数据约 560 KB/s，处理较大文件时耗时明显。"
        "可以把轮函数改成 T 表查表实现，或直接使用 cryptography、pycryptodome 等库的 C 实现；"
        "CTR 模式还可以进一步按块并行加速。",
        "大文件支持方面：当前为了简化实现，程序将文件整体读入内存并把大小限制在 64 MB。"
        "可以改为流式分块读写，边读边加密、边写，从而支持任意大小的文件并降低内存占用。",
        "认证加密方面：CBC + HMAC 属于“先加密后认证”的组合。后续可增加 AES-GCM 等 AEAD 模式，"
        "在一次运算中同时完成加密与认证，简化文件格式并提升效率。",
        "口令安全方面：目前固定使用 PBKDF2 的 20 万次迭代。可允许用户自定义迭代次数，"
        "或支持 Argon2 等内存困难型密钥派生函数，并增加口令强度提示。",
        "界面与体验方面：可增加拖拽选择文件、多文件批量处理、记忆上次设置、显示预计剩余时间、"
        "深浅色主题切换等功能。",
        "工程与发布方面：可支持密钥文件导入导出、文件格式版本升级与兼容策略，"
        "并使用 PyInstaller 等工具打包，方便在没有安装 Python 的机器上直接运行。",
    ])

    heading(doc, "5.3  心得体会", 2)
    add_body(
        doc,
        "在实现过程中，最深的体会是“标准即规范”：只有用官方测试向量逐字节比对，才能真正确认算法实现正确。"
        "另外，把算法拆成独立的小组块并分层封装，使得命令行与图形界面几乎不需要重复代码，"
        "出错时也更容易定位。密码程序不仅要把数据加密，还要考虑密钥管理、随机数和完整性校验，"
        "这些工程细节与算法本身同样重要。",
    )


def main() -> None:
    doc = Document()

    section = doc.sections[0]
    section.page_width = Cm(21.0)
    section.page_height = Cm(29.7)
    section.top_margin = Cm(2.4)
    section.bottom_margin = Cm(2.3)
    section.left_margin = Cm(3.0)
    section.right_margin = Cm(3.0)
    section.header_distance = Cm(1.2)
    section.footer_distance = Cm(1.1)

    normal = doc.styles["Normal"]
    set_style_font(normal, 10.5, BODY_EAST, BODY_ASCII, color=INK)
    normal.paragraph_format.line_spacing = 1.45
    normal.paragraph_format.space_after = Pt(3)

    for style_name, size in (("Heading 1", 16), ("Heading 2", 13), ("Heading 3", 11.5)):
        style = doc.styles[style_name]
        set_style_font(style, size, HEAD_EAST, "Times New Roman", bold=True, color=INK)
        style.paragraph_format.space_before = Pt(14 if style_name == "Heading 1" else 10)
        style.paragraph_format.space_after = Pt(6 if style_name == "Heading 1" else 4)
        style.paragraph_format.keep_with_next = True

    for style_name in ("List Bullet",):
        style = doc.styles[style_name]
        set_style_font(style, 10.5, BODY_EAST, BODY_ASCII, color=INK)

    build_header_footer(section)
    build_cover(doc)
    build_body(doc)

    doc.save(OUT_DOCX)
    print(f"REPORT_SAVED {OUT_DOCX}")


if __name__ == "__main__":
    main()
