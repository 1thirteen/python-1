"""
tools/build_package.py
======================
生成提交用的两个压缩包，报告与代码严格分开：

    AES加解密算法_程序设计报告.zip   仅包含课程报告文档
    AES加解密算法_代码.zip           仅包含源代码、测试、示例数据、工具与 README

运行（项目根目录）：
    python tools/build_package.py
"""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

REPORT_DOCX = "AES加解密算法_程序设计报告.docx"
REPORT_ARCHIVE = ROOT / "AES加解密算法_程序设计报告.zip"
CODE_ARCHIVE = ROOT / "AES加解密算法_代码.zip"

#: 报告压缩包内容（只放报告，不放代码）
REPORT_FILES = [
    REPORT_DOCX,
]

#: 代码压缩包内容（不放报告）
CODE_FILES = [
    "aes_core.py",
    "aes_cipher.py",
    "aes_file.py",
    "aes_gui.py",
    "aes_cli.py",
    "tests/test_aes.py",
    "samples/plaintext.txt",
    "samples/plaintext.txt.aes",
    "docs/运行结果-1-加密.png",
    "docs/运行结果-2-解密.png",
    "docs/运行结果-3-密钥错误.png",
    "tools/capture_demo.py",
    "tools/build_report.py",
    "tools/build_package.py",
    "README.md",
    ".gitignore",
]


def build_archive(archive: Path, files: list[str]) -> list[tuple[str, int]]:
    """按相对路径把文件写入 ZIP，返回 (文件名, 原始字节数) 清单。"""
    missing = [rel for rel in files if not (ROOT / rel).is_file()]
    if missing:
        raise FileNotFoundError("缺少要打包的文件：" + "、".join(missing))

    entries: list[tuple[str, int]] = []
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in files:
            src = ROOT / rel
            data = src.read_bytes()
            info = zipfile.ZipInfo.from_file(src, arcname=rel)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data, compresslevel=9)
            entries.append((rel, len(data)))
    return entries


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def print_archive(title: str, archive: Path, entries: list[tuple[str, int]]) -> None:
    size = archive.stat().st_size
    print(f"\n[{title}] {archive.name}  ({size:,} 字节, {len(entries)} 个文件)")
    for rel, raw in entries:
        print(f"  - {rel}  ({raw:,} B)")
    print(f"  SHA-256: {sha256_of(archive)}")


def main() -> None:
    report_entries = build_archive(REPORT_ARCHIVE, REPORT_FILES)
    code_entries = build_archive(CODE_ARCHIVE, CODE_FILES)

    # 校验：两个压缩包内容互不交叉
    report_names = {rel for rel, _ in report_entries}
    code_names = {rel for rel, _ in code_entries}
    assert REPORT_DOCX in report_names
    assert REPORT_DOCX not in code_names, "代码压缩包中不应包含报告"
    assert not any(name.endswith(".zip") for name in code_names | report_names)

    print_archive("报告压缩包", REPORT_ARCHIVE, report_entries)
    print_archive("代码压缩包", CODE_ARCHIVE, code_entries)

    # 校验压缩包完整性
    for archive in (REPORT_ARCHIVE, CODE_ARCHIVE):
        with zipfile.ZipFile(archive) as zf:
            bad = zf.testzip()
            if bad is not None:
                raise RuntimeError(f"{archive.name} 校验失败：{bad}")
    print("\nDONE: 两个压缩包已生成并通过完整性校验（报告与代码分开）。")


if __name__ == "__main__":
    main()
