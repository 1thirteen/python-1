"""
aes_cli.py
==========
AES 文件加解密的命令行入口（字符界面）。

图形界面适合演示，命令行更适合批量处理与自动化测试。
两个入口共用 aes_file / aes_cipher / aes_core 这一套核心代码。

示例
----
    # 用口令加密（默认 AES-256 / CBC）
    python aes_cli.py encrypt -i samples/plaintext.txt -o samples/plaintext.txt.aes -p 我的口令

    # 解密
    python aes_cli.py decrypt -i samples/plaintext.txt.aes -o samples/plaintext.dec.txt -p 我的口令

    # 指定 AES-128、CTR 模式
    python aes_cli.py encrypt -i a.txt -o a.aes -p 123 --bits 128 --mode CTR

    # 使用 16 字节十六进制原始密钥
    python aes_cli.py encrypt -i a.txt -o a.aes -k 00112233445566778899aabbccddeeff

    # 查看密文文件头信息
    python aes_cli.py info -i samples/plaintext.txt.aes
"""

from __future__ import annotations

import argparse
import os
import sys

from aes_cipher import MODES, AesError
from aes_file import decrypt_file, encrypt_file, peek_header, sha256_file


def _fmt_size(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / 1024 / 1024:.2f} MB"


def _make_progress(quiet: bool):
    if quiet:
        return None

    state = {"last": -10.0}

    def progress(percent: float) -> None:
        if percent - state["last"] >= 10 or percent >= 100:
            state["last"] = percent
            bar = "█" * int(percent / 5) + "░" * (20 - int(percent / 5))
            sys.stdout.write(f"\r    进度 [{bar}] {percent:5.1f}%")
            sys.stdout.flush()
            if percent >= 100:
                sys.stdout.write("\n")

    return progress


def _print_result(result: dict) -> None:
    action = "加密" if result["operation"] == "encrypt" else "解密"
    print(f"    {action}完成")
    print(f"    算法      : {result['aes']} / {result['mode']} / {result['key_source']}")
    print(f"    文件大小  : {_fmt_size(result['ciphertext_size'])} → "
          f"{_fmt_size(result['plaintext_size'])}")
    print(f"    耗时      : {result['elapsed']:.3f} 秒")
    print(f"    IV        : {result['iv']}")
    print(f"    输入摘要  : {result['sha256_src']}")
    print(f"    输出摘要  : {result['sha256_dst']}")
    print(f"    输出文件  : {result['dst']}")


def cmd_encrypt(args: argparse.Namespace) -> int:
    if not args.password and not args.key_hex:
        print("错误：请用 -p 指定口令，或用 -k 指定十六进制密钥", file=sys.stderr)
        return 2
    if args.password and args.key_hex:
        print("错误：-p 与 -k 只能二选一", file=sys.stderr)
        return 2
    if os.path.exists(args.output) and not args.force:
        print(f"错误：输出文件已存在（加 -f 覆盖）：{args.output}", file=sys.stderr)
        return 2

    print(f"  加密 {args.input} → {args.output}")
    result = encrypt_file(
        args.input, args.output,
        passphrase=args.password,
        key_hex=args.key_hex,
        mode=args.mode,
        key_size=args.bits // 8,
        iterations=args.iterations,
        use_hmac=not args.no_hmac,
        progress=_make_progress(args.quiet),
    )
    _print_result(result)
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    if not args.password and not args.key_hex:
        print("错误：请用 -p 指定口令，或用 -k 指定十六进制密钥", file=sys.stderr)
        return 2
    if os.path.exists(args.output) and not args.force:
        print(f"错误：输出文件已存在（加 -f 覆盖）：{args.output}", file=sys.stderr)
        return 2

    header = peek_header(args.input)
    print(f"  解密 {args.input} → {args.output}")
    print(f"    文件头    : {header.aes_name} / {header.mode} / {header.kdf_name}")
    result = decrypt_file(
        args.input, args.output,
        passphrase=args.password,
        key_hex=args.key_hex,
        progress=_make_progress(args.quiet),
    )
    _print_result(result)

    # 如果同名明文文件还在，顺带做一次完整性对比
    original = args.input[:-4] if args.input.lower().endswith(".aes") else None
    if original and os.path.isfile(original):
        same = sha256_file(original) == sha256_file(args.output)
        print(f"    原文对比  : {'一致 ✓' if same else '不一致 ✗'}（{os.path.basename(original)}）")
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    header = peek_header(args.input)
    print(f"  密文文件：{args.input}")
    print(f"    格式版本  : {header.version}")
    print(f"    算法      : {header.aes_name}")
    print(f"    分组模式  : {header.mode}")
    print(f"    密钥来源  : {header.kdf_name}")
    if header.kdf == 1:
        print(f"    迭代次数  : {header.iterations:,}")
        print(f"    盐值 salt : {header.salt.hex()}")
    print(f"    IV        : {header.iv.hex()}")
    print(f"    完整性校验: {'HMAC-SHA256' if header.has_hmac else '无'}")
    print(f"    文件大小  : {_fmt_size(os.path.getsize(args.input))}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aes_cli.py",
        description="AES 文件加解密工具（命令行版）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("-i", "--input", required=True, help="输入文件")
        p.add_argument("-o", "--output", required=True, help="输出文件")
        p.add_argument("-p", "--password", help="文本口令（经 PBKDF2 派生密钥）")
        p.add_argument("-k", "--key-hex", help="十六进制原始密钥，32/48/64 个字符")
        p.add_argument("-f", "--force", action="store_true", help="覆盖已存在的输出文件")
        p.add_argument("-q", "--quiet", action="store_true", help="不显示进度条")

    p_enc = sub.add_parser("encrypt", help="加密文件")
    add_common(p_enc)
    p_enc.add_argument("-m", "--mode", default="CBC", choices=MODES, help="分组模式，默认 CBC")
    p_enc.add_argument("-b", "--bits", type=int, default=256, choices=(128, 192, 256),
                       help="AES 密钥位数，默认 256")
    p_enc.add_argument("--iterations", type=int, default=200_000,
                       help="PBKDF2 迭代次数，默认 200000")
    p_enc.add_argument("--no-hmac", action="store_true", help="不生成完整性校验码")
    p_enc.set_defaults(func=cmd_encrypt)

    p_dec = sub.add_parser("decrypt", help="解密文件")
    add_common(p_dec)
    p_dec.set_defaults(func=cmd_decrypt)

    p_info = sub.add_parser("info", help="查看密文文件头信息")
    p_info.add_argument("-i", "--input", required=True, help="密文文件")
    p_info.set_defaults(func=cmd_info)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except AesError as exc:
        print(f"\n错误：{exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"\n文件错误：{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n已取消", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
