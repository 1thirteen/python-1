"""
aes_file.py
===========
面向文件的加解密封装：定义密文文件格式、密钥派生与完整性校验。

密文文件格式（自描述容器，共 46 字节文件头 + 密文 + 可选的 32 字节校验码）

    +--------+---------+------+----------+-----+------------+-------+------+-----+
    | magic  | version | mode | key_size | kdf | iterations | flags | salt | iv  |
    | 5 字节 |  1 字节 | 1字节|  1 字节  |1字节|   4 字节   | 1字节 | 16B  | 16B |
    +--------+---------+------+----------+-----+------------+-------+------+-----+
    |                         ciphertext（密文）                                 |
    +---------------------------------------------------------------------------+
    |                    HMAC-SHA256（32 字节，flags 第 0 位置位时存在）           |
    +---------------------------------------------------------------------------+

字段含义
    magic       固定为 b"AESPY"，用于识别本程序生成的密文文件
    version     格式版本号，当前为 1
    mode        分组模式编号：1=ECB 2=CBC 3=CFB 4=OFB 5=CTR
    key_size    AES 密钥字节数：16 / 24 / 32
    kdf         密钥来源：0 = 直接使用十六进制密钥，1 = 由口令经 PBKDF2 派生
    iterations  PBKDF2 迭代次数，kdf=0 时无意义
    flags       位标志，bit0 表示文件尾部附带 HMAC-SHA256
    salt        PBKDF2 盐值，16 字节随机数，kdf=0 时全 0
    iv          初始向量，16 字节随机数，ECB 模式全 0

把模式、盐、IV 等信息写进文件头，解密时只需要"同一个密钥 + 密文文件"
即可自动还原参数，这正是任务要求中"基于相同的密钥能正确解密密文文件"的实现基础。
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import struct
import time
from typing import Callable, Optional

from aes_cipher import (
    AesError,
    AuthenticationError,
    OperationCancelled,
    MODE_IDS,
    MODES,
    decrypt_bytes,
    encrypt_bytes,
    mode_from_id,
)
from aes_core import SUPPORTED_KEY_SIZES

__all__ = [
    "MAGIC",
    "HEADER_SIZE",
    "DEFAULT_ITERATIONS",
    "MAX_FILE_SIZE",
    "FileHeader",
    "peek_header",
    "sha256_file",
    "encrypt_file",
    "decrypt_file",
]

#: 文件识别魔数
MAGIC = b"AESPY"

#: 当前文件格式版本
VERSION = 1

#: 文件头结构（大端字节序，无对齐填充）
_HEADER = struct.Struct(">5sBBBBIB16s16s")
HEADER_SIZE = _HEADER.size  # 46 字节

#: PBKDF2 默认迭代次数
DEFAULT_ITERATIONS = 200_000

#: 纯 Python 实现的性能上限保护，超过该大小直接给出提示
MAX_FILE_SIZE = 64 * 1024 * 1024

Progress = Optional[Callable[[float], None]]
StopCheck = Optional[Callable[[], bool]]


class FileHeader:
    """密文文件头的解析结果。"""

    __slots__ = ("version", "mode", "key_size", "kdf", "iterations", "flags",
                 "salt", "iv")

    def __init__(self, version: int, mode: str, key_size: int, kdf: int,
                 iterations: int, flags: int, salt: bytes, iv: bytes):
        self.version = version
        self.mode = mode
        self.key_size = key_size
        self.kdf = kdf
        self.iterations = iterations
        self.flags = flags
        self.salt = salt
        self.iv = iv

    @property
    def has_hmac(self) -> bool:
        return bool(self.flags & 0x01)

    @property
    def kdf_name(self) -> str:
        return "PBKDF2 口令派生" if self.kdf == 1 else "原始密钥"

    @property
    def aes_name(self) -> str:
        return f"AES-{self.key_size * 8}"

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "mode": self.mode,
            "key_size": self.key_size,
            "aes": self.aes_name,
            "kdf": self.kdf_name,
            "iterations": self.iterations,
            "has_hmac": self.has_hmac,
            "salt": self.salt.hex(),
            "iv": self.iv.hex(),
        }

    def __repr__(self) -> str:  # pragma: no cover - 调试输出
        return (f"<FileHeader {self.aes_name} {self.mode} {self.kdf_name} "
                f"hmac={self.has_hmac}>")


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def sha256_file(path: str, chunk_size: int = 1 << 20) -> str:
    """计算文件的 SHA-256 摘要，用于验证解密结果是否与原文一致。"""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _emit(progress: Progress, percent: float) -> None:
    if progress is not None:
        progress(max(0.0, min(100.0, percent)))


def _check_stop(should_stop: StopCheck) -> None:
    if should_stop is not None and should_stop():
        raise OperationCancelled("操作已被用户取消")


def _read_file(path: str) -> bytes:
    size = os.path.getsize(path)
    if size > MAX_FILE_SIZE:
        raise AesError(
            f"文件大小 {size / 1048576:.1f} MB 超过本程序的处理上限 "
            f"{MAX_FILE_SIZE / 1048576:.0f} MB（纯 Python 实现性能有限）"
        )
    with open(path, "rb") as handle:
        return handle.read()


def _write_file(path: str, data: bytes) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)


def peek_header(path: str) -> FileHeader:
    """只读取并解析文件头，不加载整个密文（供界面预览参数使用）。"""
    if not os.path.isfile(path):
        raise AesError(f"文件不存在：{path}")
    if os.path.getsize(path) < HEADER_SIZE:
        raise AesError("文件长度不足，不是本程序生成的密文文件")
    with open(path, "rb") as handle:
        raw = handle.read(HEADER_SIZE)
    return _parse_header(raw)


def _parse_header(raw: bytes) -> FileHeader:
    magic, version, mode_id, key_size, kdf, iterations, flags, salt, iv = \
        _HEADER.unpack(raw)
    if magic != MAGIC:
        raise AesError("文件头标识不匹配，不是本程序生成的密文文件")
    if version != VERSION:
        raise AesError(f"不支持的文件格式版本：{version}")
    if key_size not in SUPPORTED_KEY_SIZES:
        raise AesError(f"文件头中的密钥长度非法：{key_size}")
    try:
        mode = mode_from_id(mode_id)
    except AesError:
        raise AesError(f"文件头中的分组模式非法：{mode_id}") from None
    return FileHeader(version, mode, key_size, kdf, iterations, flags, salt, iv)


# ---------------------------------------------------------------------------
# 密钥处理
# ---------------------------------------------------------------------------
def _derive_from_passphrase(passphrase: str, salt: bytes, iterations: int,
                            key_size: int) -> tuple[bytes, bytes]:
    """
    口令 → (加密密钥, 校验密钥)。

    PBKDF2-HMAC-SHA256 一次派生出 key_size + 32 字节：
    前 key_size 字节作为 AES 密钥，后 32 字节作为 HMAC 密钥，
    这样可以做到"加密密钥与校验密钥相互独立"。
    """
    if iterations < 10_000:
        raise AesError("PBKDF2 迭代次数过低，至少需要 10000 次")
    material = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        iterations,
        dklen=key_size + 32,
    )
    return material[:key_size], material[key_size:]


def _mac_key_from_raw_key(key: bytes) -> bytes:
    """由原始密钥确定性地导出校验密钥（不引入随机盐，保证可复现）。"""
    return hmac.new(key, b"AESPY-MAC-KEY", hashlib.sha256).digest()


def _parse_hex_key(key_hex: str) -> bytes:
    text = "".join(key_hex.split()).lower()
    try:
        key = bytes.fromhex(text)
    except ValueError:
        raise AesError("十六进制密钥格式不正确，只能包含 0-9 / a-f 字符") from None
    if len(key) not in SUPPORTED_KEY_SIZES:
        raise AesError(
            f"十六进制密钥必须对应 16/24/32 字节（即 32/48/64 个十六进制字符），"
            f"当前为 {len(key)} 字节"
        )
    return key


def _compute_mac(mac_key: bytes, header: bytes, ciphertext: bytes) -> bytes:
    return hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# 加密
# ---------------------------------------------------------------------------
def encrypt_file(src_path: str,
                 dst_path: str,
                 passphrase: Optional[str] = None,
                 key_hex: Optional[str] = None,
                 mode: str = "CBC",
                 key_size: int = 32,
                 iterations: int = DEFAULT_ITERATIONS,
                 use_hmac: bool = True,
                 progress: Progress = None,
                 should_stop: StopCheck = None) -> dict:
    """
    加密文件：读取明文文件，按指定参数加密并写出自描述的密文文件。

    参数
    ----
    src_path    : 明文文件路径
    dst_path    : 密文输出路径
    passphrase  : 口令（与 key_hex 二选一），经 PBKDF2 派生密钥
    key_hex     : 十六进制原始密钥（与 passphrase 二选一）
    mode        : 分组模式，默认 CBC
    key_size    : AES 密钥字节数，仅在口令模式下有效
    iterations  : PBKDF2 迭代次数
    use_hmac    : 是否在文件尾部追加 HMAC-SHA256 完整性校验码
    progress    : 进度回调，参数为 0~100 的百分比
    should_stop : 返回 True 时中止操作

    返回
    ----
    dict：包含耗时、大小、摘要等统计信息，供界面展示。
    """
    started = time.perf_counter()
    mode = mode.upper()
    if mode not in MODES:
        raise AesError(f"不支持的分组模式：{mode}")
    if not os.path.isfile(src_path):
        raise AesError(f"明文文件不存在：{src_path}")
    if os.path.abspath(src_path) == os.path.abspath(dst_path):
        raise AesError("输出文件不能与输入文件相同")

    # 1) 读取明文
    _emit(progress, 2)
    plaintext = _read_file(src_path)
    _emit(progress, 8)
    _check_stop(should_stop)

    # 2) 准备密钥
    salt = secrets.token_bytes(16)
    if key_hex:
        enc_key = _parse_hex_key(key_hex)
        key_size = len(enc_key)
        mac_key = _mac_key_from_raw_key(enc_key)
        kdf_flag = 0
        iterations_used = 0
        salt = bytes(16)
        key_source = "原始密钥"
    else:
        if not passphrase:
            raise AesError("请填写口令或十六进制密钥")
        if key_size not in SUPPORTED_KEY_SIZES:
            raise AesError(f"不支持的 AES 密钥长度：{key_size} 字节")
        enc_key, mac_key = _derive_from_passphrase(
            passphrase, salt, iterations, key_size)
        kdf_flag = 1
        iterations_used = iterations
        key_source = "PBKDF2 口令派生"
    _emit(progress, 12)
    _check_stop(should_stop)

    # 3) 生成 IV 并组装文件头
    iv = bytes(16) if mode == "ECB" else secrets.token_bytes(16)
    header = _HEADER.pack(
        MAGIC, VERSION, MODE_IDS[mode], key_size, kdf_flag,
        iterations_used, 0x01 if use_hmac else 0x00, salt, iv,
    )

    # 4) 加密正文
    ciphertext = encrypt_bytes(
        enc_key, plaintext, mode, None if mode == "ECB" else iv,
        progress=lambda done, total: _emit(progress, 12 + 78 * done / max(total, 1)),
        should_stop=should_stop,
    )
    _emit(progress, 90)
    _check_stop(should_stop)

    # 5) 追加完整性校验码并写文件
    mac = _compute_mac(mac_key, header, ciphertext) if use_hmac else b""
    blob = header + ciphertext + mac
    _write_file(dst_path, blob)
    _emit(progress, 100)

    return {
        "operation": "encrypt",
        "src": src_path,
        "dst": dst_path,
        "mode": mode,
        "aes": f"AES-{key_size * 8}",
        "key_source": key_source,
        "iterations": iterations_used,
        "has_hmac": bool(use_hmac),
        "plaintext_size": len(plaintext),
        "ciphertext_size": len(blob),
        "header_size": HEADER_SIZE,
        "elapsed": time.perf_counter() - started,
        "sha256_src": hashlib.sha256(plaintext).hexdigest(),
        "sha256_dst": hashlib.sha256(blob).hexdigest(),
        "iv": iv.hex(),
        "salt": salt.hex(),
    }


# ---------------------------------------------------------------------------
# 解密
# ---------------------------------------------------------------------------
def decrypt_file(src_path: str,
                 dst_path: str,
                 passphrase: Optional[str] = None,
                 key_hex: Optional[str] = None,
                 progress: Progress = None,
                 should_stop: StopCheck = None) -> dict:
    """
    解密文件：读取自描述密文文件，自动还原算法参数并解密。

    模式、密钥长度、盐值、IV 全部来自文件头，因此解密方
    只需要提供"同一个密钥"即可，无需手工回忆加密时的设置。
    """
    started = time.perf_counter()
    if not os.path.isfile(src_path):
        raise AesError(f"密文文件不存在：{src_path}")
    if os.path.abspath(src_path) == os.path.abspath(dst_path):
        raise AesError("输出文件不能与输入文件相同")

    # 1) 读取整个文件并解析文件头
    _emit(progress, 2)
    blob = _read_file(src_path)
    if len(blob) < HEADER_SIZE:
        raise AesError("文件长度不足，不是本程序生成的密文文件")
    header_raw = blob[:HEADER_SIZE]
    header = _parse_header(header_raw)
    _emit(progress, 8)
    _check_stop(should_stop)

    mac_len = 32 if header.has_hmac else 0
    if len(blob) < HEADER_SIZE + mac_len:
        raise AesError("密文文件已被截断，数据不完整")
    ciphertext = blob[HEADER_SIZE:len(blob) - mac_len] if mac_len else blob[HEADER_SIZE:]
    mac_expected = blob[len(blob) - mac_len:] if mac_len else b""

    # 2) 还原密钥
    if header.kdf == 1:
        if not passphrase:
            raise AesError("该文件使用口令派生密钥，请填写正确的口令")
        enc_key, mac_key = _derive_from_passphrase(
            passphrase, header.salt, header.iterations, header.key_size)
        key_source = "PBKDF2 口令派生"
    else:
        if not key_hex:
            raise AesError("该文件使用原始密钥，请输入对应的十六进制密钥")
        enc_key = _parse_hex_key(key_hex)
        if len(enc_key) != header.key_size:
            raise AesError(
                f"密钥长度不匹配：文件要求 {header.key_size} 字节，"
                f"当前为 {len(enc_key)} 字节"
            )
        mac_key = _mac_key_from_raw_key(enc_key)
        key_source = "原始密钥"
    _emit(progress, 12)
    _check_stop(should_stop)

    # 3) 先验证完整性，再解密（先验后解，避免对伪造数据做无谓运算）
    if header.has_hmac:
        if not hmac.compare_digest(mac_expected, _compute_mac(mac_key, header_raw, ciphertext)):
            raise AuthenticationError(
                "完整性校验失败：密钥不正确，或密文文件已被篡改/损坏")
    _check_stop(should_stop)

    # 4) 解密正文
    plaintext = decrypt_bytes(
        enc_key, ciphertext, header.mode,
        None if header.mode == "ECB" else header.iv,
        progress=lambda done, total: _emit(progress, 12 + 80 * done / max(total, 1)),
        should_stop=should_stop,
    )
    _emit(progress, 94)
    _check_stop(should_stop)

    # 5) 写回明文
    _write_file(dst_path, plaintext)
    _emit(progress, 100)

    return {
        "operation": "decrypt",
        "src": src_path,
        "dst": dst_path,
        "mode": header.mode,
        "aes": header.aes_name,
        "key_source": key_source,
        "iterations": header.iterations,
        "has_hmac": header.has_hmac,
        "plaintext_size": len(plaintext),
        "ciphertext_size": len(blob),
        "header_size": HEADER_SIZE,
        "elapsed": time.perf_counter() - started,
        "sha256_src": hashlib.sha256(blob).hexdigest(),
        "sha256_dst": hashlib.sha256(plaintext).hexdigest(),
        "iv": header.iv.hex(),
        "salt": header.salt.hex(),
    }
