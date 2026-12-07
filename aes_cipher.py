"""
aes_cipher.py
=============
在 AES 分组密码（aes_core.AES）之上实现分组工作模式与填充方案。

AES 只能加密固定 16 字节的分组，要加密任意长度的文件必须配合"工作模式"。
本模块实现课程涉及的 5 种常见模式：

    ECB  电子密码本模式   —— 各分组独立加密，相同明文块产生相同密文块，安全性最低
    CBC  密码分组链接模式 —— 先与前一个密文块异或再加密，需要初始向量 IV，最常用
    CFB  密码反馈模式     —— 把 AES 当作流密码使用，密文反馈
    OFB  输出反馈模式     —— 密钥流由 AES 迭代产生，与明文长度无关
    CTR  计数器模式       —— 加密计数值产生密钥流，可并行、可随机访问

其中 CBC / ECB 属于"分组模式"，必须用 PKCS#7 填充把明文补齐到 16 的整数倍；
CFB / OFB / CTR 实际按流的方式工作，密文与明文等长，不需要填充。
"""

from __future__ import annotations

from typing import Callable, Optional

from aes_core import AES, BLOCK_SIZE

__all__ = [
    "AesError",
    "AuthenticationError",
    "OperationCancelled",
    "MODES",
    "MODE_IDS",
    "STREAM_MODES",
    "MODE_DESCRIPTIONS",
    "mode_from_id",
    "pkcs7_pad",
    "pkcs7_unpad",
    "encrypt_bytes",
    "decrypt_bytes",
]


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------
class AesError(Exception):
    """AES 加解密过程中的通用错误。"""


class AuthenticationError(AesError):
    """完整性校验失败：密钥错误或密文被篡改。"""


class OperationCancelled(AesError):
    """用户主动取消操作。"""


# ---------------------------------------------------------------------------
# 模式常量
# ---------------------------------------------------------------------------
MODES = ("CBC", "ECB", "CFB", "OFB", "CTR")

#: 写入文件头时使用的模式编号（稳定编号，不可随意更改）
MODE_IDS = {"ECB": 1, "CBC": 2, "CFB": 3, "OFB": 4, "CTR": 5}

#: 不需要 PKCS#7 填充的流式模式
STREAM_MODES = frozenset({"CFB", "OFB", "CTR"})

MODE_DESCRIPTIONS = {
    "CBC": "密码分组链接：最常用，需随机 IV，相同明文加密结果不同",
    "ECB": "电子密码本：相同明文块产生相同密文块，仅用于教学演示",
    "CFB": "密码反馈：把 AES 当作流密码，密文与明文等长",
    "OFB": "输出反馈：密钥流独立于明文，适合噪声信道",
    "CTR": "计数器：可并行、可随机访问，性能最好",
}


def mode_from_id(mode_id: int) -> str:
    """把文件头中的模式编号还原成模式名称。"""
    for name, value in MODE_IDS.items():
        if value == mode_id:
            return name
    raise AesError(f"未知的分组模式编号：{mode_id}")


# ---------------------------------------------------------------------------
# PKCS#7 填充
# ---------------------------------------------------------------------------
def pkcs7_pad(data: bytes) -> bytes:
    """
    PKCS#7 填充：缺 n 个字节就补 n 个值为 n 的字节。

    即使明文长度恰好是 16 的整数倍，也要额外补一整块 0x10，
    这样解密时才能无歧义地去掉填充。
    """
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes) -> bytes:
    """去掉 PKCS#7 填充，并在填充非法时抛错（通常意味着密钥不对）。"""
    if not data or len(data) % BLOCK_SIZE != 0:
        raise AesError("密文长度不是分组长度的整数倍，文件可能已损坏")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise AesError("PKCS#7 填充不合法，密钥可能不正确")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise AesError("PKCS#7 填充不合法，密钥可能不正确")
    return data[:-pad_len]


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------
def _report(progress: Optional[Callable[[int, int], None]],
            done: int, total: int, step: int) -> None:
    """按固定步长回调进度，避免每处理一个分组都触发一次界面刷新。"""
    if progress is not None and (done % step == 0 or done >= total):
        progress(done, total)


def _check_stop(should_stop: Optional[Callable[[], bool]]) -> None:
    if should_stop is not None and should_stop():
        raise OperationCancelled("操作已被用户取消")


def _blocks(data: bytes):
    """把数据切成 16 字节的块依次产出。"""
    for offset in range(0, len(data), BLOCK_SIZE):
        yield data[offset:offset + BLOCK_SIZE]


def _inc_counter(counter: bytearray) -> None:
    """CTR 模式的计数器自增（128 位大端加一）。"""
    for i in range(BLOCK_SIZE - 1, -1, -1):
        counter[i] = (counter[i] + 1) & 0xFF
        if counter[i]:
            return


# ---------------------------------------------------------------------------
# 加密
# ---------------------------------------------------------------------------
def encrypt_bytes(key: bytes,
                  plaintext: bytes,
                  mode: str = "CBC",
                  iv: Optional[bytes] = None,
                  progress: Optional[Callable[[int, int], None]] = None,
                  should_stop: Optional[Callable[[], bool]] = None) -> bytes:
    """
    用指定模式加密一段数据，返回密文。

    参数
    ----
    key        : 16/24/32 字节密钥
    plaintext  : 明文
    mode       : CBC / ECB / CFB / OFB / CTR
    iv         : 初始向量；除 ECB 外必填，长度必须为 16 字节
    progress   : 进度回调 progress(已处理字节, 总字节)
    should_stop: 取消检查回调，返回 True 时抛出 OperationCancelled
    """
    mode = mode.upper()
    if mode not in MODES:
        raise AesError(f"不支持的分组模式：{mode}")

    aes = AES(key)
    stream = mode in STREAM_MODES

    if stream or mode == "CBC":
        if iv is None or len(iv) != BLOCK_SIZE:
            raise AesError(f"{mode} 模式需要 16 字节的初始向量 IV")
        iv = bytes(iv)

    data = plaintext if stream else pkcs7_pad(plaintext)
    total_blocks = len(data) // BLOCK_SIZE
    step = max(1, total_blocks // 200)
    out = bytearray()

    if mode == "ECB":
        for index, block in enumerate(_blocks(data), 1):
            _check_stop(should_stop)
            out += aes.encrypt_block(block)
            _report(progress, index * BLOCK_SIZE, len(data), step)

    elif mode == "CBC":
        prev = iv
        for index, block in enumerate(_blocks(data), 1):
            _check_stop(should_stop)
            mixed = bytes(a ^ b for a, b in zip(block, prev))
            prev = aes.encrypt_block(mixed)
            out += prev
            _report(progress, index * BLOCK_SIZE, len(data), step)

    elif mode == "CFB":
        prev = iv
        for index, block in enumerate(_blocks(data), 1):
            _check_stop(should_stop)
            keystream = aes.encrypt_block(prev)
            prev = bytes(a ^ b for a, b in zip(block, keystream))
            out += prev
            _report(progress, index * BLOCK_SIZE, len(data), step)

    elif mode == "OFB":
        stream_block = aes.encrypt_block(iv)
        for index, block in enumerate(_blocks(data), 1):
            _check_stop(should_stop)
            out += bytes(a ^ b for a, b in zip(block, stream_block))
            stream_block = aes.encrypt_block(stream_block)
            _report(progress, index * BLOCK_SIZE, len(data), step)

    else:  # CTR
        counter = bytearray(iv)
        for index, block in enumerate(_blocks(data), 1):
            _check_stop(should_stop)
            keystream = aes.encrypt_block(bytes(counter))
            out += bytes(a ^ b for a, b in zip(block, keystream))
            _inc_counter(counter)
            _report(progress, index * BLOCK_SIZE, len(data), step)

    return bytes(out)


# ---------------------------------------------------------------------------
# 解密
# ---------------------------------------------------------------------------
def decrypt_bytes(key: bytes,
                  ciphertext: bytes,
                  mode: str = "CBC",
                  iv: Optional[bytes] = None,
                  progress: Optional[Callable[[int, int], None]] = None,
                  should_stop: Optional[Callable[[], bool]] = None) -> bytes:
    """用指定模式解密数据，返回明文（自动去掉 PKCS#7 填充）。"""
    mode = mode.upper()
    if mode not in MODES:
        raise AesError(f"不支持的分组模式：{mode}")

    aes = AES(key)
    stream = mode in STREAM_MODES

    if stream or mode == "CBC":
        if iv is None or len(iv) != BLOCK_SIZE:
            raise AesError(f"{mode} 模式需要 16 字节的初始向量 IV")
        iv = bytes(iv)

    if not stream and len(ciphertext) % BLOCK_SIZE != 0:
        raise AesError("密文长度不是分组长度的整数倍，文件可能已损坏")

    total_blocks = len(ciphertext) // BLOCK_SIZE
    step = max(1, total_blocks // 200)
    out = bytearray()

    if mode == "ECB":
        for index, block in enumerate(_blocks(ciphertext), 1):
            _check_stop(should_stop)
            out += aes.decrypt_block(block)
            _report(progress, index * BLOCK_SIZE, len(ciphertext), step)

    elif mode == "CBC":
        prev = iv
        for index, block in enumerate(_blocks(ciphertext), 1):
            _check_stop(should_stop)
            out += bytes(a ^ b for a, b in zip(aes.decrypt_block(block), prev))
            prev = block
            _report(progress, index * BLOCK_SIZE, len(ciphertext), step)

    elif mode == "CFB":
        prev = iv
        for index, block in enumerate(_blocks(ciphertext), 1):
            _check_stop(should_stop)
            keystream = aes.encrypt_block(prev)
            out += bytes(a ^ b for a, b in zip(block, keystream))
            prev = block
            _report(progress, index * BLOCK_SIZE, len(ciphertext), step)

    elif mode == "OFB":
        stream_block = aes.encrypt_block(iv)
        for index, block in enumerate(_blocks(ciphertext), 1):
            _check_stop(should_stop)
            out += bytes(a ^ b for a, b in zip(block, stream_block))
            stream_block = aes.encrypt_block(stream_block)
            _report(progress, index * BLOCK_SIZE, len(ciphertext), step)

    else:  # CTR
        counter = bytearray(iv)
        for index, block in enumerate(_blocks(ciphertext), 1):
            _check_stop(should_stop)
            keystream = aes.encrypt_block(bytes(counter))
            out += bytes(a ^ b for a, b in zip(block, keystream))
            _inc_counter(counter)
            _report(progress, index * BLOCK_SIZE, len(ciphertext), step)

    return bytes(out) if stream else pkcs7_unpad(bytes(out))
