"""
aes_core.py
===========
AES（Advanced Encryption Standard，高级加密标准）分组密码算法的纯 Python 实现。

支持 AES-128 / AES-192 / AES-256 三种密钥长度，仅依赖 Python 标准库，
可以直接在任意 Python 3.8+ 环境中运行，无需安装第三方密码库。

实现严格遵循 FIPS-197 标准，包含四个基本变换：
    SubBytes    字节替换（S 盒非线性替换）
    ShiftRows   行移位
    MixColumns  列混淆（GF(2^8) 上的线性变换）
    AddRoundKey 轮密钥加
以及密钥扩展（Key Expansion）过程。

状态（State）表示方式
---------------------
AES 的状态是一个 4x4 的字节矩阵，按列优先映射自 16 字节输入块。
为提升运行效率，本实现把状态压平成长度为 16 的列表，下标 i 满足：
    行 row = i % 4,  列 col = i // 4
即 state[i] 与输入块的第 i 个字节一一对应，这样 ShiftRows 可以退化成
单纯的下标重排，避免二维数组带来的额外开销。
"""

from __future__ import annotations

__all__ = ["BLOCK_SIZE", "AES", "SBOX", "INV_SBOX", "key_sizes_of"]

#: AES 分组长度固定为 128 位（16 字节）
BLOCK_SIZE = 16

#: AES 支持的密钥长度（字节）：128 / 192 / 256 位
SUPPORTED_KEY_SIZES = (16, 24, 32)


# ---------------------------------------------------------------------------
# 一、GF(2^8) 有限域运算
# ---------------------------------------------------------------------------
def _xtime(a: int) -> int:
    """有限域 GF(2^8) 上乘以 2（即 x 的一次方），不可约多项式为 0x11B。"""
    a <<= 1
    if a & 0x100:
        a = (a ^ 0x1B) & 0xFF
    return a


def _gmul(a: int, b: int) -> int:
    """有限域 GF(2^8) 上的乘法（俄罗斯农民乘法），用于构造列混淆的乘法表。"""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _build_sboxes() -> tuple[list[int], list[int]]:
    """
    用「生成元 + 仿射变换」的方式现场生成 S 盒与逆 S 盒。

    直接内置两张 256 项的查找表虽然简单，但代码冗长且容易抄错；
    这里利用 GF(2^8) 中 p 与 q 互为乘法逆元、二者同步递推的性质，
    在导入时用十几行代码算出两张表，结果与 FIPS-197 附录给出的表完全一致
    （已由单元测试用 FIPS-197 官方测试向量交叉验证）。
    """
    sbox = [0] * 256
    inv_sbox = [0] * 256
    p = q = 1
    while True:
        # p ← p * 3
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        # q ← q / 3，即 q 始终是 p 在 GF(2^8) 中的乘法逆元
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09

        def _rotl(x: int, shift: int) -> int:
            return ((x << shift) | (x >> (8 - shift))) & 0xFF

        # 仿射变换： x = q ^ rot(q,1) ^ rot(q,2) ^ rot(q,3) ^ rot(q,4)
        x = q ^ _rotl(q, 1) ^ _rotl(q, 2) ^ _rotl(q, 3) ^ _rotl(q, 4)
        x ^= 0x63
        sbox[p] = x
        inv_sbox[x] = p
        if p == 1:
            break
    sbox[0] = 0x63
    inv_sbox[0x63] = 0
    return sbox, inv_sbox


#: S 盒：SubBytes 使用的字节替换表
SBOX, INV_SBOX = _build_sboxes()

#: 列混淆使用的乘法表，以常数因子为键，避免逐字节调用 _gmul
_MUL2 = [_gmul(b, 2) for b in range(256)]
_MUL3 = [_gmul(b, 3) for b in range(256)]
_MUL9 = [_gmul(b, 9) for b in range(256)]
_MUL11 = [_gmul(b, 11) for b in range(256)]
_MUL13 = [_gmul(b, 13) for b in range(256)]
_MUL14 = [_gmul(b, 14) for b in range(256)]

#: 轮常数列，供密钥扩展使用，长度足够 AES-256 使用
_RCON = (
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
    0x6C, 0xD8, 0xAB, 0x4D,
)


# ---------------------------------------------------------------------------
# 二、四个基本变换
# ---------------------------------------------------------------------------
def _sub_bytes(state: list[int]) -> list[int]:
    """SubBytes：逐字节查 S 盒替换。"""
    box = SBOX
    return [box[b] for b in state]


def _inv_sub_bytes(state: list[int]) -> list[int]:
    """InvSubBytes：逐字节查逆 S 盒替换。"""
    box = INV_SBOX
    return [box[b] for b in state]


def _shift_rows(state: list[int]) -> list[int]:
    """ShiftRows：第 r 行循环左移 r 个字节（r = 0,1,2,3）。"""
    return [
        state[0], state[5], state[10], state[15],
        state[4], state[9], state[14], state[3],
        state[8], state[13], state[2], state[7],
        state[12], state[1], state[6], state[11],
    ]


def _inv_shift_rows(state: list[int]) -> list[int]:
    """InvShiftRows：第 r 行循环右移 r 个字节，即 ShiftRows 的逆过程。"""
    return [
        state[0], state[13], state[10], state[7],
        state[4], state[1], state[14], state[11],
        state[8], state[5], state[2], state[15],
        state[12], state[9], state[6], state[3],
    ]


def _mix_columns(state: list[int]) -> list[int]:
    """
    MixColumns：对每一列做 GF(2^8) 上的矩阵乘法。

        [b0]   [02 03 01 01] [a0]
        [b1] = [01 02 03 01] [a1]
        [b2]   [01 01 02 03] [a2]
        [b3]   [03 01 01 02] [a3]
    """
    m2, m3 = _MUL2, _MUL3
    out = [0] * 16
    for c in range(4):
        i = c * 4
        a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
        out[i] = m2[a0] ^ m3[a1] ^ a2 ^ a3
        out[i + 1] = a0 ^ m2[a1] ^ m3[a2] ^ a3
        out[i + 2] = a0 ^ a1 ^ m2[a2] ^ m3[a3]
        out[i + 3] = m3[a0] ^ a1 ^ a2 ^ m2[a3]
    return out


def _inv_mix_columns(state: list[int]) -> list[int]:
    """InvMixColumns：MixColumns 的逆变换，使用 14/11/13/9 系数矩阵。"""
    m9, m11, m13, m14 = _MUL9, _MUL11, _MUL13, _MUL14
    out = [0] * 16
    for c in range(4):
        i = c * 4
        a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
        out[i] = m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3]
        out[i + 1] = m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3]
        out[i + 2] = m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3]
        out[i + 3] = m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3]
    return out


def _add_round_key(state: list[int], round_key: bytes) -> list[int]:
    """AddRoundKey：状态与子密钥逐字节异或。"""
    return [a ^ b for a, b in zip(state, round_key)]


# ---------------------------------------------------------------------------
# 三、AES 分组密码主体
# ---------------------------------------------------------------------------
class AES:
    """
    单个分组（16 字节）的 AES 加解密器。

    参数
    ----
    key : bytes
        密钥，长度必须是 16、24 或 32 字节，分别对应 AES-128 / AES-192 / AES-256。

    属性
    ----
    nk : int, 密钥包含的 32 位字数（4 / 6 / 8）
    nr : int, 加密轮数（10 / 12 / 14）
    """

    __slots__ = ("key", "nk", "nr", "round_keys")

    block_size = BLOCK_SIZE

    def __init__(self, key: bytes):
        key = bytes(key)
        if len(key) not in SUPPORTED_KEY_SIZES:
            raise ValueError(
                f"AES 密钥长度必须是 16/24/32 字节，当前为 {len(key)} 字节"
            )
        self.key = key
        self.nk = len(key) // 4
        # 轮数 Nr = Nk + 6：128 位 → 10 轮，192 位 → 12 轮，256 位 → 14 轮
        self.nr = self.nk + 6
        self.round_keys = self._expand_key()

    # -- 密钥扩展 ---------------------------------------------------------
    def _expand_key(self) -> list[bytes]:
        """
        密钥扩展：把 Nk 个字（每字 4 字节）扩展成 4*(Nr+1) 个字，
        再按轮切分成 Nr+1 个 16 字节的子密钥。
        """
        nk, nr = self.nk, self.nr
        total_words = 4 * (nr + 1)
        w: list[list[int]] = [list(self.key[4 * i:4 * i + 4]) for i in range(nk)]

        for i in range(nk, total_words):
            temp = list(w[i - 1])
            if i % nk == 0:
                # 每 Nk 个字：先 RotWord 循环左移一个字节，再 SubWord 查 S 盒，最后异或轮常数
                temp = temp[1:] + temp[:1]
                temp = [SBOX[b] for b in temp]
                temp[0] ^= _RCON[i // nk - 1]
            elif nk > 6 and i % nk == 4:
                # AES-256 额外多一次 SubWord
                temp = [SBOX[b] for b in temp]
            w.append([w[i - nk][j] ^ temp[j] for j in range(4)])

        return [
            bytes(b for word in w[4 * r:4 * r + 4] for b in word)
            for r in range(nr + 1)
        ]

    # -- 加密 -------------------------------------------------------------
    def encrypt_block(self, block: bytes) -> bytes:
        """加密单个 16 字节分组。"""
        if len(block) != BLOCK_SIZE:
            raise ValueError("AES 分组长度必须是 16 字节")
        rk = self.round_keys
        state = _add_round_key(list(block), rk[0])

        # 主轮：SubBytes → ShiftRows → MixColumns → AddRoundKey
        for r in range(1, self.nr):
            state = _sub_bytes(state)
            state = _shift_rows(state)
            state = _mix_columns(state)
            state = _add_round_key(state, rk[r])

        # 最终轮：省略 MixColumns
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _add_round_key(state, rk[self.nr])
        return bytes(state)

    # -- 解密 -------------------------------------------------------------
    def decrypt_block(self, block: bytes) -> bytes:
        """解密单个 16 字节分组（各步骤严格按加密的逆序执行）。"""
        if len(block) != BLOCK_SIZE:
            raise ValueError("AES 分组长度必须是 16 字节")
        rk = self.round_keys
        state = _add_round_key(list(block), rk[self.nr])

        for r in range(self.nr - 1, 0, -1):
            state = _inv_shift_rows(state)
            state = _inv_sub_bytes(state)
            state = _add_round_key(state, rk[r])
            state = _inv_mix_columns(state)

        state = _inv_shift_rows(state)
        state = _inv_sub_bytes(state)
        state = _add_round_key(state, rk[0])
        return bytes(state)


def key_sizes_of(key_length: int) -> str:
    """把密钥字节长度翻译成便于展示的算法名称。"""
    return {16: "AES-128", 24: "AES-192", 32: "AES-256"}.get(
        key_length, f"AES-{key_length * 8}"
    )
