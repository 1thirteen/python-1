"""
tests/test_aes.py
=================
AES 实现的自动化测试。

覆盖三类验证：
    1. 标准测试向量  —— FIPS-197（AES 算法本身）与 NIST SP 800-38A（各工作模式）
    2. 往返一致性    —— 任意数据加密后再解密必须与原文完全一致
    3. 文件格式与安全特性 —— 文件头解析、错误密钥拦截、篡改检测

运行方式（项目根目录下）：
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import secrets
import shutil
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aes_cipher import (  # noqa: E402
    AesError,
    AuthenticationError,
    MODES,
    decrypt_bytes,
    encrypt_bytes,
    pkcs7_pad,
    pkcs7_unpad,
)
from aes_core import AES, INV_SBOX, SBOX  # noqa: E402
from aes_file import (  # noqa: E402
    HEADER_SIZE,
    decrypt_file,
    encrypt_file,
    peek_header,
    sha256_file,
)

# ---------------------------------------------------------------------------
# 标准测试向量
# ---------------------------------------------------------------------------
#: FIPS-197 附录 C：同一明文在三种密钥长度下的密文
FIPS197_PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
FIPS197_VECTORS = {
    16: "69c4e0d86a7b0430d8cdb78070b4c55a",
    24: "dda97ca4864cdfe06eaf70a0ec0d7191",
    32: "8ea2b7ca516745bfeafc49904b496089",
}

#: NIST SP 800-38A 附录 F：AES-128 各工作模式的前 4 个分组
SP800_38A_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
SP800_38A_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
SP800_38A_CTR_IV = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
SP800_38A_PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
SP800_38A_VECTORS = {
    "ECB": None,
    "CBC": "7649abac8119b246cee98e9b12e9197d"
           "5086cb9b507219ee95db113a917678b2"
           "73bed6b8e3c1743b7116e69e22229516"
           "3ff1caa1681fac09120eca307586e1a7",
    "CFB": "3b3fd92eb72dad20333449f8e83cfb4a"
           "c8a64537a0b3a93fcde3cdad9f1ce58b"
           "26751f67a3cbb140b1808cf187a4f4df"
           "c04b05357c5d1c0eeac4c66f9ff7f2e6",
    "OFB": "3b3fd92eb72dad20333449f8e83cfb4a"
           "7789508d16918f03f53c52dac54ed825"
           "9740051e9c5fecf64344f7a82260edcc"
           "304c6528f659c77866a510d9c1d6ae5e",
    "CTR": "874d6191b620e3261bef6864990db6ce"
           "9806f66b7970fdff8617187bb9fffdff"
           "5ae4df3edbd5d35e5b4f09020db03eab"
           "1e031dda2fbe03d1792170a0f3009cee",
}
#: ECB 模式（SP 800-38A 附录 F.1.1）
SP800_38A_VECTORS["ECB"] = (
    "3ad77bb40d7a3660a89ecaf32466ef97"
    "f5d3d58503b9699de785895a96fdbaaf"
    "43b1cd7f598ece23881b00e3ed030688"
    "7b0c785e27e8ad3f8223207104725dd4"
)


class TestSBox(unittest.TestCase):
    """S 盒生成是否正确。"""

    def test_known_values(self):
        self.assertEqual(SBOX[0x00], 0x63)
        self.assertEqual(SBOX[0x01], 0x7C)
        self.assertEqual(SBOX[0x53], 0xED)
        self.assertEqual(SBOX[0xFF], 0x16)

    def test_sbox_is_bijection(self):
        self.assertEqual(len(set(SBOX)), 256)
        for i in range(256):
            self.assertEqual(INV_SBOX[SBOX[i]], i)


class TestFips197(unittest.TestCase):
    """FIPS-197 官方测试向量：验证 AES 算法本身。"""

    def test_encrypt_vectors(self):
        for key_size, expected in FIPS197_VECTORS.items():
            with self.subTest(bits=key_size * 8):
                aes = AES(bytes(range(key_size)))
                self.assertEqual(aes.encrypt_block(FIPS197_PLAINTEXT).hex(), expected)

    def test_decrypt_roundtrip(self):
        for key_size in (16, 24, 32):
            with self.subTest(bits=key_size * 8):
                aes = AES(bytes(range(key_size)))
                cipher = aes.encrypt_block(FIPS197_PLAINTEXT)
                self.assertEqual(aes.decrypt_block(cipher), FIPS197_PLAINTEXT)

    def test_rounds(self):
        self.assertEqual(AES(bytes(16)).nr, 10)
        self.assertEqual(AES(bytes(24)).nr, 12)
        self.assertEqual(AES(bytes(32)).nr, 14)

    def test_invalid_key_length(self):
        for bad in (0, 15, 17, 31, 33):
            with self.subTest(length=bad):
                with self.assertRaises(ValueError):
                    AES(bytes(bad))


class TestNistModes(unittest.TestCase):
    """NIST SP 800-38A 官方测试向量：验证五种工作模式。"""

    def test_modes_match_vectors(self):
        for mode, expected in SP800_38A_VECTORS.items():
            with self.subTest(mode=mode):
                iv = None if mode == "ECB" else (
                    SP800_38A_CTR_IV if mode == "CTR" else SP800_38A_IV)
                produced = encrypt_bytes(SP800_38A_KEY, SP800_38A_PLAINTEXT, mode, iv)
                # 分组模式会在尾部追加填充块，这里只比较正文部分
                self.assertEqual(produced[:64].hex(), expected)

    def test_modes_decrypt_roundtrip(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                iv = None if mode == "ECB" else secrets.token_bytes(16)
                cipher = encrypt_bytes(SP800_38A_KEY, SP800_38A_PLAINTEXT, mode, iv)
                self.assertEqual(
                    decrypt_bytes(SP800_38A_KEY, cipher, mode, iv),
                    SP800_38A_PLAINTEXT,
                )


class TestPadding(unittest.TestCase):
    """PKCS#7 填充与去填充。"""

    def test_pad_lengths(self):
        for length in (0, 1, 15, 16, 17, 31, 32):
            with self.subTest(length=length):
                data = bytes(range(256))[:length] or b""
                padded = pkcs7_pad(data)
                self.assertEqual(len(padded) % 16, 0)
                self.assertGreater(len(padded), len(data))
                self.assertEqual(pkcs7_unpad(padded), data)

    def test_always_adds_block(self):
        self.assertEqual(len(pkcs7_pad(b"a" * 16)), 32)
        self.assertEqual(len(pkcs7_pad(b"a" * 15)), 16)

    def test_invalid_padding_raises(self):
        with self.assertRaises(AesError):
            pkcs7_unpad(b"\x00" * 16)
        with self.assertRaises(AesError):
            pkcs7_unpad(b"short")


class TestRoundTrip(unittest.TestCase):
    """随机数据的加解密往返一致性。"""

    def test_all_modes_and_key_sizes(self):
        for key_size in (16, 24, 32):
            key = secrets.token_bytes(key_size)
            for mode in MODES:
                for length in (0, 1, 15, 16, 17, 64, 255, 1000):
                    with self.subTest(bits=key_size * 8, mode=mode, length=length):
                        data = secrets.token_bytes(length)
                        iv = None if mode == "ECB" else secrets.token_bytes(16)
                        cipher = encrypt_bytes(key, data, mode, iv)
                        self.assertEqual(decrypt_bytes(key, cipher, mode, iv), data)

    def test_stream_modes_keep_length(self):
        """CFB / OFB / CTR 不填充，密文与明文等长。"""
        key = secrets.token_bytes(32)
        for mode in ("CFB", "OFB", "CTR"):
            with self.subTest(mode=mode):
                data = secrets.token_bytes(100)
                cipher = encrypt_bytes(key, data, mode, secrets.token_bytes(16))
                self.assertEqual(len(cipher), len(data))

    def test_cbc_hides_repetition(self):
        """CBC 模式下相同的明文块必须产生不同的密文块（区别于 ECB）。"""
        key = secrets.token_bytes(16)
        data = b"A" * 64
        ecb = encrypt_bytes(key, data, "ECB")
        cbc = encrypt_bytes(key, data, "CBC", secrets.token_bytes(16))
        self.assertEqual(len(set(ecb[i:i + 16] for i in range(0, 64, 16))), 1)
        self.assertGreater(len(set(cbc[i:i + 16] for i in range(0, 64, 16))), 1)

    def test_iv_changes_ciphertext(self):
        key = secrets.token_bytes(16)
        data = b"hello world" * 10
        c1 = encrypt_bytes(key, data, "CBC", bytes(16))
        c2 = encrypt_bytes(key, data, "CBC", bytes([1]) * 16)
        self.assertNotEqual(c1, c2)

    def test_missing_iv_rejected(self):
        with self.assertRaises(AesError):
            encrypt_bytes(bytes(16), b"x" * 16, "CBC", None)


class TestFileFormat(unittest.TestCase):
    """密文文件格式与整条文件加解密链路。"""

    def setUp(self):
        # 放在项目内的临时目录：避免系统临时目录的权限限制，
        # 同时不用 tempfile.mkdtemp（它会创建带受限 ACL 的目录）
        self.tmpdir = ROOT / "tests" / "_tmp"
        self.tmpdir.mkdir(parents=True, exist_ok=True)
        self.dir = self.tmpdir / f"case_{uuid.uuid4().hex[:10]}"
        self.dir.mkdir()
        self.src = self.dir / "plain.txt"
        self.src.write_bytes("AES 文件加解密演示，包含中文与 ASCII。".encode("utf-8") * 20)
        self.enc = self.dir / "plain.txt.aes"
        self.dec = self.dir / "plain.dec.txt"

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_header_layout(self):
        info = encrypt_file(str(self.src), str(self.enc), passphrase="pw")
        self.assertGreater(os.path.getsize(self.enc), HEADER_SIZE)
        header = peek_header(str(self.enc))
        self.assertEqual(header.version, 1)
        self.assertEqual(header.mode, "CBC")
        self.assertEqual(header.key_size, 32)
        self.assertEqual(header.kdf, 1)
        self.assertTrue(header.has_hmac)
        self.assertTrue(info["ciphertext_size"] > info["plaintext_size"])

    def test_encrypt_decrypt_roundtrip(self):
        encrypt_file(str(self.src), str(self.enc), passphrase="correct horse")
        decrypt_file(str(self.enc), str(self.dec), passphrase="correct horse")
        self.assertEqual(sha256_file(str(self.src)), sha256_file(str(self.dec)))

    def test_all_modes_file_roundtrip(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                encrypt_file(str(self.src), str(self.enc), passphrase="k",
                             mode=mode, key_size=16)
                decrypt_file(str(self.enc), str(self.dec), passphrase="k")
                self.assertEqual(sha256_file(str(self.src)), sha256_file(str(self.dec)))

    def test_wrong_password_rejected(self):
        encrypt_file(str(self.src), str(self.enc), passphrase="right")
        with self.assertRaises(AuthenticationError):
            decrypt_file(str(self.enc), str(self.dec), passphrase="wrong")

    def test_tampered_ciphertext_rejected(self):
        encrypt_file(str(self.src), str(self.enc), passphrase="k")
        blob = bytearray(self.enc.read_bytes())
        blob[HEADER_SIZE + 3] ^= 0xFF
        self.enc.write_bytes(bytes(blob))
        with self.assertRaises(AuthenticationError):
            decrypt_file(str(self.enc), str(self.dec), passphrase="k")

    def test_tampered_header_rejected(self):
        encrypt_file(str(self.src), str(self.enc), passphrase="k")
        blob = bytearray(self.enc.read_bytes())
        blob[30] ^= 0xFF  # 篡改 salt，导致派生密钥变化
        self.enc.write_bytes(bytes(blob))
        with self.assertRaises(AuthenticationError):
            decrypt_file(str(self.enc), str(self.dec), passphrase="k")

    def test_hex_key_roundtrip(self):
        key_hex = "00112233445566778899aabbccddeeff"
        encrypt_file(str(self.src), str(self.enc), key_hex=key_hex, mode="CTR")
        header = peek_header(str(self.enc))
        self.assertEqual(header.kdf, 0)
        self.assertEqual(header.key_size, 16)
        decrypt_file(str(self.enc), str(self.dec), key_hex=key_hex)
        self.assertEqual(sha256_file(str(self.src)), sha256_file(str(self.dec)))

    def test_hex_key_length_mismatch(self):
        encrypt_file(str(self.src), str(self.enc), key_hex="00" * 16)
        with self.assertRaises(AesError):
            decrypt_file(str(self.enc), str(self.dec), key_hex="00" * 32)

    def test_not_a_cipher_file(self):
        with self.assertRaises(AesError):
            peek_header(str(self.src))

    def test_truncated_file_rejected(self):
        encrypt_file(str(self.src), str(self.enc), passphrase="k")
        self.enc.write_bytes(self.enc.read_bytes()[:HEADER_SIZE + 8])
        with self.assertRaises(AesError):
            decrypt_file(str(self.enc), str(self.dec), passphrase="k")

    def test_same_path_rejected(self):
        with self.assertRaises(AesError):
            encrypt_file(str(self.src), str(self.src), passphrase="k")


class TestKnownCiphertext(unittest.TestCase):
    """固定输入 + 固定盐/IV 时，密文必须完全可复现（回归测试）。"""

    def test_deterministic_with_fixed_parameters(self):
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes(16)
        data = b"hello aes"
        first = encrypt_bytes(key, data, "CBC", iv)
        second = encrypt_bytes(key, data, "CBC", iv)
        self.assertEqual(first, second)
        self.assertEqual(decrypt_bytes(key, first, "CBC", iv), data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
