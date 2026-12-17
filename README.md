# AES 文件加解密工具

> Python 编程期末考核 · 任务 1：利用 Python 编程实现 AES 加解密算法

纯 Python 实现的 AES 文件加解密程序。**不依赖任何第三方密码库**（AES 算法本身、
五种分组模式、PKCS#7 填充、PBKDF2 密钥派生、HMAC-SHA256 完整性校验全部自行实现），
提供**图形界面**与**命令行**两种入口。

> 交付说明：课程报告与代码分开提交。报告文件为 [AES加解密算法_程序设计报告.docx](AES加解密算法_程序设计报告.docx)（另有报告压缩包 `AES加解密算法_程序设计报告.zip`），代码以附件压缩包 `AES加解密算法_代码.zip` 提交，打包清单见「十一、提交与打包」。

![加密运行结果](docs/运行结果-1-加密.png)

---

## 一、功能特性

| 特性 | 说明 |
|---|---|
| 密钥长度 | AES-128 / AES-192 / AES-256（10 / 12 / 14 轮） |
| 分组模式 | CBC、ECB、CFB、OFB、CTR 五种，覆盖课程中介绍的全部模式 |
| 填充方案 | PKCS#7；CFB/OFB/CTR 为流式模式，密文与明文等长、无需填充 |
| 密钥来源 | ① 任意长度文本口令，经 PBKDF2-HMAC-SHA256（200 000 次迭代 + 16 字节随机盐）派生 ② 直接输入 32/48/64 个十六进制字符作为原始密钥 |
| 完整性校验 | 文件尾部附带 HMAC-SHA256，先校验后解密；密钥错误或文件被篡改都会被明确拦截 |
| 文件格式 | 自描述容器，模式 / 密钥长度 / 盐值 / IV 都写在文件头里，解密只需提供同一密钥 |
| 图形界面 | tkinter 实现，支持进度条、后台线程处理、随时取消、SHA-256 一致性自动比对 |
| 命令行 | 支持批量处理与脚本调用，附带 `info` 子命令查看密文文件头 |

## 二、环境要求

- Python 3.8 及以上（开发与测试环境为 Python 3.13）
- tkinter（Python 标准库自带，Windows 官方安装包默认包含）
- **无需 `pip install` 任何密码库**

> 仅 `tools/capture_demo.py`（自动截图脚本）需要 Pillow，程序本身不依赖它。

## 三、快速开始

### 1. 图形界面

```bash
python aes_gui.py
```

操作步骤：

1. 「文件」区选择要处理的明文文件，输出路径会自动填好（加密时追加 `.aes`）；
2. 「密钥与算法参数」区输入口令，选择 AES 强度与分组模式；
3. 点击「**加密**」生成密文文件；
4. 解密时把密文文件选进来、输入**相同口令**，点击「**解密**」即可还原。

解密完成后，如果原始明文文件还在，程序会自动比对两者的 SHA-256 并在日志中给出结论。

### 2. 命令行

```bash
# 加密（AES-256 / CBC，口令派生密钥）
python aes_cli.py encrypt -i samples/plaintext.txt -o samples/plaintext.txt.aes -p "Python2026-期末考核"

# 解密
python aes_cli.py decrypt -i samples/plaintext.txt.aes -o samples/plaintext.dec.txt -p "Python2026-期末考核"

# 指定 AES-128 + CTR 模式
python aes_cli.py encrypt -i a.txt -o a.aes -p 123 --bits 128 --mode CTR

# 使用十六进制原始密钥
python aes_cli.py encrypt -i a.txt -o a.aes -k 00112233445566778899aabbccddeeff

# 查看密文文件头信息
python aes_cli.py info -i samples/plaintext.txt.aes
```

`samples/plaintext.txt.aes` 是示例明文用口令 `Python2026-期末考核` 加密得到的密文，
可以直接用来体验解密流程。

## 四、目录结构

```
python-1/
├── aes_core.py        AES 分组算法：S 盒生成、密钥扩展、四个基本变换
├── aes_cipher.py      分组工作模式（ECB/CBC/CFB/OFB/CTR）与 PKCS#7 填充
├── aes_file.py        文件级封装：密文文件格式、PBKDF2 派生、HMAC 校验
├── aes_gui.py         图形界面（tkinter）
├── aes_cli.py         命令行界面
├── tests/
│   └── test_aes.py    自动化测试（28 个用例）
├── tools/
│   ├── capture_demo.py 自动演示 + 运行截图脚本
│   ├── build_report.py 生成 Word 课程报告
│   └── build_package.py 生成提交用压缩包（报告与代码分开）
├── samples/
│   ├── plaintext.txt        示例明文（中文/英文/数字/符号）
│   └── plaintext.txt.aes    示例密文
├── docs/              运行结果截图
├── AES加解密算法_程序设计报告.docx  课程报告（含原理、设计、运行结果与总结）
├── AES加解密算法_程序设计报告.zip   报告提交压缩包
├── AES加解密算法_代码.zip           代码提交压缩包（附件）
├── Python编程--任务1.docx           任务要求文档
└── README.md
```

分层设计：`aes_core` 只关心单个 16 字节分组怎么加密，`aes_cipher` 在其上组合出
工作模式，`aes_file` 再把"字节流"映射成"文件"，界面层只负责收集参数与展示结果。
三层之间没有反向依赖，因此命令行与图形界面可以共用同一套核心代码。

## 五、密文文件格式

```
+--------+---------+------+----------+-----+------------+-------+------+------+
| magic  | version | mode | key_size | kdf | iterations | flags | salt |  iv  |
| 5 字节 |  1 字节 | 1字节|  1 字节  |1字节|   4 字节   | 1字节 | 16B  | 16B  |
+--------+---------+------+----------+-----+------------+-------+------+------+
|                        ciphertext（密文正文）                                |
+---------------------------------------------------------------------------+
|              HMAC-SHA256（32 字节，flags 第 0 位置位时存在）                 |
+---------------------------------------------------------------------------+
```

文件头固定 46 字节，各字段含义：

| 字段 | 说明 |
|---|---|
| `magic` | 固定 `AESPY`，用于识别本程序生成的密文 |
| `version` | 格式版本，当前为 1 |
| `mode` | 1=ECB，2=CBC，3=CFB，4=OFB，5=CTR |
| `key_size` | 16 / 24 / 32 字节 |
| `kdf` | 0 = 原始密钥，1 = PBKDF2 口令派生 |
| `iterations` | PBKDF2 迭代次数 |
| `flags` | bit0 表示文件尾部带 HMAC |
| `salt` | 16 字节随机盐，`kdf=0` 时全 0 |
| `iv` | 16 字节初始向量，ECB 模式全 0 |

因为是自描述格式，解密时只需要"同一个密钥 + 密文文件"，无需手工回忆加密时用了
哪种模式和多少位密钥。

## 六、安全性设计说明

1. **口令不直接当密钥**：任意长度口令先经 PBKDF2-HMAC-SHA256 迭代 20 万次派生，
   配合 16 字节随机盐，显著提高暴力破解成本；同一口令每次加密得到的密文都不同。
2. **加密密钥与校验密钥分离**：一次派生 `key_size + 32` 字节，前段作 AES 密钥、
   后段作 HMAC 密钥，两者互不相关。
3. **先校验后解密**：HMAC 覆盖"文件头 + 密文"，任何一字节被改动或密钥错误都会
   解密前就被拒绝，不会输出乱码文件。
4. **随机 IV**：CBC/CFB/OFB/CTR 每次加密都使用 `secrets` 生成的新 IV，
   相同明文与密钥也不会产生相同密文。
5. **CBC 优于 ECB**：测试用例 `test_cbc_hides_repetition` 直接验证了 ECB 会把
   重复明文块加密成相同密文块，而 CBC 不会。

## 七、测试

```bash
python -m unittest discover -s tests -v
```

28 个用例，覆盖三个层次：

| 层次 | 内容 |
|---|---|
| 标准向量 | FIPS-197 附录 C（AES-128/192/256 加解密）、NIST SP 800-38A 附录 F（五种模式的密文） |
| 往返一致性 | 三种密钥长度 × 五种模式 × 多种数据长度，加密后解密必须与原文逐字节相同 |
| 格式与安全 | 文件头解析、错误口令拦截、密文/文件头篡改检测、密钥长度不匹配、截断文件、S 盒双射性 |

## 八、性能

纯 Python 实现对 1 MB 数据约 **560 KB/s**（CBC 加密约 1.8 秒），示例文件（1.7 KB）
加密耗时约 0.12 秒。瓶颈在 Python 逐字节运算，若要处理大文件，改进方向见下：

- 把轮函数改为 T 表（查表）实现，可再快数倍；
- 用 `cryptography` / `pycryptodome` 等库的 C 实现；
- 改用流式分块读写，避免整文件载入内存（当前限制 64 MB）。

## 九、实现要点

AES 的四个基本变换（详见 `aes_core.py` 注释）：

- **SubBytes**：S 盒非线性替换。本项目不硬编码 256 项常量表，而是利用 GF(2⁸) 中
  `p` 与 `q` 互为乘法逆元的递推关系现场生成 S 盒与逆 S 盒，代码更短且不易抄错；
- **ShiftRows**：状态压平成 16 字节列表后，退化为单纯的下标重排；
- **MixColumns**：预计算 GF(2⁸) 上 ×2/×3/×9/×11/×13/×14 的乘法表，按列查表异或；
- **AddRoundKey**：状态与子密钥逐字节异或。

密钥扩展按 FIPS-197 的 RotWord / SubWord / Rcon 规则，分别生成 11、13、15 组子密钥。

## 十、运行结果截图

使用相同口令解密，自动比对 SHA-256 确认还原正确：

![解密运行结果](docs/运行结果-2-解密.png)

口令错误时被 HMAC 完整性校验拦截，不会生成乱码文件：

![错误密钥拦截](docs/运行结果-3-密钥错误.png)

完整说明与设计思路见课程报告 [AES加解密算法_程序设计报告.docx](AES加解密算法_程序设计报告.docx)。

## 十一、提交与打包

按要求，课程报告与代码分开提交：报告单独成包，代码以附件压缩包形式提交。

| 交付物 | 提交文件 | 内容 |
|---|---|---|
| 课程报告（单独提交） | `AES加解密算法_程序设计报告.docx`<br>`AES加解密算法_程序设计报告.zip` | 报告正文：封面、AES 原理、设计思路与实现方案、运行结果截图、总结与改进方向 |
| 源代码（附件压缩包） | `AES加解密算法_代码.zip` | 源代码、自动化测试、示例数据、运行截图、工具脚本、README |

代码压缩包内容：

```
AES加解密算法_代码.zip
├── aes_core.py            AES 分组算法
├── aes_cipher.py          分组工作模式与 PKCS#7 填充
├── aes_file.py            文件格式、PBKDF2 派生、HMAC 校验
├── aes_gui.py             图形界面
├── aes_cli.py             命令行界面
├── tests/test_aes.py      自动化测试（28 个用例）
├── samples/plaintext.txt
├── samples/plaintext.txt.aes
├── docs/运行结果-1-加密.png
├── docs/运行结果-2-解密.png
├── docs/运行结果-3-密钥错误.png
├── tools/capture_demo.py
├── tools/build_report.py
├── tools/build_package.py
├── README.md
└── .gitignore
```

说明：

- 报告压缩包只包含报告文档，不含源代码；代码压缩包不含报告文档，两者严格分开；
- 两个压缩包由 `python tools/build_package.py` 生成，修改代码或报告后可重新打包；
- 解压代码压缩包后，在根目录执行 `python aes_gui.py` 即可运行图形界面，执行
  `python -m unittest discover -s tests` 可运行全部测试。
