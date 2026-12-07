"""
aes_gui.py
==========
AES 文件加解密工具 —— 图形用户界面（tkinter / ttk）。

界面分四个区域：
    1. 文件区    选择明文/密文文件与输出位置
    2. 参数区    输入口令或十六进制密钥，选择 AES 强度与分组模式
    3. 操作区    加密 / 解密 / 取消，以及进度条
    4. 日志区    实时输出运行过程中的参数、耗时与校验结果

加解密运算放在独立的工作线程中执行，界面通过队列接收进度，
因此处理较大文件时窗口不会卡死，也可以随时点击"取消"中断。

直接运行：  python aes_gui.py
"""

from __future__ import annotations

import ctypes
import os
import queue
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
import traceback
from tkinter import filedialog, messagebox, ttk

from aes_cipher import MODES, AesError, OperationCancelled
from aes_file import (
    DEFAULT_ITERATIONS,
    decrypt_file,
    encrypt_file,
    peek_header,
    sha256_file,
)


# ---------------------------------------------------------------------------
# 配色与全局尺寸
# ---------------------------------------------------------------------------
BG          = "#eef1f6"   # 窗口背景
CARD        = "#ffffff"   # 卡片背景
BORDER      = "#d8dee9"   # 描边
TEXT        = "#1f2a37"   # 主文字
MUTED       = "#6b7280"   # 次要文字
HEADER_BG   = "#1e2a44"   # 标题栏背景
HEADER_SUB  = "#a9b6cc"   # 标题栏副标题
ACCENT      = "#2563eb"   # 主色（加密按钮）
ACCENT_DARK = "#1d4ed8"
GREEN       = "#0f9d58"
GREEN_DARK  = "#0b7a43"
LOG_BG      = "#fbfcfe"
LOG_INFO    = "#374151"
LOG_OK      = "#0f9d58"
LOG_ERR     = "#d93025"
LOG_TIP     = "#2563eb"

APP_TITLE = "AES 文件加解密工具"
APP_SUB   = "AES-128 / AES-192 / AES-256  ·  CBC / ECB / CFB / OFB / CTR  ·  PKCS#7  ·  HMAC-SHA256 完整性校验"

BITS_TO_BYTES = {"AES-128": 16, "AES-192": 24, "AES-256": 32}
BYTES_TO_BITS = {v: k for k, v in BITS_TO_BYTES.items()}


def _enable_dpi_awareness() -> None:
    """在创建窗口前声明 DPI 感知，避免高分屏下界面被系统拉伸而发虚。"""
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)  # PER_MONITOR_DPI_AWARE
    except Exception:  # pragma: no cover - 老系统回退
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


class AesApp(tk.Tk):
    """AES 文件加解密工具主窗口。"""

    def __init__(self) -> None:
        _enable_dpi_awareness()
        super().__init__()

        # ---- 基础缩放：以 96 DPI 为 1.0，高分屏下所有像素尺寸同比例放大 ----
        self.scale = max(1.0, self.winfo_fpixels("1i") / 96.0)

        self.title(APP_TITLE)
        self.configure(bg=BG)
        self.geometry(f"{self.px(880)}x{self.px(730)}")
        self.minsize(self.px(800), self.px(680))

        # ---- 运行状态 ----
        self._busy = False
        self._cancel = threading.Event()
        self._worker: threading.Thread | None = None
        self._queue: queue.Queue = queue.Queue()

        self._font_family = self._pick_font(
            "Microsoft YaHei UI", "Microsoft YaHei", "SimHei")
        self._mono_family = self._pick_font("Consolas", "Courier New")

        self._init_vars()
        self._build_style()
        self._build_header()
        self._build_body()
        self._build_footer()
        self._bind_events()

        self._log("欢迎使用 AES 文件加解密工具。", "tip")
        self._log("操作步骤：选择明文文件 → 输入密钥 → 点击「加密」；"
                  "解密时选择 .aes 文件并输入相同密钥即可。", "info")
        self._refresh_hint()

    # ------------------------------------------------------------------
    # 缩放与字体工具
    # ------------------------------------------------------------------
    def px(self, value: float) -> int:
        """把按 96 DPI 设计的像素值换算成当前屏幕的实际像素。"""
        return int(round(value * self.scale))

    def _pick_font(self, *candidates: str) -> str:
        available = set(tkfont.families(self))
        for name in candidates:
            if name in available:
                return name
        return "TkDefaultFont"

    def font(self, size: int, weight: str = "normal") -> tuple:
        """字号按当前缩放换算成像素，保证不同 DPI 下视觉大小一致。"""
        return (self._font_family, -self.px(size), weight)

    def mono(self, size: int) -> tuple:
        return (self._mono_family, -self.px(size))

    # ------------------------------------------------------------------
    # 变量
    # ------------------------------------------------------------------
    def _init_vars(self) -> None:
        self.input_var   = tk.StringVar()
        self.output_var  = tk.StringVar()
        self.key_var     = tk.StringVar()
        self.key_mode_var = tk.StringVar(value="文本口令")
        self.bits_var    = tk.StringVar(value="AES-256")
        self.mode_var    = tk.StringVar(value="CBC")
        self.show_key_var = tk.BooleanVar(value=False)
        self.progress_var = tk.DoubleVar(value=0.0)
        self.status_var  = tk.StringVar(value="就绪")
        self.percent_var = tk.StringVar(value="")

    # ------------------------------------------------------------------
    # 样式
    # ------------------------------------------------------------------
    def _build_style(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure(".", font=self.font(10), background=BG, foreground=TEXT)

        # 卡片
        style.configure("Card.TLabelframe", background=CARD,
                        bordercolor=BORDER, borderwidth=1, relief="solid")
        style.configure("Card.TLabelframe.Label", background=CARD, foreground=TEXT,
                        font=self.font(10, "bold"))
        style.configure("Card.TFrame", background=CARD)
        style.configure("Card.TLabel", background=CARD, foreground=TEXT)
        style.configure("CardMuted.TLabel", background=CARD, foreground=MUTED,
                        font=self.font(8))

        # 输入框
        style.configure("TEntry", fieldbackground="#ffffff", bordercolor=BORDER,
                        lightcolor=BORDER, darkcolor=BORDER, padding=self.px(4))
        style.map("TEntry", bordercolor=[("focus", ACCENT)])

        # 下拉框
        style.configure("TCombobox", fieldbackground="#ffffff", background="#ffffff",
                        bordercolor=BORDER, arrowcolor=MUTED, padding=self.px(3))
        style.map("TCombobox", bordercolor=[("focus", ACCENT)])

        # 普通按钮
        style.configure("TButton", font=self.font(9), padding=(self.px(12), self.px(5)),
                        background="#f3f5f9", bordercolor=BORDER, relief="flat")
        style.map("TButton", background=[("active", "#e6eaf2")])

        # 主按钮（加密）
        style.configure("Primary.TButton", font=self.font(10, "bold"),
                        padding=(self.px(26), self.px(8)),
                        background=ACCENT, foreground="#ffffff",
                        bordercolor=ACCENT, relief="flat")
        style.map("Primary.TButton",
                  background=[("pressed", ACCENT_DARK), ("active", ACCENT_DARK),
                              ("disabled", "#b7c3da")],
                  bordercolor=[("pressed", ACCENT_DARK), ("active", ACCENT_DARK),
                               ("disabled", "#b7c3da")])

        # 次按钮（解密）
        style.configure("Success.TButton", font=self.font(10, "bold"),
                        padding=(self.px(26), self.px(8)),
                        background=GREEN, foreground="#ffffff",
                        bordercolor=GREEN, relief="flat")
        style.map("Success.TButton",
                  background=[("pressed", GREEN_DARK), ("active", GREEN_DARK),
                              ("disabled", "#b9d6c7")],
                  bordercolor=[("pressed", GREEN_DARK), ("active", GREEN_DARK),
                               ("disabled", "#b9d6c7")])

        # 单选/复选
        style.configure("Card.TRadiobutton", background=CARD, foreground=TEXT,
                        font=self.font(9))
        style.map("Card.TRadiobutton", background=[("active", CARD)])
        style.configure("Card.TCheckbutton", background=CARD, foreground=TEXT,
                        font=self.font(9))
        style.map("Card.TCheckbutton", background=[("active", CARD)])

        # 进度条
        style.configure("Aes.Horizontal.TProgressbar", troughcolor="#e4e9f2",
                        background=ACCENT, bordercolor="#e4e9f2",
                        lightcolor=ACCENT, darkcolor=ACCENT, thickness=self.px(8))

    # ------------------------------------------------------------------
    # 标题栏
    # ------------------------------------------------------------------
    def _build_header(self) -> None:
        header = tk.Frame(self, bg=HEADER_BG)
        header.pack(fill="x")

        inner = tk.Frame(header, bg=HEADER_BG)
        inner.pack(fill="x", padx=self.px(20), pady=self.px(14))

        tk.Label(inner, text=APP_TITLE, bg=HEADER_BG, fg="#ffffff",
                 font=self.font(16, "bold")).pack(anchor="w")
        tk.Label(inner, text=APP_SUB, bg=HEADER_BG, fg=HEADER_SUB,
                 font=self.font(8)).pack(anchor="w", pady=(self.px(4), 0))

    # ------------------------------------------------------------------
    # 主体
    # ------------------------------------------------------------------
    def _build_body(self) -> None:
        body = ttk.Frame(self, padding=(self.px(14), self.px(12)))
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(3, weight=1)

        self._build_file_card(body, row=0)
        self._build_key_card(body, row=1)
        self._build_action_bar(body, row=2)
        self._build_log_card(body, row=3)

    def _card(self, parent, title: str, row: int) -> ttk.Frame:
        frame = ttk.LabelFrame(parent, text=f"  {title}  ", style="Card.TLabelframe")
        frame.grid(row=row, column=0, sticky="ew", pady=(0, self.px(10)))
        frame.columnconfigure(1, weight=1)
        return frame

    def _build_file_card(self, parent, row: int) -> None:
        card = self._card(parent, "文件", row)
        card.configure(padding=(self.px(12), self.px(8)))

        ttk.Label(card, text="明文 / 密文文件", style="Card.TLabel") \
            .grid(row=0, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(4))
        ttk.Entry(card, textvariable=self.input_var) \
            .grid(row=0, column=1, sticky="ew", pady=self.px(4))
        ttk.Button(card, text="浏览…", command=self._browse_input) \
            .grid(row=0, column=2, padx=(self.px(8), 0), pady=self.px(4))

        ttk.Label(card, text="输出文件", style="Card.TLabel") \
            .grid(row=1, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(4))
        ttk.Entry(card, textvariable=self.output_var) \
            .grid(row=1, column=1, sticky="ew", pady=self.px(4))
        ttk.Button(card, text="另存为…", command=self._browse_output) \
            .grid(row=1, column=2, padx=(self.px(8), 0), pady=self.px(4))

    def _build_key_card(self, parent, row: int) -> None:
        card = self._card(parent, "密钥与算法参数", row)
        card.configure(padding=(self.px(12), self.px(8)))

        # 第 1 行：密钥输入
        ttk.Label(card, text="密钥", style="Card.TLabel") \
            .grid(row=0, column=0, sticky="w", padx=(0, self.px(8)), pady=self.px(4))
        self.key_entry = ttk.Entry(card, textvariable=self.key_var, show="●")
        self.key_entry.grid(row=0, column=1, sticky="ew", pady=self.px(4))
        ttk.Checkbutton(card, text="显示", variable=self.show_key_var,
                        style="Card.TCheckbutton", command=self._toggle_key) \
            .grid(row=0, column=2, sticky="w", padx=(self.px(8), self.px(4)))

        # 第 2 行：密钥格式 + AES 强度 + 分组模式
        left = ttk.Frame(card, style="Card.TFrame")
        left.grid(row=1, column=1, sticky="w", pady=(self.px(2), self.px(2)))
        ttk.Radiobutton(left, text="文本口令（PBKDF2 派生）", value="文本口令",
                        variable=self.key_mode_var, style="Card.TRadiobutton",
                        command=self._on_key_mode_change) \
            .pack(side="left", padx=(0, self.px(10)))
        ttk.Radiobutton(left, text="十六进制原始密钥", value="十六进制",
                        variable=self.key_mode_var, style="Card.TRadiobutton",
                        command=self._on_key_mode_change) \
            .pack(side="left", padx=(0, self.px(14)))

        ttk.Label(left, text="强度", style="Card.TLabel").pack(side="left")
        self.bits_box = ttk.Combobox(left, textvariable=self.bits_var, width=9,
                                     state="readonly",
                                     values=("AES-128", "AES-192", "AES-256"))
        self.bits_box.pack(side="left", padx=(self.px(4), self.px(12)))

        ttk.Label(left, text="分组模式", style="Card.TLabel").pack(side="left")
        self.mode_box = ttk.Combobox(left, textvariable=self.mode_var, width=6,
                                     state="readonly", values=MODES)
        self.mode_box.pack(side="left", padx=(self.px(4), 0))
        self.mode_box.bind("<<ComboboxSelected>>", lambda _e: self._refresh_hint())

        # 第 3 行：提示
        self.hint_label = ttk.Label(card, text="", style="CardMuted.TLabel")
        self.hint_label.grid(row=2, column=0, columnspan=3, sticky="w",
                             pady=(self.px(4), self.px(2)))

    def _build_action_bar(self, parent, row: int) -> None:
        bar = ttk.Frame(parent)
        bar.grid(row=row, column=0, sticky="ew", pady=(0, self.px(10)))
        bar.columnconfigure(3, weight=1)

        self.encrypt_btn = ttk.Button(bar, text="加  密", style="Primary.TButton",
                                      command=self.start_encrypt)
        self.encrypt_btn.grid(row=0, column=0, padx=(0, self.px(8)))

        self.decrypt_btn = ttk.Button(bar, text="解  密", style="Success.TButton",
                                      command=self.start_decrypt)
        self.decrypt_btn.grid(row=0, column=1, padx=(0, self.px(8)))

        self.cancel_btn = ttk.Button(bar, text="取消", command=self._request_cancel,
                                     state="disabled")
        self.cancel_btn.grid(row=0, column=2, padx=(0, self.px(16)))

        self.progress = ttk.Progressbar(bar, variable=self.progress_var,
                                        maximum=100.0,
                                        style="Aes.Horizontal.TProgressbar")
        self.progress.grid(row=0, column=3, sticky="ew")

        self.percent_label = ttk.Label(bar, textvariable=self.percent_var, width=6,
                                       anchor="e", foreground=MUTED)
        self.percent_label.grid(row=0, column=4, padx=(self.px(8), 0))

    def _build_log_card(self, parent, row: int) -> None:
        card = ttk.LabelFrame(parent, text="  运行日志  ", style="Card.TLabelframe")
        card.grid(row=row, column=0, sticky="nsew")
        card.columnconfigure(0, weight=1)
        card.rowconfigure(0, weight=1)
        card.configure(padding=(self.px(10), self.px(8)))

        self.log_text = tk.Text(card, height=11, wrap="word", relief="flat",
                                bg=LOG_BG, fg=LOG_INFO, bd=0,
                                font=self.mono(9), padx=self.px(6), pady=self.px(4),
                                insertbackground=TEXT, state="disabled")
        self.log_text.grid(row=0, column=0, sticky="nsew")

        scroll = ttk.Scrollbar(card, orient="vertical", command=self.log_text.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        self.log_text.configure(yscrollcommand=scroll.set)

        self.log_text.tag_configure("info", foreground=LOG_INFO)
        self.log_text.tag_configure("ok", foreground=LOG_OK)
        self.log_text.tag_configure("err", foreground=LOG_ERR)
        self.log_text.tag_configure("tip", foreground=LOG_TIP)
        self.log_text.tag_configure("time", foreground="#9aa4b2")

        tools = ttk.Frame(card, style="Card.TFrame")
        tools.grid(row=1, column=0, columnspan=2, sticky="e", pady=(self.px(6), 0))
        ttk.Button(tools, text="清空日志", command=self._clear_log).pack(side="right")

    def _build_footer(self) -> None:
        footer = tk.Frame(self, bg="#dfe5ef")
        footer.pack(fill="x", side="bottom")
        tk.Label(footer, textvariable=self.status_var, bg="#dfe5ef", fg=MUTED,
                 font=self.font(8), anchor="w").pack(
            fill="x", padx=self.px(14), pady=self.px(5))
        tk.Label(footer, text="纯 Python 实现 · 无第三方密码库依赖", bg="#dfe5ef",
                 fg=MUTED, font=self.font(8)).pack(
            side="right", padx=self.px(14), pady=self.px(5))

    def _bind_events(self) -> None:
        self.input_var.trace_add("write", lambda *_a: self._refresh_hint())

    # ------------------------------------------------------------------
    # 界面辅助
    # ------------------------------------------------------------------
    def _toggle_key(self) -> None:
        self.key_entry.configure(show="" if self.show_key_var.get() else "●")

    def _on_key_mode_change(self) -> None:
        hex_mode = self.key_mode_var.get() == "十六进制"
        self.bits_box.configure(state="disabled" if hex_mode else "readonly")
        self._refresh_hint()

    def _refresh_hint(self) -> None:
        mode = self.mode_var.get()
        if self.key_mode_var.get() == "十六进制":
            key_hint = "十六进制原始密钥：32/48/64 个十六进制字符，对应 AES-128/192/256"
        else:
            key_hint = f"文本口令：任意长度，经 PBKDF2-HMAC-SHA256（{DEFAULT_ITERATIONS:,} 次迭代）派生 AES 密钥"
        mode_hint = {
            "CBC": "CBC：需随机 IV，相同明文每次加密结果不同，推荐使用",
            "ECB": "ECB：相同明文块产生相同密文块，仅用于教学对比",
            "CFB": "CFB：按流方式工作，密文与明文等长",
            "OFB": "OFB：密钥流独立生成，错误不会扩散",
            "CTR": "CTR：可并行处理，性能最好，需保证计数器不重复",
        }.get(mode, mode)
        self.hint_label.configure(text=f"{key_hint}    |    {mode_hint}")

    def _log(self, message: str, tag: str = "info") -> None:
        stamp = time.strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{stamp}] ", "time")
        self.log_text.insert("end", message + "\n", tag)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def _set_status(self, text: str) -> None:
        self.status_var.set(text)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self.encrypt_btn.configure(state=state)
        self.decrypt_btn.configure(state=state)
        self.cancel_btn.configure(state="normal" if busy else "disabled")
        if not busy:
            self.percent_var.set("")
            self.progress_var.set(0.0 if self.progress_var.get() >= 100 else self.progress_var.get())

    def _request_cancel(self) -> None:
        if self._busy:
            self._cancel.set()
            self._set_status("正在取消…")

    # ------------------------------------------------------------------
    # 文件选择
    # ------------------------------------------------------------------
    def _browse_input(self) -> None:
        path = filedialog.askopenfilename(
            title="选择要处理的文件",
            filetypes=[("所有文件", "*.*"), ("密文文件", "*.aes"), ("文本文件", "*.txt")],
        )
        if not path:
            return
        self.input_var.set(path)
        self._suggest_output()

    def _browse_output(self) -> None:
        path = filedialog.asksaveasfilename(title="选择输出文件")
        if path:
            self.output_var.set(path)

    def _suggest_output(self) -> None:
        """根据输入文件名自动推荐输出文件名。"""
        src = self.input_var.get().strip()
        if not src:
            return
        if src.lower().endswith(".aes"):
            self.output_var.set(src[:-4] + ".dec")
        else:
            self.output_var.set(src + ".aes")

    # ------------------------------------------------------------------
    # 参数校验
    # ------------------------------------------------------------------
    def _collect_common(self, decrypt: bool) -> dict | None:
        src = self.input_var.get().strip()
        dst = self.output_var.get().strip()
        if not src:
            messagebox.showwarning("缺少文件", "请先选择要处理的文件。")
            return None
        if not os.path.isfile(src):
            messagebox.showerror("文件不存在", f"找不到文件：\n{src}")
            return None
        if not dst:
            self._suggest_output()
            dst = self.output_var.get().strip()
        if os.path.abspath(src) == os.path.abspath(dst):
            messagebox.showerror("路径冲突", "输出文件不能与输入文件相同。")
            return None
        if os.path.exists(dst) and not messagebox.askyesno(
                "文件已存在", f"输出文件已存在，是否覆盖？\n{os.path.basename(dst)}"):
            return None

        key_text = self.key_var.get()
        if not key_text:
            messagebox.showwarning("缺少密钥", "请输入口令或十六进制密钥。")
            return None

        hex_mode = self.key_mode_var.get() == "十六进制"
        if decrypt and hex_mode:
            cleaned = "".join(key_text.split())
            if len(cleaned) not in (32, 48, 64):
                messagebox.showerror(
                    "密钥格式错误",
                    "十六进制密钥应为 32 / 48 / 64 个十六进制字符，"
                    f"当前为 {len(cleaned)} 个。")
                return None
        return {"src": src, "dst": dst, "key": key_text, "hex": hex_mode}

    # ------------------------------------------------------------------
    # 加密
    # ------------------------------------------------------------------
    def start_encrypt(self) -> None:
        if self._busy:
            return
        params = self._collect_common(decrypt=False)
        if params is None:
            return

        key_size = BITS_TO_BYTES[self.bits_var.get()]
        mode = self.mode_var.get()
        kwargs = {
            "mode": mode,
            "key_size": key_size,
            "iterations": DEFAULT_ITERATIONS,
            "use_hmac": True,
        }
        if params["hex"]:
            kwargs["key_hex"] = params["key"]
        else:
            kwargs["passphrase"] = params["key"]

        self._log(f"开始加密：{os.path.basename(params['src'])}", "tip")
        self._log(f"参数：{self.bits_var.get()} / {mode} / "
                  f"{'原始密钥' if params['hex'] else 'PBKDF2 口令派生'} / HMAC-SHA256")
        self._launch(encrypt_file, params["src"], params["dst"], kwargs, "加密")

    # ------------------------------------------------------------------
    # 解密
    # ------------------------------------------------------------------
    def start_decrypt(self) -> None:
        if self._busy:
            return
        params = self._collect_common(decrypt=True)
        if params is None:
            return

        # 先读取文件头，展示文件中记录的真实参数
        try:
            header = peek_header(params["src"])
        except AesError as exc:
            messagebox.showerror("无法识别的文件", str(exc))
            self._log(f"读取文件头失败：{exc}", "err")
            return

        self._log(f"开始解密：{os.path.basename(params['src'])}", "tip")
        self._log(f"文件头参数：{header.aes_name} / {header.mode} / {header.kdf_name} / "
                  f"HMAC={'有' if header.has_hmac else '无'}")
        self._log(f"IV = {header.iv.hex()}")

        # 界面上展示的强度与模式同步为文件头中的真实参数，避免与加密设置混淆
        self.bits_var.set(BYTES_TO_BITS.get(header.key_size, self.bits_var.get()))
        self.mode_var.set(header.mode)

        if params["hex"] and header.kdf == 1:
            messagebox.showerror(
                "密钥类型不匹配",
                "该文件使用口令派生密钥，请把密钥格式切换为「文本口令」。")
            return
        if not params["hex"] and header.kdf == 0:
            messagebox.showerror(
                "密钥类型不匹配",
                "该文件使用十六进制原始密钥，请把密钥格式切换为「十六进制原始密钥」。")
            return

        kwargs = {"key_hex": params["key"]} if params["hex"] else {"passphrase": params["key"]}
        self._launch(decrypt_file, params["src"], params["dst"], kwargs, "解密")

    # ------------------------------------------------------------------
    # 工作线程调度
    # ------------------------------------------------------------------
    def _launch(self, func, src: str, dst: str, kwargs: dict, label: str) -> None:
        self._cancel.clear()
        self._queue = queue.Queue()
        self.progress_var.set(0.0)
        self._set_busy(True)
        self._set_status(f"正在{label}…")
        self._label = label

        def progress(pct: float) -> None:
            self._queue.put(("progress", pct))

        self._worker = threading.Thread(
            target=self._run_job,
            args=(func, src, dst, kwargs, progress),
            daemon=True,
        )
        self._worker.start()
        self.after(60, self._poll)

    def _run_job(self, func, src, dst, kwargs, progress) -> None:
        try:
            result = func(src, dst, progress=progress,
                          should_stop=self._cancel.is_set, **kwargs)
            self._queue.put(("done", result))
        except OperationCancelled:
            self._queue.put(("cancelled", None))
        except (AesError, OSError, PermissionError) as exc:
            self._queue.put(("error", str(exc)))
        except Exception:  # pragma: no cover - 兜底
            self._queue.put(("error", traceback.format_exc()))

    def _poll(self) -> None:
        last_pct = -1.0
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                if kind == "progress":
                    pct = float(payload)
                    self.progress_var.set(pct)
                    if pct - last_pct >= 1.0 or pct >= 100:
                        last_pct = pct
                        self.percent_var.set(f"{pct:.0f}%")
                elif kind == "done":
                    self._on_done(payload)
                elif kind == "error":
                    self._on_error(payload)
                elif kind == "cancelled":
                    self._on_cancelled()
        except queue.Empty:
            pass

        if self._busy:
            self.after(60, self._poll)

    def _on_done(self, result: dict) -> None:
        self._set_busy(False)
        self.progress_var.set(100.0)
        self.percent_var.set("100%")
        self._set_status("完成")

        encrypting = result["operation"] == "encrypt"
        if encrypting:
            self._log(
                f"加密完成：{result['plaintext_size']:,} 字节 → "
                f"{result['ciphertext_size']:,} 字节，耗时 {result['elapsed']:.3f} 秒", "ok")
            self._log(f"文件头 {result['header_size']} 字节 + 密文 + 32 字节 HMAC；"
                      f"IV = {result['iv']}")
            self._log(f"明文 SHA-256 = {result['sha256_src']}")
            self._log(f"密文 SHA-256 = {result['sha256_dst']}")
            self._log(f"输出：{result['dst']}", "ok")
        else:
            self._log(
                f"解密完成：{result['ciphertext_size']:,} 字节 → "
                f"{result['plaintext_size']:,} 字节，耗时 {result['elapsed']:.3f} 秒", "ok")
            self._log(f"明文 SHA-256 = {result['sha256_dst']}")
            self._log(f"输出：{result['dst']}", "ok")
            self._verify_against_original(result)

        messagebox.showinfo("完成", f"{self._label}完成，输出文件：\n{result['dst']}")

    def _verify_against_original(self, result: dict) -> None:
        """解密后如果原始明文还在，自动比对 SHA-256 证明还原正确。"""
        src = result["src"]
        if not src.lower().endswith(".aes"):
            return
        original = src[:-4]
        if not os.path.isfile(original):
            return
        same = sha256_file(original) == sha256_file(result["dst"])
        if same:
            self._log(f"✔ 与原始文件 {os.path.basename(original)} 的 SHA-256 完全一致，"
                      f"解密结果正确", "ok")
        else:
            self._log("✘ 与原始文件摘要不一致，请检查密钥与文件", "err")

    def _on_error(self, message: str) -> None:
        self._set_busy(False)
        self.progress_var.set(0.0)
        self._set_status("失败")
        self._log(f"{self._label}失败：{message}", "err")
        messagebox.showerror(f"{self._label}失败", message)

    def _on_cancelled(self) -> None:
        self._set_busy(False)
        self.progress_var.set(0.0)
        self._set_status("已取消")
        self._log("操作已取消（未生成输出文件）。", "err")


def main() -> None:
    app = AesApp()
    app.mainloop()


if __name__ == "__main__":
    main()
