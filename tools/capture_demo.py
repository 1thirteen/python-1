"""
tools/capture_demo.py
=====================
自动化演示脚本：启动图形界面，真实执行一次"加密 + 解密"，
并在关键步骤截图，用于课程报告中的运行结果展示。

用法（在项目根目录下执行）：
    python tools/capture_demo.py

说明：脚本会把 tkinter 的弹窗替换成静默返回，以便无人值守地跑完整流程；
界面上的所有操作与手动点击完全一致，日志与进度都是程序真实运行的输出。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from PIL import ImageGrab  # noqa: E402

import aes_gui  # noqa: E402

OUT_DIR = ROOT / "docs"
OUT_DIR.mkdir(exist_ok=True)

KEY = "Python2026-期末考核"
SRC = "samples/plaintext.txt"
ENC = "samples/plaintext.txt.aes"
DEC = "samples/plaintext.dec.txt"


class _SilentDialogs:
    """把模态弹窗替换成静默返回，避免无人值守时阻塞流程。"""

    @staticmethod
    def showinfo(*_a, **_k):
        return "ok"

    @staticmethod
    def showwarning(*_a, **_k):
        return "ok"

    @staticmethod
    def showerror(*_a, **_k):
        return "ok"

    @staticmethod
    def askyesno(*_a, **_k):
        return True

    @staticmethod
    def askokcancel(*_a, **_k):
        return True


aes_gui.messagebox = _SilentDialogs()

app = aes_gui.AesApp()
app.attributes("-topmost", True)
app.update_idletasks()

# 把窗口摆到屏幕左上角附近，保证截图区域完整
app.geometry(f"+{app.px(60)}+{app.px(30)}")
app.update()


def shot(name: str) -> str:
    app.update_idletasks()
    app.update()
    x, y = app.winfo_rootx(), app.winfo_rooty()
    w, h = app.winfo_width(), app.winfo_height()
    image = ImageGrab.grab(bbox=(x, y, x + w, y + h), all_screens=True)
    path = OUT_DIR / name
    image.save(path)
    print(f"[shot] {path}  {image.size[0]}x{image.size[1]}")
    return str(path)


def wait_idle(callback, tries: int = 0) -> None:
    """轮询等待后台线程结束。"""
    if app._busy and tries < 600:
        app.after(100, lambda: wait_idle(callback, tries + 1))
    else:
        app.after(350, callback)


def do_encrypt() -> None:
    print("[step] 加密")
    app.input_var.set(SRC)
    app.output_var.set(ENC)
    app.key_var.set(KEY)
    app.key_mode_var.set("文本口令")
    app.bits_var.set("AES-256")
    app.mode_var.set("CBC")
    app._refresh_hint()
    app.update()
    app.start_encrypt()
    wait_idle(after_encrypt)


def after_encrypt() -> None:
    shot("运行结果-1-加密.png")
    do_decrypt()


def do_decrypt() -> None:
    print("[step] 解密")
    app.input_var.set(ENC)
    app.output_var.set(DEC)
    app.key_var.set(KEY)
    app.key_mode_var.set("文本口令")
    app.start_decrypt()
    wait_idle(after_decrypt)


def after_decrypt() -> None:
    shot("运行结果-2-解密.png")
    do_wrong_key()


def do_wrong_key() -> None:
    """演示密钥错误时被完整性校验拦下。"""
    print("[step] 错误密钥")
    app.input_var.set(ENC)
    app.output_var.set("samples/__wrong_key_should_not_exist.txt")
    app.key_var.set("错误的密钥")
    app.key_mode_var.set("文本口令")
    app.start_decrypt()
    wait_idle(after_wrong_key)


def after_wrong_key() -> None:
    shot("运行结果-3-密钥错误.png")
    print("[done]")
    app.after(300, app.destroy)


app.after(900, do_encrypt)
app.mainloop()
print("FINISHED")
