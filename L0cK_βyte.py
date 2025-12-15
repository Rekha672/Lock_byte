"""
L0cK_βyte - AES File Encryptor (Final Working Model)

Includes:
 - Encrypted output always saved as .enc
 - Stores original extension inside encrypted file header
 - Restores original extension during decrypt automatically
 - Works for all formats (docx/pdf/jpg/mp4/mp3/etc.)
 - AES-CBC + AES-GCM (GCM recommended)
 - PBKDF2 password key OR random/imported key
 - Performance logging (safe if CSV is locked)
 - Buttons to open last output file/folder
 - Checkbox to auto-open output file after encrypt/decrypt
 -Author: REKHA CHAPAGAIN: B01802329
"""

import os
import sys
import threading
import time
import struct
import csv
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util.Padding import pad, unpad

# ------------------------
# Sky-Blue UI Theme
# ------------------------
BG_MAIN = "#ddecf8"   # light sky blue (window background)
BG_FRAME = "#b7cee1"  # slightly deeper sky blue (frames)
FG_TEXT = "#C7DFF7"   # dark blue text
TXT_BG = "#ffffff"    # white textbox background
# ------------------------
# Configuration
# ------------------------
BLOCK_SIZE = 16
KEY_LENGTH = 32
PBKDF2_ITERATIONS = 200_000

PERF_LOG = Path("results/performance_log.csv")
os.makedirs(PERF_LOG.parent, exist_ok=True)

MAGIC = b"AESF"
EXT_MAX_BYTES = 32


# ------------------------
# Utility functions
# ------------------------
def derive_key_from_password(password: str, salt: bytes, iterations=PBKDF2_ITERATIONS) -> bytes:
    return PBKDF2(password.encode("utf-8"), salt, dkLen=KEY_LENGTH, count=iterations)


def save_performance_log(task: str, filename: str, size_bytes: int, elapsed_s: float):
    header = ["timestamp", "task", "file", "size_bytes", "elapsed_seconds"]
    exists = PERF_LOG.exists()
    try:
        with open(PERF_LOG, "a", newline="", encoding="utf-8") as csvfile:
            w = csv.writer(csvfile)
            if not exists:
                w.writerow(header)
            w.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), task, filename, size_bytes, f"{elapsed_s:.4f}"])
    except PermissionError:
        # CSV likely open in Excel; do not break encryption
        pass
    except Exception:
        pass


def reveal_in_file_explorer(path: str):
    """Open folder and highlight file (Windows). On macOS/Linux opens folder."""
    try:
        path = os.path.abspath(path)
        if os.name == "nt":
            os.system(f'explorer /select,"{path}"')
        elif sys.platform == "darwin":
            os.system(f'open -R "{path}"')
        else:
            folder = os.path.dirname(path)
            os.system(f'xdg-open "{folder}"')
    except Exception:
        pass


def open_file_default_app(path: str):
    """Open file with default OS app."""
    try:
        path = os.path.abspath(path)
        if os.name == "nt":
            os.startfile(path)
        elif sys.platform == "darwin":
            os.system(f'open "{path}"')
        else:
            os.system(f'xdg-open "{path}"')
    except Exception as e:
        messagebox.showerror("Open error", f"Could not open file:\n{e}")


# ------------------------
# Encrypted file format
# ------------------------
def write_encrypted_file(out_path: str, mode_flag: int, key_source: int,
                         salt: bytes, nonce: bytes, ciphertext: bytes,
                         tag: bytes | None, original_ext: str):

    ext_bytes = (original_ext or "").encode("utf-8", errors="replace")
    if len(ext_bytes) > EXT_MAX_BYTES:
        ext_bytes = ext_bytes[:EXT_MAX_BYTES]

    with open(out_path, "wb") as f:
        f.write(MAGIC)
        f.write(struct.pack("B", mode_flag))
        f.write(struct.pack("B", key_source))
        f.write(salt if salt else bytes(16))
        f.write(struct.pack("B", len(ext_bytes)))
        f.write(ext_bytes)
        f.write(struct.pack("B", len(nonce)))
        f.write(nonce)
        f.write(ciphertext)
        if tag:
            f.write(tag)


def read_encrypted_file(in_path: str):
    with open(in_path, "rb") as f:
        if f.read(4) != MAGIC:
            raise ValueError("Invalid encrypted file (missing AESF header).")

        mode_flag = struct.unpack("B", f.read(1))[0]
        key_source = struct.unpack("B", f.read(1))[0]
        salt = f.read(16)

        ext_len = struct.unpack("B", f.read(1))[0]
        if ext_len > EXT_MAX_BYTES:
            raise ValueError("Corrupted header (extension too large).")

        original_ext = f.read(ext_len).decode("utf-8", errors="replace")

        nonce_len = struct.unpack("B", f.read(1))[0]
        nonce = f.read(nonce_len)

        rest = f.read()
        tag = None
        ciphertext = rest

        if mode_flag == 1:
            if len(rest) < 16:
                raise ValueError("Invalid GCM data (too short).")
            tag = rest[-16:]
            ciphertext = rest[:-16]

        return mode_flag, key_source, salt, nonce, ciphertext, tag, original_ext


# ------------------------
# AES encrypt/decrypt
# ------------------------
def aes_encrypt_bytes(plaintext: bytes, key: bytes, mode_flag: int):
    if mode_flag == 0:
        iv = get_random_bytes(BLOCK_SIZE)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        ct = cipher.encrypt(pad(plaintext, BLOCK_SIZE))
        return iv, ct, None
    else:
        nonce = get_random_bytes(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        ct = cipher.encrypt(plaintext)
        tag = cipher.digest()
        return nonce, ct, tag


def aes_decrypt_bytes(ciphertext: bytes, key: bytes, mode_flag: int, nonce: bytes, tag: bytes | None):
    if mode_flag == 0:
        cipher = AES.new(key, AES.MODE_CBC, nonce)
        pt = unpad(cipher.decrypt(ciphertext), BLOCK_SIZE)
        return pt
    else:
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        pt = cipher.decrypt_and_verify(ciphertext, tag)
        return pt


# ------------------------
# GUI App
# ------------------------
class AESApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("L0cK_βyte")
        self.geometry("740x640")
        self.resizable(False, False)
        self.configure(bg=BG_MAIN)

        self._key = None
        self._key_source = 0
        self.last_output_path = None
        self.auto_open_var = tk.BooleanVar(value=True)  # ✅ checkbox state

        self.create_widgets()
        self.generate_random_key()
        self.on_key_mode_change()

    def create_widgets(self):
        tk.Label(self, text="L0cK_βyte", font=("Segoe UI", 18, "bold")).pack(pady=(12, 4))
        tk.Label(self, text="AES-256 File Encryption / Decryption", font=("Segoe UI", 11)).pack(pady=(0, 10))

        frame_key = tk.LabelFrame(self, text="Key Options", padx=10, pady=10)
        frame_key.pack(fill="x", padx=14, pady=6)

        self.key_mode = tk.StringVar(value="password")
        ttk.Radiobutton(frame_key, text="Random Key (auto)", variable=self.key_mode, value="random",
                        command=self.on_key_mode_change).grid(row=0, column=0, sticky="w")
        ttk.Radiobutton(frame_key, text="Password (PBKDF2)", variable=self.key_mode, value="password",
                        command=self.on_key_mode_change).grid(row=1, column=0, sticky="w")
        ttk.Radiobutton(frame_key, text="Load Key (.key file)", variable=self.key_mode, value="import",
                        command=self.on_key_mode_change).grid(row=2, column=0, sticky="w")

        ttk.Button(frame_key, text="Generate Random Key", command=self.generate_random_key).grid(row=0, column=1, padx=8)
        ttk.Button(frame_key, text="Save Key", command=self.save_key_to_file).grid(row=2, column=1, padx=8)
        ttk.Button(frame_key, text="Load Key", command=self.load_key_file).grid(row=2, column=2, padx=8)

        tk.Label(frame_key, text="Password:").grid(row=1, column=1, sticky="e")
        self.password_entry = ttk.Entry(frame_key, show="*", width=26)
        self.password_entry.grid(row=1, column=2, sticky="w")

        self.key_text = tk.Text(frame_key, height=2, width=82)
        self.key_text.grid(row=3, column=0, columnspan=3, pady=(10, 0))
        self.key_text.config(state="disabled")

        frame_mode = tk.LabelFrame(self, text="Encryption Mode", padx=10, pady=10)
        frame_mode.pack(fill="x", padx=14, pady=6)

        self.mode_var = tk.StringVar(value="GCM")
        ttk.Radiobutton(frame_mode, text="AES-CBC", variable=self.mode_var, value="CBC").grid(row=0, column=0, sticky="w", padx=6)
        ttk.Radiobutton(frame_mode, text="AES-GCM (recommended)", variable=self.mode_var, value="GCM").grid(row=0, column=1, sticky="w", padx=6)

        frame_actions = tk.Frame(self)
        frame_actions.pack(fill="x", padx=14, pady=8)

        ttk.Button(frame_actions, text="Encrypt File", command=self.browse_encrypt, width=22).grid(row=0, column=0, padx=6)
        ttk.Button(frame_actions, text="Decrypt File", command=self.browse_decrypt, width=22).grid(row=0, column=1, padx=6)
        ttk.Button(frame_actions, text="Open Performance Log", command=self.open_performance_log, width=22).grid(row=0, column=2, padx=6)

        ttk.Button(frame_actions, text="Open Last Output File", command=self.open_last_output_file, width=22).grid(row=1, column=0, padx=6, pady=(8, 0))
        ttk.Button(frame_actions, text="Open Output Folder", command=self.open_last_output_folder, width=22).grid(row=1, column=1, padx=6, pady=(8, 0))

        # ✅ NEW checkbox
        ttk.Checkbutton(
            frame_actions,
            text="Automatically open output file after completion",
            variable=self.auto_open_var
        ).grid(row=2, column=0, columnspan=2, sticky="w", padx=6, pady=(8, 0))

        frame_progress = tk.LabelFrame(self, text="Progress", padx=10, pady=10)
        frame_progress.pack(fill="x", padx=14, pady=6)

        self.progress = ttk.Progressbar(frame_progress, orient="horizontal", length=680, mode="indeterminate")
        self.progress.pack()
        self.progress_label = tk.Label(frame_progress, text="Idle")
        self.progress_label.pack(pady=(6, 0))

        frame_status = tk.LabelFrame(self, text="Status", padx=10, pady=10)
        frame_status.pack(fill="both", expand=True, padx=14, pady=6)

        self.status_box = tk.Text(frame_status, height=12)
        self.status_box.pack(fill="both", expand=True)
        self.status_box.config(state="disabled")

    def log_status(self, msg: str):
        self.status_box.config(state="normal")
        self.status_box.insert("end", f"[{time.strftime('%H:%M:%S')}] {msg}\n")
        self.status_box.see("end")
        self.status_box.config(state="disabled")

    def start_work(self, text="Working..."):
        self.progress_label.config(text=text)
        self.progress.start(10)

    def end_work(self):
        self.progress.stop()
        self.progress_label.config(text="Idle")

    def update_key_display(self):
        self.key_text.config(state="normal")
        self.key_text.delete("1.0", "end")
        self.key_text.insert("1.0", self._key.hex() if self._key else "No key.")
        self.key_text.config(state="disabled")

    def on_key_mode_change(self):
        mode = self.key_mode.get()
        if mode == "password":
            self.password_entry.config(state="normal")
        else:
            self.password_entry.delete(0, "end")
            self.password_entry.config(state="disabled")

    def generate_random_key(self):
        self._key = get_random_bytes(KEY_LENGTH)
        self._key_source = 0
        self.update_key_display()
        self.log_status("Generated random 256-bit key.")

    def save_key_to_file(self):
        if not self._key:
            messagebox.showwarning("No key", "No key available to save.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".key",
                                            filetypes=[("Key files", "*.key"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(self._key)
            self.log_status(f"Key saved: {path}")
            messagebox.showinfo("Saved", f"Key saved to:\n{path}")
            reveal_in_file_explorer(path)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save key:\n{e}")

    def load_key_file(self):
        path = filedialog.askopenfilename(filetypes=[("Key files", "*.key"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, "rb") as f:
                key = f.read()
            if len(key) != KEY_LENGTH:
                raise ValueError("Key file must be exactly 32 bytes (AES-256).")
            self._key = key
            self._key_source = 2
            self.update_key_display()
            self.log_status(f"Key loaded: {path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load key:\n{e}")

    def open_last_output_file(self):
        if not self.last_output_path or not os.path.exists(self.last_output_path):
            messagebox.showinfo("No file", "No output file available yet.")
            return
        open_file_default_app(self.last_output_path)

    def open_last_output_folder(self):
        if not self.last_output_path or not os.path.exists(self.last_output_path):
            messagebox.showinfo("No folder", "No output file available yet.")
            return
        reveal_in_file_explorer(self.last_output_path)

    def browse_encrypt(self):
        in_path = filedialog.askopenfilename(title="Select file to encrypt")
        if not in_path:
            return

        base_dir = os.path.dirname(in_path)
        base_name = os.path.basename(in_path)
        suggested = base_name + ".enc"

        out_path = filedialog.asksaveasfilename(
            title="Save encrypted file as",
            defaultextension=".enc",
            initialdir=base_dir,
            initialfile=suggested,
            filetypes=[("Encrypted files", "*.enc"), ("All files", "*.*")]
        )
        if not out_path:
            return
        if not out_path.lower().endswith(".enc"):
            out_path += ".enc"

        mode = self.key_mode.get()
        if mode == "password":
            pw = self.password_entry.get().strip()
            if not pw:
                messagebox.showwarning("Password missing", "Enter a password first.")
                return
            salt = get_random_bytes(16)
            key = derive_key_from_password(pw, salt)
            key_src = 1
        elif mode == "import":
            if not self._key:
                messagebox.showwarning("Key missing", "Load a .key file first.")
                return
            key = self._key
            salt = bytes(16)
            key_src = 2
        else:
            if not self._key:
                self.generate_random_key()
            key = self._key
            salt = bytes(16)
            key_src = 0

        mode_flag = 0 if self.mode_var.get() == "CBC" else 1

        threading.Thread(
            target=self._encrypt_file_thread,
            args=(in_path, out_path, key, mode_flag, key_src, salt),
            daemon=True
        ).start()

    def browse_decrypt(self):
        in_path = filedialog.askopenfilename(title="Select .enc file to decrypt",
                                             filetypes=[("Encrypted files", "*.enc"), ("All files", "*.*")])
        if not in_path:
            return

        try:
            mode_flag, key_source, salt, nonce, ciphertext, tag, original_ext = read_encrypted_file(in_path)
        except Exception as e:
            messagebox.showerror("Error", f"Invalid encrypted file:\n{e}")
            return

        base_dir = os.path.dirname(in_path)
        suggested_name = os.path.basename(in_path)
        if suggested_name.lower().endswith(".enc"):
            suggested_name = suggested_name[:-4]

        out_path = filedialog.asksaveasfilename(
            title="Save decrypted file as (no need to type extension)",
            initialdir=base_dir,
            initialfile=suggested_name,
            defaultextension="",
            filetypes=[("All files", "*.*")]
        )
        if not out_path:
            return

        if key_source == 1:
            pw = self.password_entry.get().strip()
            if not pw:
                messagebox.showwarning("Password required", "This file needs the password. Enter it in Password field.")
                return
            key = derive_key_from_password(pw, salt)
        elif key_source == 2:
            if not self._key:
                messagebox.showwarning("Key required", "This file needs a .key file. Load the key first.")
                return
            key = self._key
        else:
            if not self._key:
                messagebox.showwarning("Key required", "This file was encrypted with a random key. Load the same key.")
                return
            key = self._key

        threading.Thread(
            target=self._decrypt_file_thread_parsed,
            args=(in_path, out_path, key, mode_flag, nonce, ciphertext, tag, original_ext),
            daemon=True
        ).start()

    def _encrypt_file_thread(self, in_path, out_path, key, mode_flag, key_src, salt_bytes):
        try:
            self.after(0, self.start_work, "Encrypting...")
            self.after(0, self.log_status, f"Encrypting: {in_path}")

            start_t = time.time()
            filesize = os.path.getsize(in_path)

            with open(in_path, "rb") as f:
                plaintext = f.read()

            original_ext = Path(in_path).suffix
            nonce, ciphertext, tag = aes_encrypt_bytes(plaintext, key, mode_flag)

            write_encrypted_file(out_path, mode_flag, key_src, salt_bytes, nonce, ciphertext, tag, original_ext)

            elapsed = time.time() - start_t
            save_performance_log("encrypt", os.path.basename(in_path), filesize, elapsed)

            self.last_output_path = out_path
            self.after(0, self.log_status, f"Encrypted saved: {out_path} in {elapsed:.3f}s")
            self.after(0, messagebox.showinfo, "Encryption complete", f"Encrypted file saved as:\n{out_path}")

            if self.auto_open_var.get():
                self.after(0, open_file_default_app, out_path)

        except Exception as e:
            self.after(0, self.log_status, f"Encryption failed: {e}")
            self.after(0, messagebox.showerror, "Encryption error", str(e))
        finally:
            self.after(0, self.end_work)

    def _decrypt_file_thread_parsed(self, in_path, out_path, key, mode_flag, nonce, ciphertext, tag, original_ext):
        try:
            self.after(0, self.start_work, "Decrypting...")
            self.after(0, self.log_status, f"Decrypting: {in_path}")

            start_t = time.time()
            filesize = os.path.getsize(in_path)

            plaintext = aes_decrypt_bytes(ciphertext, key, mode_flag, nonce, tag)

            out_path_obj = Path(out_path)
            if out_path_obj.suffix:
                final_out = str(out_path_obj)
            else:
                final_out = str(out_path_obj) + (original_ext or "")

            with open(final_out, "wb") as f:
                f.write(plaintext)

            elapsed = time.time() - start_t
            save_performance_log("decrypt", os.path.basename(in_path), filesize, elapsed)

            self.last_output_path = final_out
            self.after(0, self.log_status, f"Decrypted saved: {final_out} in {elapsed:.3f}s")
            self.after(0, messagebox.showinfo, "Decryption complete", f"File restored successfully:\n{final_out}")

            if self.auto_open_var.get():
                self.after(0, open_file_default_app, final_out)

        except Exception as e:
            self.after(0, self.log_status, f"Decryption failed: {e}")
            self.after(0, messagebox.showerror, "Decryption error", str(e))
        finally:
            self.after(0, self.end_work)

    def open_performance_log(self):
        if not PERF_LOG.exists():
            messagebox.showinfo("No log", "Performance log not found yet.")
            return
        try:
            if os.name == "nt":
                os.startfile(PERF_LOG)
            else:
                import subprocess
                subprocess.Popen(["xdg-open", str(PERF_LOG)])
        except Exception:
            messagebox.showinfo("Log location", str(PERF_LOG))


if __name__ == "__main__":
    app = AESApp()
    app.mainloop()
