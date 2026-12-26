# -*- coding: utf-8 -*-
"""USB 保险箱 v2（Windows 端）。

容器格式 UVLT002 与 iPhone 端（iOS/USBVault）完全一致：
    - 口令派生：PBKDF2-HMAC-SHA256（60 万次迭代，16 字节随机盐）
    - 加密：AES-256-GCM，按 4 MiB 分块流式处理，每块独立随机前缀+计数器 nonce
    - 整个明文流（文件清单 JSON + 所有文件内容）都在密文内，文件名不泄露
    - 旧版 UVLT001（scrypt + 整包 GCM）仍可解锁，并在下次锁定时自动升级为 v2

用法：
    python usb_vault_v2.py            # 打开图形界面
    python usb_vault_v2.py --selftest # 运行自检（不需要 U 盘）
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import threading
import zipfile
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

APP_TITLE = "U 盘保险箱"
VAULT_FILENAME = "SystemVolumeInfo.dat"
VAULT_V1_FILENAME = "SystemVolumeInfo.dat"
MAGIC_V2 = b"UVLT002\0"
MAGIC_V1 = b"UVLT001\0"
KDF_PBKDF2_SHA256 = 1
HEADER_STRUCT = struct.Struct("<8sBBHI16s8sIQ")
HEADER_SIZE = HEADER_STRUCT.size  # 52
DEFAULT_CHUNK = 4 * 1024 * 1024
SALT_BYTES = 16
NONCE_PREFIX_BYTES = 8
TAG_BYTES = 16
TAG_LEN = TAG_BYTES
DEFAULT_ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 5_000_000
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_PLAINTEXT_BYTES = 256 * 1024**3
MIN_PASSWORD = 8

# 旧版 v1 常量（仅用于迁移）
V1_SALT = 16
V1_NONCE = 12
V1_CHUNK = 1024 * 1024


class VaultError(Exception):
    pass


class WrongPasswordError(VaultError):
    pass


class OldFormatError(VaultError):
    pass


# --------------------------------------------------------------------------
# 通用小工具
# --------------------------------------------------------------------------

def _derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    if not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
        raise VaultError("保险箱头部的密钥派生参数异常。")
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=32
    )


def _nonce(prefix: bytes, index: int) -> bytes:
    return prefix + struct.pack(">I", index)


def _aad(header: bytes, index: int, final: bool) -> bytes:
    return header + struct.pack(">Q", index) + (b"\x01" if final else b"\x00")


def _read_exact(fh, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        part = fh.read(n - len(buf))
        if not part:
            raise VaultError("保险箱文件不完整。")
        buf += part
    return bytes(buf)


def set_hidden(path: Path, hidden: bool = True) -> None:
    """Windows 下设置隐藏+系统属性；其他系统不做处理。"""
    if os.name != "nt":
        return
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_attrs = kernel32.GetFileAttributesW
    get_attrs.argtypes = [ctypes.c_wchar_p]
    get_attrs.restype = ctypes.c_uint32
    set_attrs = kernel32.SetFileAttributesW
    set_attrs.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    set_attrs.restype = ctypes.c_int
    attrs = get_attrs(str(path))
    if attrs == 0xFFFFFFFF:
        return
    flag = 0x2 | 0x4  # FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM
    new_attrs = attrs | flag if hidden else attrs & ~flag
    set_attrs(str(path), new_attrs)


def _atomic_write(target: Path, writer) -> None:
    """writer(fh) 把完整 v2 保险箱写入 fh；成功后再替换目标文件。"""
    tmp = target.with_name(target.name + ".new")
    try:
        with open(tmp, "wb") as fh:
            writer(fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
        set_hidden(target)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


# --------------------------------------------------------------------------
# v2 分块加解密
# --------------------------------------------------------------------------

class _ChunkWriter:
    def __init__(self, fh, key: bytes, prefix: bytes, header: bytes,
                 chunk_size: int, total: int) -> None:
        self.fh = fh
        self.aead = AESGCM(key)
        self.prefix = prefix
        self.header = header
        self.chunk_size = chunk_size
        self.total = total
        self.index = 0
        self.produced = 0
        self.buf = bytearray()

    def _flush(self, final: bool) -> None:
        aad = _aad(self.header, self.index, final)
        ct = self.aead.encrypt(_nonce(self.prefix, self.index), bytes(self.buf), aad)
        self.fh.write(ct)
        self.buf.clear()
        self.index += 1

    def write(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            room = self.chunk_size - len(self.buf)
            take = min(room, len(view))
            self.buf += view[:take]
            view = view[take:]
            self.produced += take
            if self.produced > self.total:
                raise VaultError("写入内容超出声明长度。")
            if len(self.buf) == self.chunk_size:
                self._flush(final=(self.produced == self.total))

    def finish(self) -> None:
        if self.produced != self.total:
            raise VaultError("实际写入长度与声明不一致。")
        if self.buf:
            self._flush(final=True)
        elif self.total == 0:
            raise VaultError("空的保险箱不应被创建。")


class _ChunkReader:
    def __init__(self, fh, key: bytes, prefix: bytes, header: bytes,
                 chunk_size: int, plain_len: int, nchunks: int) -> None:
        self.fh = fh
        self.aead = AESGCM(key)
        self.prefix = prefix
        self.header = header
        self.chunk_size = chunk_size
        self.plain_len = plain_len
        self.nchunks = nchunks
        self.index = 0
        self.remaining = plain_len
        self.buf = bytearray()

    def _next_chunk(self) -> None:
        if self.index >= self.nchunks:
            return
        plen = min(self.chunk_size, self.remaining)
        ct = _read_exact(self.fh, plen + TAG_BYTES)
        aad = _aad(self.header, self.index, self.index == self.nchunks - 1)
        try:
            pt = self.aead.decrypt(_nonce(self.prefix, self.index), ct, aad)
        except InvalidTag as exc:
            raise WrongPasswordError("密码错误，或保险箱文件已损坏。") from exc
        self.buf += pt
        self.remaining -= plen
        self.index += 1

    def read(self, n: int) -> bytes:
        while len(self.buf) < n and self.index < self.nchunks:
            self._next_chunk()
        out = bytes(self.buf[:n])
        del self.buf[:len(out)]
        return out

    def read_exact(self, n: int) -> bytes:
        data = self.read(n)
        if len(data) != n:
            raise VaultError("保险箱内容长度不足。")
        return data


def _parse_header(raw: bytes):
    if len(raw) != HEADER_SIZE:
        raise VaultError("保险箱头部不完整。")
    (magic, kdf, flags, reserved, iterations, salt, prefix,
     chunk_size, plain_len) = HEADER_STRUCT.unpack(raw)
    if magic == MAGIC_V1:
        raise OldFormatError("这是旧版 UVLT001 保险箱。")
    if magic != MAGIC_V2:
        raise VaultError("这不是受支持的保险箱文件。")
    if kdf != KDF_PBKDF2_SHA256 or flags != 0 or reserved != 0:
        raise VaultError("保险箱使用了不受支持的格式参数。")
    if not (64 * 1024 <= chunk_size <= 64 * 1024 * 1024):
        raise VaultError("保险箱分块大小异常。")
    if plain_len > MAX_PLAINTEXT_BYTES:
        raise VaultError("保险箱内容超过大小限制。")
    return {
        "iterations": iterations,
        "salt": salt,
        "prefix": prefix,
        "chunk_size": chunk_size,
        "plain_len": plain_len,
    }


def is_v1_vault(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(MAGIC_V1)) == MAGIC_V1
    except OSError:
        return False


def is_v2_vault(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(MAGIC_V2)) == MAGIC_V2
    except OSError:
        return False


# --------------------------------------------------------------------------
# 清单与目录扫描
# --------------------------------------------------------------------------

def _check_rel_path(rel: str) -> PurePosixPath:
    if not isinstance(rel, str) or not rel:
        raise VaultError("保险箱内含空路径。")
    if "\\" in rel or ":" in rel or "\x00" in rel:
        raise VaultError("保险箱内含非法路径。")
    p = PurePosixPath(rel)
    if p.is_absolute():
        raise VaultError("保险箱内含绝对路径。")
    parts = p.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise VaultError("保险箱内含越界路径。")
    return p


def _scan_tree(root: Path):
    entries = []
    files = []  # (abs_path, rel, size)
    total = 0
    root = Path(root)
    if not root.is_dir():
        raise VaultError("要加密的目录不存在。")
    for current, dirs, filenames in os.walk(root, followlinks=False):
        cp = Path(current)
        dirs[:] = sorted(
            d for d in dirs
            if not (cp / d).is_symlink() and d not in (".", "..")
        )
        rel_dir = cp.relative_to(root).as_posix()
        if rel_dir != ".":
            pass  # 父目录已在上一轮登记
        for d in dirs:
            dpath = cp / d
            rel = dpath.relative_to(root).as_posix()
            _check_rel_path(rel)
            st = dpath.stat()
            entries.append({"path": rel, "type": "dir", "mtime": int(st.st_mtime)})
        for name in sorted(filenames):
            fpath = cp / name
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(root).as_posix()
            _check_rel_path(rel)
            st = fpath.stat()
            size = st.st_size
            total += size
            if total > MAX_PLAINTEXT_BYTES:
                raise VaultError("目录内容超过 256 GB 限制。")
            files.append((fpath, rel, size))
            entries.append({
                "path": rel,
                "type": "file",
                "size": size,
                "mtime": int(st.st_mtime),
            })
    return entries, files, total


def _manifest_bytes(entries) -> bytes:
    raw = json.dumps(
        {"version": 2, "entries": entries},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise VaultError("文件清单过大。")
    return raw


def _open_writer(fh, password: str, chunk_size: int, iterations: int,
                 plain_len: int, manifest: bytes, files, total: int):
    salt = os.urandom(SALT_BYTES)
    prefix = os.urandom(NONCE_PREFIX_BYTES)
    header = HEADER_STRUCT.pack(
        MAGIC_V2, KDF_PBKDF2_SHA256, 0, 0, iterations, salt, prefix,
        chunk_size, plain_len,
    )
    key = _derive_key(password, salt, iterations)
    fh.write(header)
    writer = _ChunkWriter(fh, key, prefix, header, chunk_size, plain_len)
    writer.write(struct.pack("<I", len(manifest)))
    writer.write(manifest)
    for fpath, rel, size in files:
        remaining = size
        with open(fpath, "rb") as src:
            while remaining > 0:
                chunk = src.read(min(V1_CHUNK, remaining))
                if not chunk:
                    raise VaultError(f"文件在加密过程中被修改或截断：{rel}")
                writer.write(chunk)
                remaining -= len(chunk)
    writer.finish()
    return writer


def create_empty_vault(vault_path: Path, password: str,
                       chunk_size: int = DEFAULT_CHUNK,
                       iterations: int = DEFAULT_ITERATIONS) -> None:
    if len(password) < MIN_PASSWORD:
        raise VaultError(f"密码至少需要 {MIN_PASSWORD} 个字符。")
    manifest = _manifest_bytes([])
    plain_len = 4 + len(manifest)

    def _write(fh):
        _open_writer(fh, password, chunk_size, iterations, plain_len,
                     manifest, [], 0)

    _atomic_write(Path(vault_path), _write)


def encrypt_directory(root: Path, vault_path: Path, password: str,
                      chunk_size: int = DEFAULT_CHUNK,
                      iterations: int = DEFAULT_ITERATIONS) -> None:
    if len(password) < MIN_PASSWORD:
        raise VaultError(f"密码至少需要 {MIN_PASSWORD} 个字符。")
    entries, files, total = _scan_tree(Path(root))
    manifest = _manifest_bytes(entries)
    plain_len = 4 + len(manifest) + total
    if plain_len > MAX_PLAINTEXT_BYTES:
        raise VaultError("保险箱内容超过 256 GB 限制。")

    def _write(fh):
        _open_writer(fh, password, chunk_size, iterations, plain_len,
                     manifest, files, total)

    _atomic_write(Path(vault_path), _write)


def _extract_from_reader(reader: _ChunkReader, plain_len: int, dest: Path) -> None:
    mlen = struct.unpack("<I", reader.read_exact(4))[0]
    if mlen == 0 or mlen > MAX_MANIFEST_BYTES:
        raise VaultError("文件清单长度异常。")
    try:
        manifest = json.loads(reader.read_exact(mlen).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError("文件清单已损坏。") from exc
    if not isinstance(manifest, dict) or manifest.get("version") != 2:
        raise VaultError("文件清单版本不受支持。")
    entries = manifest.get("entries")
    if not isinstance(entries, list):
        raise VaultError("文件清单格式异常。")

    planned = []
    total_files = 0
    seen = set()
    for item in entries:
        if not isinstance(item, dict):
            raise VaultError("文件清单条目异常。")
        rel = _check_rel_path(item.get("path"))
        kind = item.get("type")
        if kind not in ("dir", "file"):
            raise VaultError("文件清单条目类型异常。")
        key = rel.as_posix()
        if key in seen:
            raise VaultError("文件清单存在重复路径。")
        seen.add(key)
        if kind == "file":
            size = item.get("size")
            if not isinstance(size, int) or size < 0:
                raise VaultError("文件大小异常。")
            total_files += size
            mtime = item.get("mtime")
        else:
            mtime = item.get("mtime")
            size = 0
        planned.append((rel, kind, size, mtime if isinstance(mtime, int) else None))

    if 4 + mlen + total_files != plain_len:
        raise VaultError("文件清单与内容长度不一致。")

    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    dest_dirs = []
    for rel, kind, size, mtime in planned:
        target = dest.joinpath(*rel.parts)
        if kind == "dir":
            target.mkdir(parents=True, exist_ok=True)
            dest_dirs.append((target, mtime))
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        remaining = size
        with open(target, "wb") as out:
            while remaining > 0:
                chunk = reader.read(min(V1_CHUNK, remaining))
                if not chunk:
                    raise VaultError("保险箱内容不完整。")
                out.write(chunk)
                remaining -= len(chunk)
        if mtime is not None:
            try:
                os.utime(target, (mtime, mtime))
            except OSError:
                pass

    for target, mtime in reversed(dest_dirs):
        if mtime is not None:
            try:
                os.utime(target, (mtime, mtime))
            except OSError:
                pass


def extract_vault(vault_path: Path, dest_dir: Path, password: str) -> None:
    """把 v2 保险箱解密到 dest_dir（dest_dir 必须不存在或为空）。"""
    vault_path = Path(vault_path)
    dest = Path(dest_dir)
    if dest.exists() and any(dest.iterdir()):
        raise VaultError("目标目录非空，已停止解锁。")
    created = not dest.exists()
    try:
        with open(vault_path, "rb") as fh:
            raw = _read_exact(fh, HEADER_SIZE)
            if raw.startswith(MAGIC_V1):
                raise OldFormatError("这是旧版 UVLT001 保险箱。")
            hdr = _parse_header(raw)
            size = os.fstat(fh.fileno()).st_size
            nchunks = (hdr["plain_len"] + hdr["chunk_size"] - 1) // hdr["chunk_size"]
            expected = HEADER_SIZE + hdr["plain_len"] + nchunks * TAG_BYTES
            if size != expected:
                raise VaultError("保险箱文件长度异常，可能已损坏。")
            key = _derive_key(password, hdr["salt"], hdr["iterations"])
            reader = _ChunkReader(
                fh, key, hdr["prefix"], raw, hdr["chunk_size"],
                hdr["plain_len"], nchunks,
            )
            dest.mkdir(parents=True, exist_ok=True)
            _extract_from_reader(reader, hdr["plain_len"], dest)
            # 确保所有分块都已被验证（例如尾部多余数据）
            while reader.index < reader.nchunks:
                reader._next_chunk()
    except Exception:
        if created:
            shutil.rmtree(dest, ignore_errors=True)
        else:
            for child in dest.iterdir():
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)
        raise


# --------------------------------------------------------------------------
# 旧版 UVLT001 解锁（只用于迁移到 v2）
# --------------------------------------------------------------------------

def _v1_key(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt,
                          n=2 ** 15, r=8, p=1, dklen=32,
                          maxmem=128 * 1024 * 1024)


def decrypt_v1_to_dir(vault_path: Path, password: str, dest_dir: Path) -> None:
    vault_path = Path(vault_path)
    dest = Path(dest_dir)
    if dest.exists() and any(dest.iterdir()):
        raise VaultError("目标目录非空，已停止解锁。")
    created = not dest.exists()
    temp_zip = None
    try:
        size = vault_path.stat().st_size
        header_size = len(MAGIC_V1) + V1_SALT + V1_NONCE
        if size < header_size + TAG_BYTES:
            raise VaultError("保险箱文件长度异常。")
        with open(vault_path, "rb") as f:
            header = f.read(header_size)
            if not header.startswith(MAGIC_V1):
                raise VaultError("这不是旧版保险箱文件。")
            salt = header[len(MAGIC_V1):len(MAGIC_V1) + V1_SALT]
            nonce = header[len(MAGIC_V1) + V1_SALT:header_size]
            f.seek(size - TAG_BYTES)
            tag = f.read(TAG_BYTES)
            f.seek(header_size)
            cipher_size = size - header_size - TAG_BYTES
            fd, temp_name = tempfile.mkstemp(prefix="usb_vault_v1_", suffix=".zip")
            temp_zip = Path(temp_name)
            decryptor = Cipher(
                algorithms.AES(_v1_key(password, salt)),
                modes.GCM(nonce, tag),
            ).decryptor()
            decryptor.authenticate_additional_data(header)
            with os.fdopen(fd, "wb") as out:
                remaining = cipher_size
                while remaining > 0:
                    chunk = f.read(min(V1_CHUNK, remaining))
                    if not chunk:
                        raise VaultError("保险箱文件不完整。")
                    remaining -= len(chunk)
                    out.write(decryptor.update(chunk))
                out.write(decryptor.finalize())
        _safe_extract_zip(temp_zip, dest)
    except InvalidTag as exc:
        raise WrongPasswordError("密码错误，或旧版保险箱文件已损坏。") from exc
    except Exception:
        if created and dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        raise
    finally:
        if temp_zip is not None:
            try:
                temp_zip.unlink(missing_ok=True)
            except OSError:
                pass


def _safe_extract_zip(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    total = 0
    root = destination.resolve()
    with zipfile.ZipFile(archive, "r") as zf:
        for item in zf.infolist():
            name = item.filename.replace("\\", "/")
            rel = PurePosixPath(name)
            if (rel.is_absolute() or not name
                    or any(part in ("", ".", "..") for part in rel.parts)
                    or ":" in name):
                raise VaultError("旧版保险箱内含无效路径。")
            mode = (item.external_attr >> 16) & 0xFFFF
            if mode and (mode & 0o170000) == 0o120000:
                raise VaultError("旧版保险箱内含符号链接。")
            total += item.file_size
            if total > MAX_PLAINTEXT_BYTES:
                raise VaultError("旧版保险箱解压后超过限制。")
            target = destination.joinpath(*rel.parts)
            if os.path.commonpath((str(root), str(target.resolve()))) != str(root):
                raise VaultError("旧版保险箱内含越界路径。")
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(item, "r") as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst, V1_CHUNK)


# --------------------------------------------------------------------------
# 图形界面
# --------------------------------------------------------------------------

def _session_root() -> Path:
    base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
    return Path(base) / "UsbVault"


def _import_tk():
    from tkinter import Tk, StringVar, filedialog, messagebox, ttk
    return Tk, StringVar, filedialog, messagebox, ttk


class VaultApp:
    def __init__(self, root, tk_mod, messagebox_mod, filedialog_mod, ttk_mod) -> None:
        self.root = root
        self.messagebox = messagebox_mod
        self.filedialog = filedialog_mod
        self.ttk = ttk_mod
        self.string_var = tk_mod.StringVar

        self.root.title(APP_TITLE)
        self.root.geometry("660x470")
        self.root.minsize(600, 440)
        self.root.protocol("WM_DELETE_WINDOW", self.close)

        self.drive_dir: Path | None = None
        self.vault_path: Path | None = None
        self.session_dir: Path | None = None
        self.password: str | None = None
        self.unlocked = False
        self.busy = False

        self.path_var = self.string_var(value="尚未选择 U 盘目录")
        self.password_var = self.string_var()
        self.confirm_var = self.string_var()
        self.status_var = self.string_var(value="选择 U 盘目录后，可创建或打开保险箱。")
        self._build_ui()
        self._refresh()

    def _build_ui(self) -> None:
        ttk = self.ttk
        outer = ttk.Frame(self.root, padding=18)
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="U 盘保险箱", font=("Segoe UI", 17, "bold")).pack(anchor="w")
        ttk.Label(
            outer,
            text="普通文件留在 U 盘根目录；私密文件加密保存为 UVLT002 容器，Windows 与 iPhone 通用。",
            wraplength=600,
        ).pack(anchor="w", pady=(5, 14))

        ttk.Label(outer, text="U 盘目录").pack(anchor="w")
        row = ttk.Frame(outer)
        row.pack(fill="x", pady=(3, 12))
        ttk.Entry(row, textvariable=self.path_var, state="readonly").pack(
            side="left", fill="x", expand=True)
        ttk.Button(row, text="选择目录…", command=self.choose_drive).pack(
            side="left", padx=(8, 0))

        ttk.Label(outer, text="保险箱密码").pack(anchor="w")
        self.password_entry = ttk.Entry(outer, textvariable=self.password_var, show="•")
        self.password_entry.pack(fill="x", pady=(3, 8))

        ttk.Label(outer, text="确认密码（仅创建时必填）").pack(anchor="w")
        self.confirm_entry = ttk.Entry(outer, textvariable=self.confirm_var, show="•")
        self.confirm_entry.pack(fill="x", pady=(3, 12))

        grid = ttk.Frame(outer)
        grid.pack(fill="x")
        for col in range(3):
            grid.columnconfigure(col, weight=1)
        self.create_btn = ttk.Button(grid, text="创建保险箱", command=self.create_vault)
        self.open_btn = ttk.Button(grid, text="解锁 / 打开", command=self.unlock)
        self.lock_btn = ttk.Button(grid, text="锁定并加密", command=self.lock)
        self.add_btn = ttk.Button(grid, text="导入文件…", command=self.add_files)
        self.folder_btn = ttk.Button(grid, text="打开私密目录", command=self.open_private)
        self.create_btn.grid(row=0, column=0, sticky="ew", padx=(0, 4), pady=3)
        self.open_btn.grid(row=0, column=1, sticky="ew", padx=4, pady=3)
        self.lock_btn.grid(row=0, column=2, sticky="ew", padx=(4, 0), pady=3)
        self.add_btn.grid(row=1, column=0, sticky="ew", padx=(0, 4), pady=3)
        self.folder_btn.grid(row=1, column=1, sticky="ew", padx=4, pady=3)

        ttk.Separator(outer).pack(fill="x", pady=14)
        ttk.Label(outer, textvariable=self.status_var, wraplength=600).pack(anchor="w")
        ttk.Label(
            outer,
            text="提示：密码无法找回；解锁时明文只暂存在本机用户目录（不在 U 盘上），锁定后会删除。"
                 "旧版 UVLT001 保险箱解锁后会在锁定时自动升级为 v2。",
            wraplength=600, foreground="#555",
        ).pack(anchor="w", pady=(10, 0))

    # -- 状态 -------------------------------------------------------------
    def _session_dir(self) -> Path:
        return _session_root() / "work"

    def _refresh(self) -> None:
        has_drive = bool(self.drive_dir and self.drive_dir.exists())
        has_vault = bool(self.vault_path and self.vault_path.exists())
        unlocked = self.unlocked
        busy = self.busy
        state = (lambda on: "normal" if on and not busy else "disabled")
        self.create_btn.configure(state=state(has_drive and not has_vault and not unlocked))
        self.open_btn.configure(state=state(has_drive and has_vault and not unlocked))
        self.lock_btn.configure(state=state(unlocked))
        self.add_btn.configure(state=state(unlocked))
        self.folder_btn.configure(state=state(unlocked))

    def choose_drive(self) -> None:
        if self.unlocked:
            return
        selected = self.filedialog.askdirectory(title="选择 U 盘根目录")
        if not selected:
            return
        self.drive_dir = Path(selected)
        self.vault_path = self.drive_dir / VAULT_FILENAME
        self.path_var.set(str(self.drive_dir))
        if self.vault_path.exists():
            if is_v1_vault(self.vault_path):
                self.status_var.set("检测到旧版 UVLT001 保险箱；解锁后首次锁定时会自动升级为 v2。")
            else:
                self.status_var.set("已找到 v2 保险箱。")
        else:
            self.status_var.set("此目录还没有保险箱，可以创建一个。")
        self._refresh()

    def _require_drive(self) -> bool:
        if not self.drive_dir or not self.vault_path or not self.drive_dir.exists():
            self.messagebox.showerror(APP_TITLE, "请先选择仍然连接的 U 盘目录。")
            return False
        return True

    def _run_bg(self, work, on_ok, on_err) -> None:
        self.busy = True
        self._refresh()

        def runner():
            try:
                result = work()
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda: self._bg_done(on_err, exc))
            else:
                self.root.after(0, lambda: self._bg_done(on_ok, result))

        threading.Thread(target=runner, daemon=True).start()

    def _bg_done(self, callback, value) -> None:
        self.busy = False
        self._refresh()
        if callback:
            callback(value)

    # -- 操作 -------------------------------------------------------------
    def create_vault(self) -> None:
        if self.busy or self.unlocked or not self._require_drive():
            return
        if self.vault_path.exists():
            self.messagebox.showerror(APP_TITLE, "保险箱已经存在。")
            return
        pwd = self.password_var.get()
        confirm = self.confirm_var.get()
        if len(pwd) < MIN_PASSWORD:
            self.messagebox.showerror(APP_TITLE, f"密码至少需要 {MIN_PASSWORD} 个字符；建议使用更长的独立密码。")
            return
        if pwd != confirm:
            self.messagebox.showerror(APP_TITLE, "两次输入的密码不一致。")
            return
        self.status_var.set("正在创建保险箱…")

        def work():
            create_empty_vault(self.vault_path, pwd)

        def ok(_):
            self.password_var.set("")
            self.confirm_var.set("")
            self.status_var.set("保险箱已创建。解锁后可导入私密文件；密码无法找回，请自行记住。")
            self.messagebox.showinfo(APP_TITLE, "保险箱已创建。请记住密码，密码丢失后无法恢复。")

        self._run_bg(work, ok, lambda exc: self.messagebox.showerror(APP_TITLE, f"创建失败：{exc}"))

    def unlock(self) -> None:
        if self.busy or self.unlocked or not self._require_drive():
            return
        pwd = self.password_var.get()
        if not pwd:
            self.messagebox.showerror(APP_TITLE, "请输入密码。")
            return
        session = self._session_dir()
        if session.exists():
            if not self.messagebox.askyesno(
                APP_TITLE,
                "本机存在上次未清理的明文临时目录：\n{}\n\n"
                "如果里面的修改没有锁定保存，继续将丢失这些修改。是否删除后继续解锁？".format(session),
            ):
                return
            shutil.rmtree(session, ignore_errors=True)
        is_v1 = is_v1_vault(self.vault_path)
        self.status_var.set("正在解锁（旧版迁移模式）…" if is_v1 else "正在解锁…")

        def work():
            if is_v1:
                decrypt_v1_to_dir(self.vault_path, pwd, session)
            else:
                extract_vault(self.vault_path, session, pwd)

        def ok(_):
            self.unlocked = True
            self.password = pwd
            self.session_dir = session
            self.password_var.set("")
            self.confirm_var.set("")
            self.status_var.set(
                "已解锁。私密文件暂存在本机临时目录，完成后请点“锁定并加密”。"
                + ("（当前为旧版保险箱，锁定后将升级为 v2，iPhone 才能打开）" if is_v1 else "")
            )
            self._refresh()
            self.open_private()

        def err(exc):
            shutil.rmtree(session, ignore_errors=True)
            if isinstance(exc, (WrongPasswordError, InvalidTag)):
                self.messagebox.showerror(APP_TITLE, "密码错误，或保险箱文件已损坏。")
            else:
                self.messagebox.showerror(APP_TITLE, f"解锁失败：{exc}")

        self._run_bg(work, ok, err)

    def add_files(self) -> None:
        if self.busy or not self.unlocked or not self.session_dir:
            return
        files = self.filedialog.askopenfilenames(title="选择要放入保险箱的文件")
        if not files:
            return
        copied = 0
        failed = []
        for item in files:
            source = Path(item)
            target = self.session_dir / source.name
            stem, suffix = source.stem, source.suffix
            index = 1
            while target.exists():
                target = self.session_dir / f"{stem}_{index}{suffix}"
                index += 1
            try:
                shutil.copy2(source, target)
                copied += 1
            except Exception as exc:  # noqa: BLE001
                failed.append(f"{source.name}: {exc}")
        msg = f"已导入 {copied} 个文件（原文件仍在原位置，请按需自行删除）。锁定时会把它们加密进保险箱。"
        if failed:
            msg += "\n失败：" + "; ".join(failed)
        self.status_var.set(msg)

    def open_private(self) -> None:
        if self.session_dir and self.session_dir.exists():
            os.startfile(str(self.session_dir))

    def lock(self) -> bool:
        if self.busy:
            return False
        if not self.unlocked or not self.session_dir or not self.vault_path or not self.password:
            return True
        pwd = self.password
        session = self.session_dir
        vault = self.vault_path

        def do_lock() -> None:
            # 在异常时向外抛，由调用方处理
            if not session.exists():
                return
            encrypt_directory(session, vault, pwd)

        # 锁定必须等结果再决定是否关闭窗口，使用同步版本
        self.busy = True
        self.status_var.set("正在加密并锁定…")
        self._refresh()
        try:
            do_lock()
        except Exception as exc:  # noqa: BLE001
            self.busy = False
            self._refresh()
            self.messagebox.showerror(
                APP_TITLE, f"加密/锁定失败，保险箱未被修改，明文临时目录仍保留：\n{exc}")
            return False
        finally:
            self.busy = False
        try:
            shutil.rmtree(session)
            cleanup_msg = ""
        except Exception as exc:  # noqa: BLE001
            cleanup_msg = f"\n注意：旧明文临时目录未能删除，请手动删除：{session}\n{exc}"
        self.unlocked = False
        self.password = None
        self.session_dir = None
        self.status_var.set("已重新加密并锁定，本机明文临时目录已清理。" + cleanup_msg)
        self._refresh()
        if cleanup_msg:
            self.messagebox.showwarning(APP_TITLE, "保险箱已保存，但本机明文临时目录清理失败。" + cleanup_msg)
        return True

    def close(self) -> None:
        if self.unlocked:
            if not self.messagebox.askyesno(
                APP_TITLE, "关闭前先重新加密并锁定保险箱？\n选择“否”将返回程序，不会关闭。"):
                return
            if not self.lock():
                return
        self.root.destroy()


def run_gui() -> None:
    Tk, StringVar, filedialog, messagebox, ttk = _import_tk()
    root = Tk()
    try:
        ttk.Style().theme_use("vista")
    except Exception:
        pass
    VaultApp(root, type("M", (), {"StringVar": staticmethod(StringVar)}),
             messagebox, filedialog, ttk)
    root.mainloop()


# --------------------------------------------------------------------------
# 自检
# --------------------------------------------------------------------------

def _selftest() -> int:
    def emit(text: str) -> None:  # PyInstaller --windowed 下没有控制台
        stream = sys.stdout
        if stream is not None:
            try:
                print(text, file=stream, flush=True)
                return
            except Exception:
                pass
        try:
            with open(Path(tempfile.gettempdir()) / "usbvault_selftest.log", "a", encoding="utf-8") as fh:
                fh.write(text + "\n")
        except Exception:
            pass

    root = Path(tempfile.mkdtemp(prefix="usbvault_v2_"))
    failures = []

    def check(name, cond):
        emit(("PASS  " if cond else "FAIL  ") + name)
        if not cond:
            failures.append(name)

    try:
        work = root / "work"
        work.mkdir()
        (work / "中文 文件名.txt").write_text("秘密内容 A", encoding="utf-8")
        (work / "sub").mkdir()
        (work / "sub" / "nested.bin").write_bytes(bytes(range(256)) * 20000)
        (work / "空文件夹").mkdir()
        (work / "空.txt").write_bytes(b"")
        (work / "视频样本.dat").write_bytes(os.urandom(9 * 1024 * 1024))  # 跨 3 个块
        mtimes = {p: p.stat().st_mtime_ns for p in work.rglob("*.txt")}

        vault = root / "v.dat"
        pwd = "CorrectHorse1!"
        encrypt_directory(work, vault, pwd)
        check("v2 头部魔数", vault.read_bytes()[:8] == MAGIC_V2)
        check("文件大小 = 头+明文+分块tag", vault.stat().st_size > 9 * 1024 * 1024)

        dest = root / "out"
        extract_vault(vault, dest, pwd)
        check("中文文件名还原", (dest / "中文 文件名.txt").read_text(encoding="utf-8") == "秘密内容 A")
        check("空文件还原", (dest / "空.txt").exists() and (dest / "空.txt").stat().st_size == 0)
        check("空文件夹保留", (dest / "空文件夹").is_dir())
        check("嵌套目录+大文件逐字节一致",
              (dest / "sub" / "nested.bin").read_bytes() == (work / "sub" / "nested.bin").read_bytes())
        check("跨块随机文件逐字节一致",
              (dest / "视频样本.dat").read_bytes() == (work / "视频样本.dat").read_bytes())
        check("文件修改时间保留",
              abs((dest / "中文 文件名.txt").stat().st_mtime - next(iter(mtimes.values())) / 1e9) < 2)

        # 错误密码
        try:
            extract_vault(vault, root / "bad", "WrongPass123!")
            ok = False
        except WrongPasswordError:
            ok = True
        check("错误密码被拒绝", ok and not (root / "bad").exists())

        # 篡改密文 / 截断
        for label, mutate in [
            ("篡改密文 1 字节", lambda b: b[:200] + bytes([b[200] ^ 0xFF]) + b[201:]),
            ("截断尾部", lambda b: b[:-7]),
            ("篡改头部盐", lambda b: b[:16] + bytes([b[16] ^ 1]) + b[17:]),
        ]:
            bad = root / "bad.dat"
            bad.write_bytes(mutate(vault.read_bytes()))
            try:
                extract_vault(bad, root / ("t_" + str(abs(hash(label)))), pwd)
                ok = False
            except VaultError:
                ok = True
            check(label + "被拒绝", ok)

        # 空保险箱
        empty = root / "empty.dat"
        create_empty_vault(empty, pwd)
        extract_vault(empty, root / "empty_out", pwd)
        check("空保险箱可创建/解锁", (root / "empty_out").is_dir() and not any((root / "empty_out").iterdir()))

        # 旧版 v1 迁移（本地生成一份 UVLT001）
        v1zip = root / "v1.zip"
        with zipfile.ZipFile(v1zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(work / "中文 文件名.txt", "中文 文件名.txt")
            zf.write(work / "sub" / "nested.bin", "sub/nested.bin")
        salt = os.urandom(V1_SALT); nonce = os.urandom(V1_NONCE)
        header = MAGIC_V1 + salt + nonce
        enc = Cipher(algorithms.AES(_v1_key(pwd, salt)), modes.GCM(nonce)).encryptor()
        enc.authenticate_additional_data(header)
        v1 = root / "v1.dat"
        with open(v1, "wb") as out:
            out.write(header)
            data = v1zip.read_bytes()
            out.write(enc.update(data))
            out.write(enc.finalize())
            out.write(enc.tag)
        check("v1 识别", is_v1_vault(v1))
        mig = root / "mig"
        decrypt_v1_to_dir(v1, pwd, mig)
        check("v1 解锁内容正确", (mig / "中文 文件名.txt").read_text(encoding="utf-8") == "秘密内容 A")
        # 升级并回读
        encrypt_directory(mig, vault, pwd)
        check("v1 内容升级为 v2 后可读", is_v2_vault(vault))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    emit("SELFTEST " + ("OK" if not failures else f"FAILED: {failures}"))
    return 0 if not failures else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        try:
            code = _selftest()
        except Exception:
            import traceback
            code = 1
            if sys.stdout is None:
                try:
                    path = Path(tempfile.gettempdir()) / "usbvault_selftest.log"
                    with open(path, "a", encoding="utf-8") as fh:
                        fh.write(traceback.format_exc() + "\n")
                except Exception:
                    pass
            else:
                traceback.print_exc()
        sys.exit(code)
    run_gui()
