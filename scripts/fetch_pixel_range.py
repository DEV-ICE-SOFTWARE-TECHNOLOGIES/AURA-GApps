#!/usr/bin/env python3
"""HTTP-Range CrAU payload.bin extractor for Google Pixel Full-OTA images.

Streams only `system`, `system_ext`, and `product` sequentially (extract-and-burn):
small partitions are streamed and pruned first, and each temporary `.img` is
deleted immediately after extraction to minimize runner peak disk usage.
`vendor`, `odm`, `system_dlkm`, `radio`, and `bootloader` are NEVER downloaded.

Supports both remote HTTPS URLs (HTTP Range requests) and local OTA `.zip` paths
for offline fixture testing.
"""

from __future__ import annotations

import argparse
import bz2
import hashlib
import http.client
import json
import lzma
import os
import random
import shutil
import ssl
import stat
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

try:
    import compression.zstd as py_zstd  # Python 3.14+
except ImportError:  # pragma: no cover
    py_zstd = None  # type: ignore[assignment]

try:
    import zstandard as zstd_pkg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    zstd_pkg = None

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

CRAU_MAGIC = b"CrAU"
CRAU_VERSION_V2 = 2
ALLOWED_PARTITIONS = ("system", "system_ext", "product")
LIB32_DIRS = {"arm", "armeabi", "armeabi-v7a", "x86"}
PRUNE_BLOCKLIST_DIRS = {
    "etc/firmware",
    "etc/felica",
    "etc/CarrierSettings",
}

# AOSP update_metadata.proto InstallOperation::Type
OP_REPLACE = 0
OP_REPLACE_BZ = 1
OP_ZERO = 6
OP_REPLACE_XZ = 8
OP_ZSTD = 14

USER_AGENT = "AURA-GApps-RangeFetcher/1.1"
HTTP_TIMEOUT_SECS = 120
MAX_HTTP_RETRIES = 6
MAX_REDIRECTS = 8
COALESCE_MAX_GAP_BYTES = 64 * 1024
COALESCE_MAX_BATCH_BYTES = 24 * 1024 * 1024

RETRYABLE_HTTP_ERRORS = (
    ConnectionResetError,
    BrokenPipeError,
    TimeoutError,
    ssl.SSLError,
    http.client.HTTPException,
    urllib.error.URLError,
    OSError,
)


@dataclass
class ZipEntryRange:
    name: str
    compression_method: int
    compressed_size: int
    uncompressed_size: int
    local_header_offset: int
    data_offset: int


@dataclass
class Extent:
    start_block: int
    num_blocks: int


@dataclass
class InstallOperation:
    op_type: int
    data_offset: int
    data_length: int
    dst_extents: list[Extent] = field(default_factory=list)


@dataclass
class PartitionPlan:
    name: str
    size: int
    expected_sha256: str | None
    operations: list[InstallOperation] = field(default_factory=list)


@dataclass
class PayloadManifest:
    version: int
    block_size: int
    manifest_size: int
    metadata_signature_size: int
    data_blob_offset: int
    partitions: dict[str, PartitionPlan]


class RangeSource:
    """Persistent HTTP/1.1 Keep-Alive byte-range reader with retries (or local file reader)."""

    def __init__(
        self,
        target: str,
        *,
        max_retries: int = MAX_HTTP_RETRIES,
        timeout: int = HTTP_TIMEOUT_SECS,
        backoff_base: float = 1.0,
    ) -> None:
        self.target = target
        self.is_remote = target.startswith(("http://", "https://"))
        self.max_retries = max(1, max_retries)
        self.timeout = timeout
        self.backoff_base = backoff_base
        self.bytes_fetched = 0
        self.range_requests = 0
        self._size: int | None = None
        self._fh = None
        self._resolved_url: str | None = None
        self._conn: http.client.HTTPConnection | None = None
        self._conn_key: tuple[str, str, int | None] | None = None
        if not self.is_remote:
            p = Path(target)
            self._size = p.stat().st_size
            self._fh = p.open("rb")

    def _close_conn(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None
            self._conn_key = None

    def close(self) -> None:
        self._close_conn()
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def __enter__(self) -> "RangeSource":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _get_conn(self, parsed: urllib.parse.SplitResult) -> http.client.HTTPConnection:
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        if not host:
            raise ValueError(f"Invalid URL without hostname: {parsed.geturl()}")
        port = parsed.port
        key = (scheme, host, port)
        if self._conn is not None and self._conn_key == key:
            return self._conn
        self._close_conn()
        if scheme == "https":
            self._conn = http.client.HTTPSConnection(host, port=port, timeout=self.timeout)
        elif scheme == "http":
            self._conn = http.client.HTTPConnection(host, port=port, timeout=self.timeout)
        else:
            raise ValueError(f"Unsupported URL scheme: {scheme}")
        self._conn_key = key
        return self._conn

    @staticmethod
    def _request_target(parsed: urllib.parse.SplitResult) -> str:
        path = parsed.path or "/"
        if parsed.query:
            return f"{path}?{parsed.query}"
        return path

    def _backoff_sleep(self, attempt: int) -> None:
        if self.backoff_base <= 0:
            return
        delay = min(32.0, self.backoff_base * (2 ** attempt)) + random.uniform(0.0, 0.5)
        time.sleep(delay)

    def _http_request_with_retry(
        self,
        method: str,
        url: str,
        extra_headers: dict[str, str] | None = None,
        expected_len: int | None = None,
        slice_start: int = 0,
    ) -> tuple[int, dict[str, str], bytes, str]:
        """Execute an HTTP/1.1 Keep-Alive request with redirect following & exponential backoff."""
        cur_url = url
        redirects = 0
        last_err: Exception | None = None

        for attempt in range(self.max_retries):
            try:
                while True:
                    parsed = urllib.parse.urlsplit(cur_url)
                    conn = self._get_conn(parsed)
                    headers = {
                        "User-Agent": USER_AGENT,
                        "Connection": "keep-alive",
                        "Accept-Encoding": "identity",
                    }
                    if extra_headers:
                        headers.update(extra_headers)
                    conn.request(method, self._request_target(parsed), headers=headers)
                    resp = conn.getresponse()
                    status = resp.status
                    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                    body = resp.read()

                    if resp_headers.get("connection", "").lower() == "close":
                        self._close_conn()

                    if status in (301, 302, 303, 307, 308):
                        loc = resp_headers.get("location")
                        if not loc:
                            raise RuntimeError(f"HTTP {status} redirect without Location header for {cur_url}")
                        redirects += 1
                        if redirects > MAX_REDIRECTS:
                            raise RuntimeError(f"Too many redirects ({MAX_REDIRECTS}) for {url}")
                        cur_url = urllib.parse.urljoin(cur_url, loc)
                        continue

                    if status == 429 or 500 <= status < 600:
                        self._close_conn()
                        last_err = RuntimeError(f"Retryable HTTP {status} from {cur_url}")
                        if attempt + 1 >= self.max_retries:
                            raise last_err
                        self._backoff_sleep(attempt)
                        break

                    if expected_len is not None:
                        if status not in (200, 206):
                            raise RuntimeError(f"Unexpected HTTP {status} for {cur_url}")
                        if status == 200 and len(body) > expected_len:
                            body = body[slice_start : slice_start + expected_len]
                        if len(body) != expected_len:
                            raise http.client.IncompleteRead(body, expected_len - len(body))

                    return status, resp_headers, body, cur_url
            except RETRYABLE_HTTP_ERRORS as exc:
                self._close_conn()
                last_err = exc
                if attempt + 1 >= self.max_retries:
                    raise RuntimeError(
                        f"HTTP {method} failed after {self.max_retries} attempts ({cur_url}): {exc}"
                    ) from exc
                self._backoff_sleep(attempt)

        raise RuntimeError(f"HTTP {method} failed after {self.max_retries} attempts ({cur_url}): {last_err}")

    def _ensure_resolved(self) -> str:
        if self._resolved_url is not None:
            return self._resolved_url
        status, headers, _body, final_url = self._http_request_with_retry("HEAD", self.target)
        if status not in (200, 206):
            raise RuntimeError(f"Unexpected HTTP {status} for HEAD {self.target}")
        self._resolved_url = final_url
        cl = headers.get("content-length")
        if cl:
            self._size = int(cl)
        return final_url

    @property
    def total_size(self) -> int:
        if self._size is not None:
            return self._size
        self._ensure_resolved()
        if self._size is None:
            raise RuntimeError(f"Remote server did not return Content-Length for {self.target}")
        return self._size

    def read_range(self, start: int, end_inclusive: int) -> bytes:
        if end_inclusive < start:
            return b""
        length = end_inclusive - start + 1
        if not self.is_remote:
            assert self._fh is not None
            self._fh.seek(start)
            data = self._fh.read(length)
            if len(data) != length:
                raise RuntimeError(f"Short local read at {start}..{end_inclusive}: got {len(data)}")
            self.range_requests += 1
            self.bytes_fetched += len(data)
            return data

        url = self._ensure_resolved()
        _status, _headers, data, final_url = self._http_request_with_retry(
            "GET",
            url,
            extra_headers={"Range": f"bytes={start}-{end_inclusive}"},
            expected_len=length,
            slice_start=start,
        )
        self._resolved_url = final_url
        self.range_requests += 1
        self.bytes_fetched += len(data)
        return data


HttpRangeSource = RangeSource


# ── Minimal Pure-Python Protobuf Wire Decoder (zero external deps) ────────────

def _read_varint(buf: bytes | memoryview, pos: int) -> tuple[int, int]:
    shift = 0
    val = 0
    while True:
        if pos >= len(buf):
            raise ValueError("Truncated protobuf varint")
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 70:
            raise ValueError("Protobuf varint too long")


def _iter_proto_fields(buf: bytes | memoryview) -> Iterable[tuple[int, int, int | bytes]]:
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        field_no = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            val, pos = _read_varint(buf, pos)
            yield field_no, wire_type, val
        elif wire_type == 2:
            length, pos = _read_varint(buf, pos)
            end = pos + length
            if end > n:
                raise ValueError("Truncated length-delimited protobuf field")
            yield field_no, wire_type, bytes(buf[pos:end])
            pos = end
        elif wire_type == 5:
            end = pos + 4
            if end > n:
                raise ValueError("Truncated fixed32 protobuf field")
            yield field_no, wire_type, bytes(buf[pos:end])
            pos = end
        elif wire_type == 1:
            end = pos + 8
            if end > n:
                raise ValueError("Truncated fixed64 protobuf field")
            yield field_no, wire_type, bytes(buf[pos:end])
            pos = end
        else:
            raise ValueError(f"Unsupported protobuf wire type {wire_type}")


def _parse_extent(data: bytes) -> Extent:
    start_block = 0
    num_blocks = 0
    for fno, wt, val in _iter_proto_fields(data):
        if fno == 1 and wt == 0:
            start_block = int(val)
        elif fno == 2 and wt == 0:
            num_blocks = int(val)
    return Extent(start_block=start_block, num_blocks=num_blocks)


def _parse_operation(data: bytes) -> InstallOperation:
    op_type = 0
    data_offset = 0
    data_length = 0
    dst_extents: list[Extent] = []
    for fno, wt, val in _iter_proto_fields(data):
        if fno == 1 and wt == 0:
            op_type = int(val)
        elif fno == 2 and wt == 0:
            data_offset = int(val)
        elif fno == 3 and wt == 0:
            data_length = int(val)
        elif fno == 6 and wt == 2:
            dst_extents.append(_parse_extent(bytes(val)))
    return InstallOperation(
        op_type=op_type,
        data_offset=data_offset,
        data_length=data_length,
        dst_extents=dst_extents,
    )


def _parse_partition_info(data: bytes) -> tuple[int, str | None]:
    size = 0
    digest: str | None = None
    for fno, wt, val in _iter_proto_fields(data):
        if fno == 1 and wt == 0:
            size = int(val)
        elif fno == 2 and wt == 2:
            digest = bytes(val).hex()
    return size, digest


def _parse_partition_update(data: bytes) -> PartitionPlan:
    name = ""
    size = 0
    expected_sha256: str | None = None
    ops: list[InstallOperation] = []
    for fno, wt, val in _iter_proto_fields(data):
        if fno == 1 and wt == 2:
            name = bytes(val).decode("utf-8")
        elif fno == 7 and wt == 2:
            size, expected_sha256 = _parse_partition_info(bytes(val))
        elif fno == 8 and wt == 2:
            ops.append(_parse_operation(bytes(val)))
    return PartitionPlan(
        name=name,
        size=size,
        expected_sha256=expected_sha256,
        operations=ops,
    )


def parse_delta_archive_manifest(manifest_bytes: bytes) -> tuple[int, dict[str, PartitionPlan]]:
    block_size = 4096
    partitions: dict[str, PartitionPlan] = {}
    for fno, wt, val in _iter_proto_fields(manifest_bytes):
        if fno == 3 and wt == 0:
            block_size = int(val)
        elif fno == 13 and wt == 2:
            part = _parse_partition_update(bytes(val))
            partitions[part.name] = part
    return block_size, partitions


# ── ZIP EOCD + Central Directory Range Locator ───────────────────────────────

def find_zip_entry(src: RangeSource, target_name: str, tail_window: int = 128 * 1024) -> ZipEntryRange:
    total = src.total_size
    read_len = min(total, tail_window)
    tail_start = total - read_len
    tail = src.read_range(tail_start, total - 1)

    eocd_pos = -1
    for i in range(len(tail) - 22, -1, -1):
        if tail[i : i + 4] == b"PK\x05\x06":
            comment_len = struct.unpack_from("<H", tail, i + 20)[0]
            if i + 22 + comment_len == len(tail):
                eocd_pos = i
                break
    if eocd_pos < 0:
        raise RuntimeError("ZIP EOCD signature not found in archive tail")

    cd_size, cd_offset = struct.unpack_from("<II", tail, eocd_pos + 12)
    # Check ZIP64 EOCD locator immediately preceding EOCD
    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        loc_pos = eocd_pos - 20
        if loc_pos >= 0 and tail[loc_pos : loc_pos + 4] == b"PK\x06\x07":
            z64_offset = struct.unpack_from("<Q", tail, loc_pos + 8)[0]
            z64_rec = src.read_range(z64_offset, z64_offset + 55)
            if z64_rec[:4] != b"PK\x06\x06":
                raise RuntimeError("Invalid ZIP64 EOCD record")
            cd_size, cd_offset = struct.unpack_from("<QQ", z64_rec, 40)

    cd_bytes = src.read_range(cd_offset, cd_offset + cd_size - 1)
    pos = 0
    while pos + 46 <= len(cd_bytes):
        if cd_bytes[pos : pos + 4] != b"PK\x01\x02":
            break
        comp_method = struct.unpack_from("<H", cd_bytes, pos + 10)[0]
        comp_size, uncomp_size = struct.unpack_from("<II", cd_bytes, pos + 20)
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", cd_bytes, pos + 28)
        local_offset = struct.unpack_from("<I", cd_bytes, pos + 42)[0]
        name = cd_bytes[pos + 46 : pos + 46 + name_len].decode("utf-8", errors="replace")
        extra = cd_bytes[pos + 46 + name_len : pos + 46 + name_len + extra_len]

        # Parse ZIP64 extra field (header id 0x0001) if needed
        ep = 0
        while ep + 4 <= len(extra):
            hid, hsz = struct.unpack_from("<HH", extra, ep)
            ep += 4
            if hid == 0x0001:
                zp = ep
                if uncomp_size == 0xFFFFFFFF and zp + 8 <= ep + hsz:
                    uncomp_size = struct.unpack_from("<Q", extra, zp)[0]
                    zp += 8
                if comp_size == 0xFFFFFFFF and zp + 8 <= ep + hsz:
                    comp_size = struct.unpack_from("<Q", extra, zp)[0]
                    zp += 8
                if local_offset == 0xFFFFFFFF and zp + 8 <= ep + hsz:
                    local_offset = struct.unpack_from("<Q", extra, zp)[0]
                    zp += 8
            ep += hsz

        if name == target_name:
            lhdr = src.read_range(local_offset, local_offset + 29)
            if lhdr[:4] != b"PK\x03\x04":
                raise RuntimeError(f"Invalid local file header for '{target_name}'")
            l_name_len, l_extra_len = struct.unpack_from("<HH", lhdr, 26)
            data_offset = local_offset + 30 + l_name_len + l_extra_len
            return ZipEntryRange(
                name=name,
                compression_method=comp_method,
                compressed_size=comp_size,
                uncompressed_size=uncomp_size,
                local_header_offset=local_offset,
                data_offset=data_offset,
            )
        pos += 46 + name_len + extra_len + comment_len

    raise RuntimeError(f"Entry '{target_name}' not found in OTA ZIP central directory")


def read_payload_manifest(src: RangeSource, payload_offset: int) -> PayloadManifest:
    hdr = src.read_range(payload_offset, payload_offset + 23)
    if hdr[:4] != CRAU_MAGIC:
        raise RuntimeError(f"Invalid payload.bin magic: {hdr[:4]!r}")
    version, manifest_size, meta_sig_size = struct.unpack_from(">QQI", hdr, 4)
    if version != CRAU_VERSION_V2:
        raise RuntimeError(f"Unsupported CrAU version {version} (expected {CRAU_VERSION_V2})")
    manifest_start = payload_offset + 24
    manifest_bytes = src.read_range(manifest_start, manifest_start + manifest_size - 1)
    block_size, partitions = parse_delta_archive_manifest(manifest_bytes)
    data_blob_offset = manifest_start + manifest_size + meta_sig_size
    return PayloadManifest(
        version=version,
        block_size=block_size,
        manifest_size=manifest_size,
        metadata_signature_size=meta_sig_size,
        data_blob_offset=data_blob_offset,
        partitions=partitions,
    )


def _decompress_op_payload(op_type: int, raw: bytes) -> bytes:
    if op_type == OP_REPLACE:
        return raw
    if op_type == OP_REPLACE_BZ:
        return bz2.decompress(raw)
    if op_type == OP_REPLACE_XZ:
        return lzma.decompress(raw)
    if op_type == OP_ZSTD:
        if py_zstd is not None:
            return py_zstd.decompress(raw)
        if zstd_pkg is not None:
            return zstd_pkg.ZstdDecompressor().decompress(raw)
        if shutil.which("zstd"):
            proc = subprocess.run(["zstd", "-d", "-c"], input=raw, capture_output=True, check=True)
            return proc.stdout
        raise RuntimeError("ZSTD operation encountered but no zstd decoder is available")
    raise RuntimeError(f"Unsupported CrAU InstallOperation type {op_type}")


@dataclass
class OperationBatch:
    data_start: int | None = None
    data_end: int | None = None  # exclusive offset relative to data_blob_offset
    ops: list[InstallOperation] = field(default_factory=list)


def coalesce_operations(
    operations: Iterable[InstallOperation],
    max_gap_bytes: int = COALESCE_MAX_GAP_BYTES,
    max_batch_bytes: int = COALESCE_MAX_BATCH_BYTES,
) -> list[OperationBatch]:
    """Group consecutive CrAU operations into coalesced HTTP-Range batches (<= 24 MB).

    OP_ZERO / zero-length ops stay inline with the current batch so they do not
    fragment contiguous payload ranges while preserving exact operation order.
    """
    batches: list[OperationBatch] = []
    cur = OperationBatch()

    for op in operations:
        if op.op_type == OP_ZERO or op.data_length == 0:
            cur.ops.append(op)
            continue

        op_start = op.data_offset
        op_end = op.data_offset + op.data_length

        if cur.data_start is None or cur.data_end is None:
            cur.data_start = op_start
            cur.data_end = op_end
            cur.ops.append(op)
            continue

        can_merge = (
            op_start >= cur.data_end
            and (op_start - cur.data_end) <= max_gap_bytes
            and (op_end - cur.data_start) <= max_batch_bytes
        )
        if can_merge:
            cur.data_end = op_end
            cur.ops.append(op)
        else:
            batches.append(cur)
            cur = OperationBatch(data_start=op_start, data_end=op_end, ops=[op])

    if cur.ops:
        batches.append(cur)
    return batches


def reconstruct_partition_image(
    src: RangeSource,
    manifest: PayloadManifest,
    partition_name: str,
    out_img: Path,
    *,
    max_gap_bytes: int = COALESCE_MAX_GAP_BYTES,
    max_batch_bytes: int = COALESCE_MAX_BATCH_BYTES,
) -> tuple[int, str]:
    if partition_name not in ALLOWED_PARTITIONS:
        raise ValueError(f"Refusing to download non-allowlisted partition '{partition_name}'")
    plan = manifest.partitions.get(partition_name)
    if plan is None:
        raise KeyError(f"Partition '{partition_name}' not present in payload.bin manifest")

    out_img.parent.mkdir(parents=True, exist_ok=True)
    block_size = manifest.block_size
    batches = coalesce_operations(
        plan.operations,
        max_gap_bytes=max_gap_bytes,
        max_batch_bytes=max_batch_bytes,
    )
    zero_chunk = b"\x00" * block_size

    with out_img.open("wb") as fh:
        fh.truncate(plan.size)
        for batch in batches:
            batch_mv: memoryview | None = None
            if batch.data_start is not None and batch.data_end is not None and batch.data_end > batch.data_start:
                abs_start = manifest.data_blob_offset + batch.data_start
                abs_end = manifest.data_blob_offset + batch.data_end - 1
                batch_buf = src.read_range(abs_start, abs_end)
                batch_mv = memoryview(batch_buf)

            for op in batch.ops:
                if op.op_type == OP_ZERO or op.data_length == 0:
                    for ext in op.dst_extents:
                        fh.seek(ext.start_block * block_size)
                        for _ in range(ext.num_blocks):
                            fh.write(zero_chunk)
                    continue
                assert batch_mv is not None and batch.data_start is not None
                rel_off = op.data_offset - batch.data_start
                raw = bytes(batch_mv[rel_off : rel_off + op.data_length])
                decoded = _decompress_op_payload(op.op_type, raw)
                cursor = 0
                for ext in op.dst_extents:
                    length = ext.num_blocks * block_size
                    fh.seek(ext.start_block * block_size)
                    chunk = decoded[cursor : cursor + length]
                    if len(chunk) < length:
                        chunk = chunk + (b"\x00" * (length - len(chunk)))
                    fh.write(chunk)
                    cursor += length

            if batch_mv is not None:
                batch_mv.release()

    hasher = hashlib.sha256()
    with out_img.open("rb") as fh:
        while True:
            buf = fh.read(1024 * 1024)
            if not buf:
                break
            hasher.update(buf)
    actual_sha = hasher.hexdigest()
    if plan.expected_sha256 and actual_sha != plan.expected_sha256:
        raise RuntimeError(
            f"SHA-256 mismatch for partition '{partition_name}': "
            f"expected {plan.expected_sha256}, got {actual_sha}"
        )
    return plan.size, actual_sha


def _chmod_owner_safe(path: str | Path, mode: int) -> None:
    """Apply chmod to a non-symlink path, ignoring platforms/files that disallow it."""
    p_str = os.fspath(path)
    if os.path.islink(p_str):
        return
    try:
        os.chmod(p_str, mode)
    except OSError:
        pass


def _ensure_owner_rw_tree(root: Path) -> None:
    """Normalize owner rwx permissions on extracted non-symlink directories.

    EROFS images frequently contain directories with mode 0000/0555 (e.g. `data`,
    `mnt`, `metadata`). Normalizing them avoids PermissionError during pruning
    and runner cleanup without ever following symlinks.
    """
    if not root.exists() or root.is_symlink():
        return
    _chmod_owner_safe(root, 0o700)
    for dirpath, dirnames, _filenames in os.walk(root, topdown=True, followlinks=False):
        keep_dirs: list[str] = []
        for d in dirnames:
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                continue
            try:
                cur_mode = os.lstat(full).st_mode
                if (cur_mode & 0o700) != 0o700:
                    os.chmod(full, stat.S_IMODE(cur_mode) | 0o700)
            except OSError:
                pass
            keep_dirs.append(d)
        dirnames[:] = keep_dirs


def safe_rmtree(path: Path) -> None:
    """Remove a directory tree (or symlink) safely despite restrictive EROFS modes.

    Performs an iterative top-down chmod pass (0o700 dirs, 0o600 files, skipping
    symlinks) before `shutil.rmtree`, and in the error handler only invokes
    `func(failed_path)` for single-argument removers `(os.unlink, os.remove, os.rmdir)`.
    This prevents Python 3.13's `os.open` callback from raising
    `TypeError: open() missing required argument 'flags'`.
    """
    p_str = os.fspath(path)
    if os.path.islink(p_str):
        os.unlink(p_str)
        return
    if not os.path.lexists(p_str):
        return

    parent_root = os.path.dirname(p_str)
    if parent_root and not os.path.islink(parent_root):
        try:
            pm = os.lstat(parent_root).st_mode
            if (pm & 0o700) != 0o700:
                os.chmod(parent_root, stat.S_IMODE(pm) | 0o700)
        except OSError:
            pass

    # Iterative top-down permission normalization (strictly never follows symlinks)
    stack: list[str] = [p_str]
    while stack:
        cur = stack.pop()
        if os.path.islink(cur):
            continue
        try:
            cur_st = os.lstat(cur)
        except OSError:
            continue
        if stat.S_ISDIR(cur_st.st_mode):
            if (cur_st.st_mode & 0o700) != 0o700:
                _chmod_owner_safe(cur, stat.S_IMODE(cur_st.st_mode) | 0o700)
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        if entry.is_symlink():
                            continue
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                            else:
                                em = entry.stat(follow_symlinks=False).st_mode
                                if (em & 0o600) != 0o600:
                                    _chmod_owner_safe(entry.path, stat.S_IMODE(em) | 0o600)
                        except OSError:
                            pass
            except OSError:
                pass
        else:
            if (cur_st.st_mode & 0o600) != 0o600:
                _chmod_owner_safe(cur, stat.S_IMODE(cur_st.st_mode) | 0o600)

    retried_dirs: set[str] = set()

    def _handle_exc(func: Callable[..., object], failed_path: str, exc: BaseException) -> None:
        parent = os.path.dirname(failed_path)
        if parent and not os.path.islink(parent):
            try:
                pm = os.lstat(parent).st_mode
                _chmod_owner_safe(parent, stat.S_IMODE(pm) | 0o700)
            except OSError:
                pass
        is_dir = False
        if not os.path.islink(failed_path):
            try:
                st = os.lstat(failed_path)
                is_dir = stat.S_ISDIR(st.st_mode)
                target_mode = 0o700 if is_dir else 0o600
                os.chmod(failed_path, stat.S_IMODE(st.st_mode) | target_mode)
            except OSError:
                pass
        if func in (os.unlink, os.remove, os.rmdir):
            func(failed_path)
        elif func in (os.open, os.scandir, os.listdir) or is_dir:
            norm = os.path.abspath(failed_path)
            if norm in retried_dirs:
                raise exc
            retried_dirs.add(norm)
            shutil.rmtree(Path(failed_path))
        else:
            raise exc

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_handle_exc)
    else:
        def _handle_err(func: Callable[..., object], failed_path: str, exc_info: object) -> None:
            exc = exc_info[1] if isinstance(exc_info, tuple) else OSError()
            _handle_exc(func, failed_path, exc)

        shutil.rmtree(path, onerror=_handle_err)


def _dir_size_bytes(root: Path) -> int:
    total = 0
    if not root.exists() or root.is_symlink():
        return 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for name in filenames:
            fp = os.path.join(dirpath, name)
            if os.path.islink(fp):
                continue
            try:
                total += os.lstat(fp).st_size
            except OSError:
                pass
    return total


SPARSE_MAGIC = b"\x3a\xff\x26\xed"  # Android sparse image at 0x000
EROFS_MAGIC = b"\xe2\xe1\xf5\xe0"   # EROFS superblock magic at 0x400
EXT4_MAGIC = b"\x53\xef"            # EXT2/3/4 superblock magic at 0x438


def _read_magic_slices(img_path: Path) -> tuple[int, bytes, bytes, bytes]:
    size = img_path.stat().st_size
    with img_path.open("rb") as fh:
        b0 = fh.read(4)
        b400 = b""
        b438 = b""
        if size >= 0x404:
            fh.seek(0x400)
            b400 = fh.read(4)
        if size >= 0x43A:
            fh.seek(0x438)
            b438 = fh.read(2)
    return size, b0, b400, b438


def describe_image_header(img_path: Path) -> str:
    """Return a compact diagnostic string with image size and header magic bytes."""
    size, b0, b400, b438 = _read_magic_slices(img_path)
    return (
        f"size={size} bytes, "
        f"@0x000={b0.hex() or 'eof'}, "
        f"@0x400={b400.hex() or 'eof'}, "
        f"@0x438={b438.hex() or 'eof'}"
    )


def detect_image_filesystem(img_path: Path) -> str:
    """Detect filesystem / container type of a partition image from magic bytes."""
    _size, b0, b400, b438 = _read_magic_slices(img_path)
    if b0 == SPARSE_MAGIC:
        return "sparse"
    if b400 == EROFS_MAGIC:
        return "erofs"
    if b438 == EXT4_MAGIC:
        return "ext4"
    return "unknown"


def _has_extracted_entries(extract_dir: Path) -> bool:
    if not extract_dir.exists() or extract_dir.is_symlink():
        return False
    for _dirpath, dirnames, filenames in os.walk(extract_dir, topdown=True, followlinks=False):
        if filenames or dirnames:
            return True
    return False


def default_image_extractor(partition_name: str, img_path: Path, extract_dir: Path) -> None:
    """Detect image filesystem (EROFS / EXT4 / Android sparse) and extract rootlessly."""
    extract_dir.mkdir(parents=True, exist_ok=True)
    fs_type = detect_image_filesystem(img_path)

    if fs_type == "erofs":
        if not shutil.which("fsck.erofs"):
            raise RuntimeError(
                f"EROFS image detected for '{partition_name}', but 'fsck.erofs' is not installed"
            )
        subprocess.run(["fsck.erofs", f"--extract={extract_dir}", str(img_path)], check=True)
        return

    if fs_type == "ext4":
        if shutil.which("debugfs"):
            subprocess.run(
                ["debugfs", "-R", f"rdump / {extract_dir}", str(img_path)],
                check=False,
            )
            if _has_extracted_entries(extract_dir):
                return
        if shutil.which("7z"):
            subprocess.run(
                ["7z", "x", "-y", f"-o{extract_dir}", str(img_path)],
                check=True,
            )
            if _has_extracted_entries(extract_dir):
                return
        raise RuntimeError(
            f"Failed to extract EXT4 partition '{partition_name}' from {img_path}: "
            "debugfs/7z unavailable or extracted directory remained empty"
        )

    if fs_type == "sparse":
        if not shutil.which("simg2img"):
            raise RuntimeError(
                f"Android sparse image detected for '{partition_name}', but 'simg2img' is not installed"
            )
        raw_img = img_path.with_name(f"{img_path.name}.raw")
        try:
            subprocess.run(["simg2img", str(img_path), str(raw_img)], check=True)
            inner_fs = detect_image_filesystem(raw_img)
            if inner_fs == "sparse":
                raise RuntimeError(
                    f"Converted sparse image '{raw_img}' is still sparse ({describe_image_header(raw_img)})"
                )
            default_image_extractor(partition_name, raw_img, extract_dir)
        finally:
            if raw_img.exists():
                raw_img.unlink()
        return

    raise RuntimeError(
        f"Unrecognized filesystem for partition '{partition_name}' ({img_path}): "
        f"{describe_image_header(img_path)}"
    )


def _prune_system_partition(system_dir: Path) -> None:
    """Keep only etc/permissions and etc/sysconfig from system partition.

    Never follows symlinks (e.g. Android's `d -> /sys/kernel/debug`) and normalizes
    restrictive EROFS directory modes (0000/0555) so pruning never raises PermissionError.
    """
    keep_prefixes = (
        "etc/permissions",
        "etc/sysconfig",
        "system/etc/permissions",
        "system/etc/sysconfig",
    )
    if system_dir.is_symlink():
        system_dir.unlink()
        return
    if not system_dir.exists():
        return

    def _is_kept(rel: str) -> bool:
        return any(rel == k or rel.startswith(k + "/") for k in keep_prefixes)

    def _is_ancestor_of_kept(rel: str) -> bool:
        return any(k.startswith(rel + "/") for k in keep_prefixes)

    _chmod_owner_safe(system_dir, 0o700)

    # Top-down pass: unlink symlinks immediately without resolving them, and rmtree pruned subtrees
    for dirpath, dirnames, filenames in os.walk(system_dir, topdown=True, followlinks=False):
        _chmod_owner_safe(dirpath, 0o700)
        rel_dir = Path(dirpath).relative_to(system_dir).as_posix()
        base_rel = "" if rel_dir == "." else rel_dir

        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = f"{base_rel}/{name}" if base_rel else name
            if os.path.islink(full):
                if not _is_kept(rel):
                    os.unlink(full)
                continue
            if not _is_kept(rel):
                try:
                    os.unlink(full)
                except PermissionError:
                    _chmod_owner_safe(dirpath, 0o700)
                    _chmod_owner_safe(full, 0o600)
                    os.unlink(full)

        next_dirs: list[str] = []
        for d in dirnames:
            full = os.path.join(dirpath, d)
            rel = f"{base_rel}/{d}" if base_rel else d
            if os.path.islink(full):
                # CRITICAL: check symlink BEFORE treating as dir — never follow into host OS
                if not _is_kept(rel):
                    os.unlink(full)
                continue
            if _is_kept(rel):
                _chmod_owner_safe(full, 0o700)
                next_dirs.append(d)
            elif _is_ancestor_of_kept(rel):
                _chmod_owner_safe(full, 0o700)
                next_dirs.append(d)
            else:
                safe_rmtree(Path(full))
        dirnames[:] = next_dirs

    # Bottom-up cleanup of empty ancestor directories outside keep_prefixes
    for dirpath, dirnames, filenames in os.walk(system_dir, topdown=False, followlinks=False):
        if Path(dirpath) == system_dir:
            continue
        if os.path.islink(dirpath):
            continue
        rel = Path(dirpath).relative_to(system_dir).as_posix()
        if _is_kept(rel):
            continue
        try:
            if not os.listdir(dirpath):
                os.rmdir(dirpath)
        except OSError:
            pass


def _prune_extracted_partition(part_dir: Path) -> None:
    """Immediately prune oat/, 32-bit lib/ folders, and blocklisted etc/ dirs from product/system_ext.

    Never follows symlinks and uses `safe_rmtree` so restrictive EROFS modes never raise PermissionError.
    """
    if part_dir.is_symlink():
        part_dir.unlink()
        return
    if not part_dir.exists():
        return

    for dirpath, dirnames, filenames in os.walk(part_dir, topdown=True, followlinks=False):
        rel_dir = Path(dirpath).relative_to(part_dir).as_posix()
        base_rel = "" if rel_dir == "." else rel_dir
        parent_name = os.path.basename(dirpath)

        for name in filenames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            if name.endswith((".odex", ".vdex", ".art")):
                try:
                    os.unlink(full)
                except PermissionError:
                    _chmod_owner_safe(dirpath, 0o700)
                    _chmod_owner_safe(full, 0o600)
                    os.unlink(full)

        next_dirs: list[str] = []
        for d in dirnames:
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                continue
            rel = f"{base_rel}/{d}" if base_rel else d
            is_oat = d == "oat"
            is_lib32 = rel == "lib" or (parent_name == "lib" and d in LIB32_DIRS)
            is_blocklisted = rel in PRUNE_BLOCKLIST_DIRS
            if is_oat or is_lib32 or is_blocklisted:
                safe_rmtree(Path(full))
            else:
                next_dirs.append(d)
        dirnames[:] = next_dirs


def fetch_and_extract_partitions(
    source: str,
    out_dir: Path,
    work_dir: Path,
    partitions: Iterable[str] = ALLOWED_PARTITIONS,
    extractor: Callable[[str, Path, Path], None] | None = None,
    max_peak_mb: float = 8500.0,
) -> dict[str, object]:
    """Run sequential extract-and-burn extraction over allowed partitions."""
    req_parts = list(partitions)
    for part in req_parts:
        if part not in ALLOWED_PARTITIONS:
            raise ValueError(f"Forbidden partition requested: '{part}' (allowed: {ALLOWED_PARTITIONS})")

    extract_fn = extractor or default_image_extractor
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    peak_bytes = 0
    results: dict[str, dict[str, object]] = {}

    with RangeSource(source) as src:
        entry = find_zip_entry(src, "payload.bin")
        if entry.compression_method != 0:
            raise RuntimeError(
                f"payload.bin must be STORE-compressed (method 0), got {entry.compression_method}"
            )
        manifest = read_payload_manifest(src, entry.data_offset)
        for part in req_parts:
            if part not in manifest.partitions:
                continue
            img_path = work_dir / f"{part}.img"
            part_out = out_dir / part
            try:
                size, sha = reconstruct_partition_image(src, manifest, part, img_path)
                peak_bytes = max(peak_bytes, _dir_size_bytes(work_dir) + _dir_size_bytes(out_dir))
                extract_fn(part, img_path, part_out)
            finally:
                # Extract-and-burn: delete temporary .img immediately after extraction
                if img_path.exists():
                    img_path.unlink()
            _ensure_owner_rw_tree(part_out)
            if part == "system":
                _prune_system_partition(part_out)
            else:
                _prune_extracted_partition(part_out)
            results[part] = {
                "size_bytes": size,
                "sha256": sha,
                "extracted_to": str(part_out),
            }
            peak_bytes = max(peak_bytes, _dir_size_bytes(work_dir) + _dir_size_bytes(out_dir))

        fetched = src.bytes_fetched

    peak_mb = round(peak_bytes / (1024 * 1024), 3)
    if peak_mb > max_peak_mb:
        raise RuntimeError(f"Peak disk usage {peak_mb:.2f} MB exceeded limit {max_peak_mb:.2f} MB")

    return {
        "source": source,
        "bytes_fetched": fetched,
        "peak_disk_mb": peak_mb,
        "partitions": results,
    }


def _resolve_device_url(devices_toml: Path, api_level: int) -> str:
    if tomllib is None:
        raise RuntimeError("Python 3.11+ tomllib is required")
    data = tomllib.loads(devices_toml.read_text(encoding="utf-8"))
    for dev in data.get("devices", []):
        if int(dev["api_level"]) == api_level:
            return str(dev["ota_url"])
    raise KeyError(f"API level {api_level} not found in {devices_toml}")


def main() -> int:
    ap = argparse.ArgumentParser(description="HTTP-Range CrAU Pixel Full-OTA extractor")
    src_group = ap.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--source", help="Remote Pixel Full-OTA HTTPS URL or local .zip path")
    src_group.add_argument("--api-level", type=int, help="Look up OTA URL from sources/pixel-devices.toml")
    ap.add_argument("--devices-toml", type=Path, default=Path("sources/pixel-devices.toml"))
    ap.add_argument("--out-dir", type=Path, required=True, help="Destination directory for extracted trees")
    ap.add_argument("--work-dir", type=Path, default=Path("work/images"), help="Temp dir for single .img")
    ap.add_argument(
        "--partitions",
        nargs="+",
        default=list(ALLOWED_PARTITIONS),
        help="Partitions to stream (subset of system system_ext product)",
    )
    ap.add_argument("--max-peak-mb", type=float, default=8500.0)
    ap.add_argument("--report-json", type=Path, default=None)
    args = ap.parse_args()

    source = args.source or _resolve_device_url(args.devices_toml, args.api_level)
    report = fetch_and_extract_partitions(
        source=source,
        out_dir=args.out_dir,
        work_dir=args.work_dir,
        partitions=args.partitions,
        max_peak_mb=args.max_peak_mb,
    )
    text = json.dumps(report, indent=2)
    print(text)
    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
