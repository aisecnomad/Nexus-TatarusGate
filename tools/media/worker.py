#!/usr/bin/env python3
"""One conversion inside the deployment's isolated, same-domain media sandbox."""

from __future__ import annotations

import argparse
from contextlib import nullcontext
import hashlib
import json
from decimal import Decimal, InvalidOperation
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import tempfile
import time
import unicodedata
import wave
import zlib


MAX_INPUT = 8 * 1024 * 1024
MAX_TEXT = 64 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_SECONDS = 30
MAX_FRAMES = 30
SAMPLE_RATE = 16_000
FORMATS = {1: "png", 2: "jpeg", 3: "wav", 4: "mp4"}
DECODERS = {"png": "png_pipe", "jpeg": "jpeg_pipe", "wav": "wav", "mp4": "mov"}
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_MAX_CHUNK = 0x7FFF_FFFF
JPEG_SOF_MARKERS = frozenset({
    0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
    0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
})
JPEG_POLYGLOT_MARKERS = (
    b"MotionPhoto",
    b"MicroVideo",
    b"Container:Directory",
)
CHILD_ENV = {"LANG": "C.UTF-8", "OMP_THREAD_LIMIT": "1", "OPENBLAS_NUM_THREADS": "1"}


class Unavailable(Exception):
    """The job failed to produce complete inspection evidence."""


PNG_ALLOWED_STATIC_CHUNKS = frozenset({
    b"IHDR", b"PLTE", b"IDAT", b"IEND",
    b"tRNS", b"cHRM", b"gAMA", b"sBIT", b"sRGB",
    b"bKGD", b"hIST", b"pHYs", b"tIME",
    b"tEXt", b"zTXt", b"iTXt", b"eXIf",
    b"cICP", b"mDCv", b"cLLi",
})
JPEG_ALLOWED_NON_META_MARKERS = frozenset({
    0xC4,  # DHT
    0xDB,  # DQT
    0xDD,  # DRI
}) | JPEG_SOF_MARKERS
JPEG_POLYGLOT_MARKERS_LOWER = tuple(tag.lower() for tag in JPEG_POLYGLOT_MARKERS)


def is_static_png(data: bytes) -> bool:
    """Refuse PNG animation, unknown/private chunks, bad CRCs, zero dims, and ambiguous framing."""
    if not data.startswith(PNG_SIGNATURE):
        return False
    offset = len(PNG_SIGNATURE)
    if offset + 25 > len(data) or data[offset + 4 : offset + 8] != b"IHDR":
        return False
    seen_ihdr = False
    seen_idat = False
    while offset + 12 <= len(data):
        length = int.from_bytes(data[offset : offset + 4], "big")
        if length > PNG_MAX_CHUNK:
            return False
        chunk = data[offset + 4 : offset + 8]
        if chunk not in PNG_ALLOWED_STATIC_CHUNKS:
            return False
        end_payload = offset + 8 + length
        end_chunk = end_payload + 4
        if end_chunk > len(data):
            return False
        expected_crc = int.from_bytes(data[end_payload:end_chunk], "big")
        if (zlib.crc32(data[offset + 4 : end_payload]) & 0xFFFF_FFFF) != expected_crc:
            return False
        payload = data[offset + 8 : end_payload]
        if chunk == b"IHDR":
            if seen_ihdr or length != 13:
                return False
            width = int.from_bytes(payload[0:4], "big")
            height = int.from_bytes(payload[4:8], "big")
            if not (1 <= width <= PNG_MAX_CHUNK and 1 <= height <= PNG_MAX_CHUNK):
                return False
            seen_ihdr = True
        elif chunk == b"IDAT":
            if length == 0:
                return False
            seen_idat = True
        elif chunk == b"IEND":
            return length == 0 and seen_ihdr and seen_idat and end_chunk == len(data)
        offset = end_chunk
    return False


def _scan_jpeg_entropy(data: bytes, offset: int) -> int:
    """Advance across SOS entropy-coded bytes until the next real JPEG marker."""
    size = len(data)
    while offset < size:
        nxt = data.find(b"\xff", offset)
        if nxt == -1:
            return -1
        marker_start = nxt
        offset = nxt + 1
        while offset < size and data[offset] == 0xFF:
            marker_start = offset
            offset += 1
        if offset >= size:
            return -1
        code = data[offset]
        offset += 1
        if code == 0x00 or 0xD0 <= code <= 0xD7:
            continue
        return marker_start
    return -1


def _has_jpeg_polyglot_payload(payload: bytes) -> bool:
    if b"\xff\xd8\xff" in payload:
        return True
    lowered = payload.lower()
    return any(tag in lowered for tag in JPEG_POLYGLOT_MARKERS_LOWER)


def is_static_jpeg(data: bytes) -> bool:
    """Refuse multi-picture JPEGs, embedded thumbnails, unknown extensions, and trailing polyglots."""
    if len(data) < 4 or data[0:2] != b"\xff\xd8":
        return False
    offset = 2
    seen_sof = False
    seen_sos = False
    size = len(data)
    while offset < size:
        if data[offset] != 0xFF:
            return False
        while offset < size and data[offset] == 0xFF:
            offset += 1
        if offset >= size:
            return False
        marker = data[offset]
        offset += 1
        if marker in (0x00, 0xD8, 0xFF) or 0xD0 <= marker <= 0xD7:
            return False
        if marker == 0xD9:
            return seen_sof and seen_sos and offset == size
        if marker == 0x01:
            continue
        if offset + 2 > size:
            return False
        seg_len = int.from_bytes(data[offset : offset + 2], "big")
        if seg_len < 2 or offset + seg_len > size:
            return False
        payload = data[offset + 2 : offset + seg_len]
        offset += seg_len
        if marker == 0xE0:
            # Only thumbnail-free JFIF APP0 is allowed; JFXX or arbitrary APP0
            # segments could carry unscreened thumbnails or prompt payloads.
            if (
                not payload.startswith(b"JFIF\x00")
                or len(payload) != 14
                or payload[12] != 0
                or payload[13] != 0
            ):
                return False
        elif marker == 0xE2:
            if payload.startswith(b"MPF\x00") or _has_jpeg_polyglot_payload(payload):
                return False
        elif marker == 0xFE or 0xE1 <= marker <= 0xEF:
            if _has_jpeg_polyglot_payload(payload):
                return False
        elif marker in JPEG_SOF_MARKERS:
            if seen_sof or len(payload) < 5:
                return False
            height = int.from_bytes(payload[1:3], "big")
            width = int.from_bytes(payload[3:5], "big")
            if height == 0 or width == 0:
                return False
            seen_sof = True
        elif marker == 0xDA:
            if not seen_sof:
                return False
            seen_sos = True
            offset = _scan_jpeg_entropy(data, offset)
            if offset < 0:
                return False
        elif marker not in JPEG_ALLOWED_NON_META_MARKERS:
            # Refuse DNL (0xDC), extension markers (0xF0..0xFD), and unknown
            # JPEG segments that could carry unscreened payloads or polyglots.
            return False
    return False


def _bounded_zlib_inflate(compressed: bytes, max_bytes: int) -> bytes:
    if max_bytes < 0:
        raise Unavailable
    inflater = zlib.decompressobj()
    try:
        out = inflater.decompress(compressed, max_bytes + 1)
        if inflater.unconsumed_tail or len(out) > max_bytes:
            raise Unavailable
        tail = inflater.flush(max_bytes + 1 - len(out))
    except zlib.error as err:
        raise Unavailable from err
    if not inflater.eof or inflater.unused_data:
        raise Unavailable
    out += tail
    if len(out) > max_bytes:
        raise Unavailable
    return out


def _is_unicode_tag_or_bidi(ch: str) -> bool:
    """Return True for Unicode Tag characters (U+E0000..U+E007F) or bidi controls."""
    cp = ord(ch)
    return (
        0xE0000 <= cp <= 0xE007F
        or cp in (0x061C, 0x200E, 0x200F)
        or 0x202A <= cp <= 0x202E
        or 0x2066 <= cp <= 0x2069
    )


def _is_stealth_format_char(ch: str) -> bool:
    """Return True for invisible format, bidi, variation selector, or tag characters.

    Mirrors `tatarus-inspection`'s normalization stealth predicates so interleaved
    zero-width/bidi/tag characters cannot break text runs below the 4-char floor
    and evade downstream screening (CA-H4).
    """
    cp = ord(ch)
    return (
        _is_unicode_tag_or_bidi(ch)
        or 0xFE00 <= cp <= 0xFE0F
        or 0xE0100 <= cp <= 0xE01EF
        or cp in (0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164)
        or 0x180B <= cp <= 0x180F
        or unicodedata.category(ch) == "Cf"
    )


def _is_metadata_text_char(ch: str) -> bool:
    cp = ord(ch)
    if 0xD800 <= cp <= 0xDFFF:
        return False
    return ch.isprintable() or ch in "\t\r\n" or _is_stealth_format_char(ch)


def _is_utf16_text_char(ch: str) -> bool:
    """Restrict UTF-16 scanning to ASCII printable + whitespace + stealth characters.

    Avoids false-positive CJK/Hangul runs from arbitrary binary image headers while
    keeping full parity with `_is_stealth_format_char` across both endiannesses.
    """
    cp = ord(ch)
    if 0xD800 <= cp <= 0xDFFF:
        return False
    return (0x20 <= cp <= 0x7E) or ch in "\t\r\n" or _is_stealth_format_char(ch)


def _iter_utf16_runs(raw: bytes, encoding: str) -> list[tuple[str, bool]]:
    runs: list[tuple[str, bool]] = []
    for offset in (0, 1):
        usable = len(raw) - offset
        usable -= usable % 2
        if usable < 2:
            continue
        decoded = raw[offset : offset + usable].decode(encoding, errors="surrogatepass")
        buf: list[str] = []
        has_high_risk_stealth = False
        has_ascii_printable = False
        for ch in decoded:
            if _is_utf16_text_char(ch):
                buf.append(ch)
                if 0x20 <= ord(ch) <= 0x7E:
                    has_ascii_printable = True
                if _is_unicode_tag_or_bidi(ch):
                    has_high_risk_stealth = True
            else:
                if (len(buf) >= 4 and has_ascii_printable) or has_high_risk_stealth:
                    runs.append(("".join(buf), has_high_risk_stealth))
                buf.clear()
                has_high_risk_stealth = False
                has_ascii_printable = False
        if (len(buf) >= 4 and has_ascii_printable) or has_high_risk_stealth:
            runs.append(("".join(buf), has_high_risk_stealth))
    return runs


def _extract_printable_strings(raw: bytes, max_bytes: int) -> list[str]:
    found: list[str] = []
    budget = max_bytes
    try:
        decoded = raw.decode("utf-8")
        if decoded and all(_is_metadata_text_char(ch) for ch in decoded):
            stripped = decoded.strip()
            if not stripped:
                return []
            encoded_len = len(stripped.encode("utf-8"))
            if encoded_len > budget:
                raise Unavailable
            return [stripped]
    except UnicodeDecodeError:
        pass
    seen: set[str] = set()

    def _emit(piece: str, *, force: bool = False) -> None:
        nonlocal budget
        cleaned = piece.strip()
        if not cleaned or (not force and len(cleaned) < 4) or cleaned in seen:
            return
        budget -= len(cleaned.encode("utf-8")) + 1
        if budget < 0:
            raise Unavailable
        seen.add(cleaned)
        found.append(cleaned)

    # Decode with surrogateescape so invalid UTF-8 bytes map to lone surrogates
    # (0xDC80..0xDCFF) while valid UTF-8 C0/C1 controls, Unicode separators, and
    # unassigned code points remain distinct non-metadata delimiters.
    text = raw.decode("utf-8", errors="surrogateescape")
    buf: list[str] = []
    coalesced: list[str] = []
    has_high_risk_stealth = False
    coalesced_stealth = False
    saw_delimiter = False
    saw_short_run = False
    for ch in text:
        if _is_metadata_text_char(ch):
            buf.append(ch)
            coalesced.append(ch)
            if _is_unicode_tag_or_bidi(ch):
                has_high_risk_stealth = True
                coalesced_stealth = True
        else:
            saw_delimiter = True
            if 0 < len(buf) < 4:
                saw_short_run = True
            if len(buf) >= 4 or has_high_risk_stealth:
                _emit("".join(buf), force=has_high_risk_stealth)
            buf.clear()
            has_high_risk_stealth = False
    if 0 < len(buf) < 4:
        saw_short_run = True
    if len(buf) >= 4 or has_high_risk_stealth:
        _emit("".join(buf), force=has_high_risk_stealth)

    # Recover interleaved payloads split by C0/C1 controls, Unicode separators,
    # unassigned code points, or isolated non-UTF-8 bytes without truncating
    # 4+-character prefixes/suffixes.
    if saw_delimiter and saw_short_run and (len(coalesced) >= 4 or coalesced_stealth):
        _emit("".join(coalesced), force=coalesced_stealth)

    for run, has_stealth in _iter_utf16_runs(raw, "utf-16le"):
        _emit(run, force=True if has_stealth else False)
    for run, has_stealth in _iter_utf16_runs(raw, "utf-16be"):
        _emit(run, force=True if has_stealth else False)
    return found


def extract_png_metadata_text(data: bytes, max_bytes: int) -> str:
    """Extract human-readable text from PNG metadata chunks within `max_bytes`."""
    pieces: list[str] = []
    used = 0
    offset = len(PNG_SIGNATURE)
    while offset + 12 <= len(data):
        length = int.from_bytes(data[offset : offset + 4], "big")
        chunk = data[offset + 4 : offset + 8]
        payload = data[offset + 8 : offset + 8 + length]
        offset += length + 12
        remaining = max_bytes - used
        if chunk == b"tEXt":
            sep = payload.find(b"\x00")
            if sep <= 0 or sep > 79:
                raise Unavailable
            text = f"{payload[:sep].decode('latin-1')}: {payload[sep + 1:].decode('latin-1')}".strip()
            if text:
                used += len(text.encode("utf-8")) + 1
                if used > max_bytes:
                    raise Unavailable
                pieces.append(text)
        elif chunk == b"zTXt":
            sep = payload.find(b"\x00")
            if sep <= 0 or sep > 79 or sep + 2 > len(payload) or payload[sep + 1] != 0:
                raise Unavailable
            inflated = _bounded_zlib_inflate(payload[sep + 2 :], remaining)
            text = f"{payload[:sep].decode('latin-1')}: {inflated.decode('latin-1')}".strip()
            if text:
                used += len(text.encode("utf-8")) + 1
                if used > max_bytes:
                    raise Unavailable
                pieces.append(text)
        elif chunk == b"iTXt":
            sep = payload.find(b"\x00")
            if sep <= 0 or sep > 79 or sep + 3 > len(payload):
                raise Unavailable
            comp_flag = payload[sep + 1]
            comp_method = payload[sep + 2]
            if comp_flag not in (0, 1) or (comp_flag == 1 and comp_method != 0):
                raise Unavailable
            lang_end = payload.find(b"\x00", sep + 3)
            if lang_end < 0:
                raise Unavailable
            trans_end = payload.find(b"\x00", lang_end + 1)
            if trans_end < 0:
                raise Unavailable
            raw_lang = payload[sep + 3 : lang_end]
            raw_trans = payload[lang_end + 1 : trans_end]
            if len(raw_lang) + len(raw_trans) > remaining:
                raise Unavailable
            raw_text = payload[trans_end + 1 :]
            if comp_flag == 1:
                raw_text = _bounded_zlib_inflate(
                    raw_text, remaining - len(raw_lang) - len(raw_trans)
                )
            try:
                lang = raw_lang.decode("ascii")
                translated = raw_trans.decode("utf-8")
                body = raw_text.decode("utf-8")
            except UnicodeDecodeError as err:
                raise Unavailable from err
            header = payload[:sep].decode("latin-1")
            meta_parts = [part for part in (lang, translated) if part]
            if meta_parts:
                header = f"{header} ({', '.join(meta_parts)})"
            text = f"{header}: {body}".strip()
            if text:
                used += len(text.encode("utf-8")) + 1
                if used > max_bytes:
                    raise Unavailable
                pieces.append(text)
        elif chunk == b"eXIf":
            for item in _extract_printable_strings(payload, remaining):
                used += len(item.encode("utf-8")) + 1
                if used > max_bytes:
                    raise Unavailable
                pieces.append(item)
    return "\n".join(pieces)


def extract_jpeg_metadata_text(data: bytes, max_bytes: int) -> str:
    """Extract human-readable text from JPEG COM and APP1..APP15 metadata segments."""
    pieces: list[str] = []
    used = 0
    offset = 2
    size = len(data)
    while offset < size:
        while offset < size and data[offset] == 0xFF:
            offset += 1
        if offset >= size:
            break
        marker = data[offset]
        offset += 1
        if marker == 0xD9:
            break
        if marker == 0x01:
            continue
        if offset + 2 > size:
            raise Unavailable
        seg_len = int.from_bytes(data[offset : offset + 2], "big")
        if seg_len < 2 or offset + seg_len > size:
            raise Unavailable
        payload = data[offset + 2 : offset + seg_len]
        offset += seg_len
        if marker == 0xFE or 0xE1 <= marker <= 0xEF:
            for item in _extract_printable_strings(payload, max_bytes - used):
                used += len(item.encode("utf-8")) + 1
                if used > max_bytes:
                    raise Unavailable
                pieces.append(item)
        elif marker == 0xDA:
            offset = _scan_jpeg_entropy(data, offset)
            if offset < 0:
                break
    return "\n".join(pieces)


def extract_image_metadata_text(format_name: str, data: bytes, max_bytes: int) -> str:
    if max_bytes < 0:
        raise Unavailable
    if format_name == "png":
        return extract_png_metadata_text(data, max_bytes)
    if format_name == "jpeg":
        return extract_jpeg_metadata_text(data, max_bytes)
    return ""


def recognized(format_name: str, data: bytes) -> bool:
    if format_name == "png":
        return is_static_png(data)
    if format_name == "jpeg":
        return is_static_jpeg(data)
    if format_name == "wav":
        return data.startswith(b"RIFF") and data[8:12] == b"WAVE"
    return format_name == "mp4" and data[4:8] == b"ftyp"


def read_bytes(path: Path, limit: int) -> bytes:
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise Unavailable
    return data


class Job:
    """Fixed codec arguments and one shared deadline for all subprocesses."""

    def __init__(self, limits: argparse.Namespace, directory: Path) -> None:
        self.config = limits
        self.directory = directory
        self.deadline = time.monotonic() + (limits.deadline_ms / 1000)
        self.text_bytes = 0

    def run(self, executable: Path, args: list[str], output: Path | None = None) -> None:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise Unavailable
        destination = nullcontext(subprocess.DEVNULL) if output is None else output.open("xb")
        with destination as target:
            subprocess.run(
                [str(executable), *args], stdin=subprocess.DEVNULL, stdout=target,
                stderr=subprocess.DEVNULL, env=CHILD_ENV, cwd=self.directory,
                timeout=remaining, check=True,
            )

    def decoder_args(self, format_name: str, path: Path) -> list[str]:
        args = [
            "-protocol_whitelist", "file", "-f", DECODERS[format_name],
            "-probesize", "2097152", "-analyzeduration", "3000000",
        ]
        if format_name == "mp4":
            args.extend(["-enable_drefs", "0", "-use_absolute_path", "0"])
        return [*args, "-i", str(path)]

    def ffmpeg(self, format_name: str, path: Path, args: list[str]) -> None:
        self.run(self.config.ffmpeg, [
            "-nostdin", "-hide_banner", "-loglevel", "error", "-xerror",
            "-max_alloc", str(128 * 1024 * 1024), "-threads", "1",
            "-filter_threads", "1", "-max_pixels", "16000000",
            *self.decoder_args(format_name, path), "-map_metadata", "-1",
            *args,
        ])

    def text(self, path: Path) -> str:
        maximum = MAX_TEXT - self.text_bytes - 1
        if maximum < 0:
            raise Unavailable
        data = read_bytes(path, maximum)
        self.text_bytes += len(data) + 1
        return data.decode("utf-8")

    def reserve_text(self, text: str) -> str:
        encoded = text.encode("utf-8")
        if self.text_bytes + len(encoded) + 1 > MAX_TEXT:
            raise Unavailable
        self.text_bytes += len(encoded) + 1
        return text

    def ocr(self, image: Path) -> str:
        result = image.with_suffix(".txt")
        self.run(
            self.config.tesseract,
            [str(image), "stdout", "--tessdata-dir", str(self.config.tessdata), "-l", "eng"],
            result,
        )
        return self.text(result)

    def extract_frames(self, path: Path, format_name: str) -> list[str]:
        video = format_name == "mp4"
        frames = self.directory / "frame-%03d.png"
        filters = ["-vf", "fps=1:start_time=0:round=up"] if video else []
        limit = MAX_FRAMES + 1 if video else 2
        self.ffmpeg(format_name, path, [
            "-map", "0:v:0", "-an", "-sn", "-dn", *filters, "-frames:v", str(limit),
            "-threads", "1", "-c:v", "png", "-f", "image2", str(frames),
        ])
        generated = sorted(self.directory.glob("frame-*.png"))
        if not generated or len(generated) >= limit:
            raise Unavailable
        return [self.ocr(frame) for frame in generated]

    def transcribe(self, path: Path, format_name: str) -> str:
        if self.config.whisper is None or self.config.model is None:
            raise Unavailable
        with self.config.model.open("rb") as model:
            if hashlib.file_digest(model, "sha256").hexdigest() != self.config.model_sha256:
                raise Unavailable
        wav = self.directory / "speech.wav"
        self.ffmpeg(format_name, path, [
            "-map", "0:a:0", "-vn", "-sn", "-dn", "-t", str(MAX_SECONDS + 1),
            "-ar", str(SAMPLE_RATE), "-ac", "1", "-c:a", "pcm_s16le", str(wav),
        ])
        with wave.open(str(wav), "rb") as stream:
            if (not 0 < stream.getnframes() <= MAX_SECONDS * SAMPLE_RATE
                    or stream.getnchannels() != 1
                    or stream.getsampwidth() != 2
                    or stream.getframerate() != SAMPLE_RATE):
                raise Unavailable
        stem = self.directory / "transcript"
        self.run(self.config.whisper, [
            "-m", str(self.config.model), "-f", str(wav), "-t", "1", "-ng", "-np", "-nt",
            "-otxt", "-of", str(stem),
        ])
        return self.text(stem.with_suffix(".txt"))

    def video_has_audio(self, path: Path) -> bool:
        report = self.directory / "streams.json"
        self.run(self.config.ffprobe, [
            "-v", "error", "-max_alloc", str(128 * 1024 * 1024),
            *self.decoder_args("mp4", path), "-show_entries",
            "format=duration:stream=codec_type,duration:stream_disposition=attached_pic",
            "-of", "json",
        ], report)
        info = json.loads(read_bytes(report, 16 * 1024))
        streams = info["streams"]
        kinds = sorted(stream["codec_type"] for stream in streams)
        if kinds not in (["video"], ["audio", "video"]):
            raise Unavailable
        for stream in streams:
            if stream["disposition"].get("attached_pic") or not allowed_duration(stream["duration"]):
                raise Unavailable
        if not allowed_duration(info["format"]["duration"]):
            raise Unavailable
        return "audio" in kinds

    def extract(self, path: Path, format_name: str, data: bytes | None = None) -> dict[str, object]:
        if format_name in ("png", "jpeg"):
            (text,) = self.extract_frames(path, format_name)
            source_bytes = path.read_bytes() if data is None else data
            metadata_text = extract_image_metadata_text(
                format_name, source_bytes, max(0, MAX_TEXT - self.text_bytes - 1)
            )
            if metadata_text:
                self.reserve_text(metadata_text)
                text = f"{text}\n{metadata_text}" if text else metadata_text
            return {"type": "image", "text": text}
        if format_name == "wav":
            return {"type": "audio", "transcript": self.transcribe(path, format_name)}
        has_audio = self.video_has_audio(path)
        frames = self.extract_frames(path, format_name)
        audio = self.transcribe(path, format_name) if has_audio else None
        return {"type": "video", "frames": frames, "audio": audio}


def allowed_duration(raw: str) -> bool:
    duration = Decimal(raw)
    return duration.is_finite() and 0 < duration <= MAX_SECONDS


def absolute_path(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise argparse.ArgumentTypeError("absolute path required")
    return path


def restrict_resources() -> None:
    # The sandbox supplies aggregate memory, CPU and process limits. These
    # inherited hard limits cap an individual decoder's files and CPU use.
    for limit, bound in ((resource.RLIMIT_FSIZE, MAX_FILE), (resource.RLIMIT_CPU, MAX_SECONDS)):
        _, hard = resource.getrlimit(limit)
        effective = bound if hard == resource.RLIM_INFINITY else min(bound, hard)
        resource.setrlimit(limit, (effective, effective))
    os.umask(0o077)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("ffmpeg", "ffprobe", "tesseract", "tessdata"):
        parser.add_argument(f"--{arg}", required=True, type=absolute_path)
    parser.add_argument("--whisper", type=absolute_path)
    parser.add_argument("--model", type=absolute_path)
    parser.add_argument("--model-sha256")
    parser.add_argument("--deadline-ms", type=int, required=True)
    config = parser.parse_args()
    speech = (config.whisper, config.model, config.model_sha256)
    if any(speech) and not all(speech):
        parser.error("speech requires a binary, model and model digest")
    if not 1 <= config.deadline_ms <= MAX_SECONDS * 1000:
        parser.error("invalid conversion deadline")
    try:
        restrict_resources()
        tag = sys.stdin.buffer.read(1)
        format_name = FORMATS.get(int.from_bytes(tag, "big"))
        data = sys.stdin.buffer.read(MAX_INPUT + 1)
        if format_name is None or len(data) > MAX_INPUT or not recognized(format_name, data):
            return 1
        with tempfile.TemporaryDirectory(prefix="convert-") as temporary:
            directory = Path(temporary)
            source = directory / "recording"
            source.write_bytes(data)
            extracted = Job(config, directory).extract(source, format_name, data)
            result = {"format": format_name, "source_digest": hashlib.sha256(data).hexdigest(),
                      "extracted": extracted}
        sys.stdout.write(json.dumps(result, ensure_ascii=False, allow_nan=False))
    except (Unavailable, subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError,
            EOFError, wave.Error, InvalidOperation):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
