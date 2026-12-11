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
import resource
import subprocess
import sys
import tempfile
import time
import wave


MAX_INPUT = 8 * 1024 * 1024
MAX_TEXT = 64 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_SECONDS = 30
MAX_FRAMES = 30
SAMPLE_RATE = 16_000
FORMATS = {1: "png", 2: "jpeg", 3: "wav", 4: "mp4"}
DECODERS = {"png": "png_pipe", "jpeg": "jpeg_pipe", "wav": "wav", "mp4": "mov"}
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
CHILD_ENV = {"LANG": "C.UTF-8", "OMP_THREAD_LIMIT": "1", "OPENBLAS_NUM_THREADS": "1"}


class Unavailable(Exception):
    """The job failed to produce complete inspection evidence."""


def is_static_png(data: bytes) -> bool:
    """Refuse PNG animation and ambiguous framing before passing bytes to a decoder."""
    if not data.startswith(PNG_SIGNATURE):
        return False
    offset = len(PNG_SIGNATURE)
    if data[offset + 4 : offset + 8] != b"IHDR":
        return False
    while offset + 12 <= len(data):
        length = int.from_bytes(data[offset : offset + 4], "big")
        chunk = data[offset + 4 : offset + 8]
        offset += length + 12
        if offset > len(data) or chunk in (b"acTL", b"fcTL", b"fdAT"):
            return False
        if chunk == b"IEND":
            return length == 0 and offset == len(data)
    return False


def recognized(format_name: str, data: bytes) -> bool:
    if format_name == "png":
        return is_static_png(data)
    if format_name == "jpeg":
        return data.startswith(b"\xff\xd8\xff") and data.endswith(b"\xff\xd9")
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

    def extract(self, path: Path, format_name: str) -> dict[str, object]:
        if format_name in ("png", "jpeg"):
            (text,) = self.extract_frames(path, format_name)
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
            extracted = Job(config, directory).extract(source, format_name)
            result = {"format": format_name, "source_digest": hashlib.sha256(data).hexdigest(),
                      "extracted": extracted}
        sys.stdout.write(json.dumps(result, ensure_ascii=False, allow_nan=False))
    except (Unavailable, subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError,
            EOFError, wave.Error, InvalidOperation):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
