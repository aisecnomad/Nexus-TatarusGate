"""Pure worker boundary tests without media models or external tools."""

from argparse import Namespace
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import worker


def framed_png(*chunks: bytes) -> bytes:
    return worker.PNG_SIGNATURE + b"".join(b"\0" * 4 + chunk + b"\0" * 4 for chunk in chunks)


class WorkerBoundaryTests(unittest.TestCase):
    def test_static_png_parser_rejects_animation_truncation_and_extra_bytes(self):
        self.assertTrue(worker.is_static_png(framed_png(b"IHDR", b"IEND")))
        for malformed in (
            framed_png(b"IHDR", b"acTL", b"IEND"),
            framed_png(b"IHDR", b"fcTL", b"IEND"),
            framed_png(b"IHDR", b"fdAT", b"IEND"),
            framed_png(b"IHDR", b"IEND") + b"extra",
            framed_png(b"IHDR", b"IEND")[:-1],
            framed_png(b"IDAT", b"IEND"),
        ):
            self.assertFalse(worker.is_static_png(malformed))

    def test_input_refusals_emit_no_conversion(self):
        executable = str(Path(sys.executable).absolute())
        command = [
            executable, "-I", "-B", str(Path(worker.__file__).absolute()),
            "--ffmpeg", executable, "--ffprobe", executable,
            "--tesseract", executable, "--tessdata", "/", "--deadline-ms", "100",
        ]
        for media in (
            b"\0",
            b"\1" + framed_png(b"IHDR", b"acTL", b"IEND"),
            b"\4" + b"file:///a-recording",
            b"\3" + b"RIFF\0\0\0\0WAVE" + (b" " * worker.MAX_INPUT),
        ):
            result = subprocess.run(command, input=media, capture_output=True, timeout=5, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr, b"")

    def test_text_limit_counts_combined_utf8_and_delimiters(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            job = worker.Job(Namespace(deadline_ms=100), directory)
            first = directory / "first"
            first.write_bytes(b"x" * (worker.MAX_TEXT - 2))
            self.assertEqual(len(job.text(first)), worker.MAX_TEXT - 2)
            second = directory / "second"
            second.write_bytes(b"x")
            with self.assertRaises(worker.Unavailable):
                job.text(second)

    def test_duration_rejects_nonfinite_or_excessive_values(self):
        self.assertTrue(worker.allowed_duration("29.125"))
        for raw in ("Infinity", "NaN", "0", "-1", "30.00001"):
            self.assertFalse(worker.allowed_duration(raw))


if __name__ == "__main__":
    unittest.main()
