"""RFC 8785 canonical JSON under the V9 Range profile.

Below 2^53 in magnitude a number is the nearest IEEE-754 double, written in
the ECMAScript form RFC 8785 requires. Magnitudes from 2^53 inclusive to
1e21 exclusive are refused. At or above 1e21 a number is accepted
only when the canonical spelling of that double means exactly the decimal that
was written, and a number written as plain digits must be that spelling. A
large-number literal longer than 64 characters is refused. Every accepted
document is a fixed point: canonicalising the canonical bytes yields those
bytes again.

This module is a contract oracle. A failure is a refusal.
"""

from __future__ import annotations

import math
from decimal import Decimal, InvalidOperation

TWO_POW_53 = 1 << 53
MAX_LARGE_SPELLING = 64
# A bound on every number token, so a small-magnitude literal cannot force an
# unbounded decimal parse. It is far above anything RFC 8785 serialises.
MAX_NUMBER_SPELLING = 4096
MAX_DEPTH = 64
MAX_INPUT_BYTES = 1_048_576
MAX_NODES = 200_000


class CanonError(ValueError):
    """The input is not accepted as canonical-JSON source."""


class _String:
    def __init__(self, text: str) -> None:
        self.text = text


class _Number:
    def __init__(self, spelling: str) -> None:
        self.spelling = spelling


class _Array:
    def __init__(self, items: list[object]) -> None:
        self.items = items


class _Object:
    def __init__(self, pairs: list[tuple[str, object]]) -> None:
        self.pairs = pairs


def canonicalize(raw: bytes | str) -> bytes:
    """Return the canonical bytes of one JSON document, or raise CanonError."""
    if isinstance(raw, str):
        data = raw.encode("utf-8")
    else:
        data = raw
    if len(data) > MAX_INPUT_BYTES:
        raise CanonError("input exceeds the size limit")
    if data.startswith(b"\xef\xbb\xbf"):
        # RFC 8259 section 8.1 forbids a byte order mark and parsers
        # differ on whether they skip one; refuse it by name, as the
        # Rust canonicaliser does.
        raise CanonError("input starts with a byte order mark")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as err:
        raise CanonError("input is not UTF-8") from err
    _reject_lone_surrogates(text)
    parser = _Parser(text)
    value = parser.parse_value(0)
    parser.skip_ws()
    if not parser.eof():
        raise CanonError("trailing data after the JSON value")
    return _emit(value)


def _reject_lone_surrogates(text: str) -> None:
    """Refuse a \\u surrogate that is not one half of a pair.

    A backslash that is itself escaped is not the start of a \\u escape.
    A malformed \\u is left for the parser, which refuses it.
    """
    in_string = False
    i = 0
    n = len(text)
    while i < n:
        char = text[i]
        if not in_string:
            if char == '"':
                in_string = True
            i += 1
            continue
        if char == '"':
            in_string = False
            i += 1
            continue
        if char != "\\":
            i += 1
            continue
        if i + 1 >= n:
            return
        if text[i + 1] != "u":
            i += 2
            continue
        unit = _hex4(text, i + 2)
        if unit is None:
            return
        if 0xD800 <= unit <= 0xDBFF:
            if i + 11 < n and text[i + 6] == "\\" and text[i + 7] == "u":
                low = _hex4(text, i + 8)
                if low is not None and 0xDC00 <= low <= 0xDFFF:
                    i += 12
                    continue
            raise CanonError("high surrogate without its low pair")
        if 0xDC00 <= unit <= 0xDFFF:
            raise CanonError("low surrogate without its high pair")
        i += 6


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _hex4(text: str, at: int) -> int | None:
    """The value of the four hex digits of a \\u escape at `at`, or None.

    Only the ASCII hex digits count. `int(..., 16)` alone would also take a
    sign, white space, an underscore and the digits of other scripts, so
    `\\u+041`, `\\u 041`, `\\u0_41` and Arabic-Indic digits read as `A`, and
    `\\u-041` gave a negative code point that `chr` raised on (CC-SWARM-046).
    RFC 8259 section 7 allows exactly four HEXDIG.
    """
    digits = text[at : at + 4]
    if len(digits) != 4 or not all(char in _HEX_DIGITS for char in digits):
        return None
    return int(digits, 16)


def _is_ascii_digit(char: str) -> bool:
    return len(char) == 1 and "0" <= char <= "9"


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.n = len(text)
        self.i = 0
        self.nodes = 0

    def _charge_node(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise CanonError("JSON value count exceeds the node limit")

    def eof(self) -> bool:
        return self.i >= self.n

    def peek(self) -> str:
        if self.eof():
            return ""
        return self.text[self.i]

    def skip_ws(self) -> None:
        while not self.eof() and self.text[self.i] in " \t\r\n":
            self.i += 1

    def parse_value(self, depth: int) -> object:
        self.skip_ws()
        if self.eof():
            raise CanonError("unexpected end of JSON")
        self._charge_node()
        char = self.peek()
        if char == "{":
            return self.parse_object(depth)
        if char == "[":
            return self.parse_array(depth)
        if char == '"':
            return _String(self.parse_string())
        if char == "t":
            self.consume("true")
            return True
        if char == "f":
            self.consume("false")
            return False
        if char == "n":
            self.consume("null")
            return None
        if char == "-" or _is_ascii_digit(char):
            return _Number(self.parse_number())
        raise CanonError(f"unexpected character {char!r}")

    def consume(self, literal: str) -> None:
        end = self.i + len(literal)
        if self.text[self.i : end] != literal:
            raise CanonError(f"expected {literal}")
        self.i = end

    def parse_object(self, depth: int) -> _Object:
        inner = self._enter(depth)
        self.i += 1
        self.skip_ws()
        pairs: list[tuple[str, object]] = []
        seen: set[str] = set()
        if self.peek() == "}":
            self.i += 1
            return _Object(pairs)
        while True:
            self.skip_ws()
            if self.peek() != '"':
                raise CanonError("object key must be a string")
            key = self.parse_string()
            if key in seen:
                raise CanonError("duplicate object key")
            seen.add(key)
            self._charge_node()
            self.skip_ws()
            if self.peek() != ":":
                raise CanonError("expected ':' after object key")
            self.i += 1
            pairs.append((key, self.parse_value(inner)))
            self.skip_ws()
            if self.peek() == ",":
                self.i += 1
                continue
            if self.peek() == "}":
                self.i += 1
                return _Object(pairs)
            raise CanonError("expected ',' or '}' in object")

    def parse_array(self, depth: int) -> _Array:
        inner = self._enter(depth)
        self.i += 1
        self.skip_ws()
        items: list[object] = []
        if self.peek() == "]":
            self.i += 1
            return _Array(items)
        while True:
            items.append(self.parse_value(inner))
            self.skip_ws()
            if self.peek() == ",":
                self.i += 1
                continue
            if self.peek() == "]":
                self.i += 1
                return _Array(items)
            raise CanonError("expected ',' or ']' in array")

    def _enter(self, depth: int) -> int:
        if depth >= MAX_DEPTH:
            raise CanonError("JSON nesting exceeds the depth limit")
        return depth + 1

    def parse_string(self) -> str:
        if self.peek() != '"':
            raise CanonError("expected a string")
        self.i += 1
        chars: list[str] = []
        while not self.eof():
            char = self.text[self.i]
            if char == '"':
                self.i += 1
                return "".join(chars)
            if char == "\\":
                chars.append(self.parse_escape())
                continue
            if ord(char) < 0x20:
                raise CanonError("unescaped control character in string")
            chars.append(char)
            self.i += 1
        raise CanonError("unterminated string")

    def parse_escape(self) -> str:
        if self.i + 1 >= self.n:
            raise CanonError("truncated escape")
        escaped = self.text[self.i + 1]
        simple = {
            '"': '"',
            "\\": "\\",
            "/": "/",
            "b": "\b",
            "f": "\f",
            "n": "\n",
            "r": "\r",
            "t": "\t",
        }
        if escaped in simple:
            self.i += 2
            return simple[escaped]
        if escaped != "u":
            raise CanonError("unknown string escape")
        unit = _hex4(self.text, self.i + 2)
        if unit is None:
            raise CanonError("bad \\u escape")
        self.i += 6
        if 0xD800 <= unit <= 0xDBFF:
            if self.i + 6 <= self.n and self.text[self.i : self.i + 2] == "\\u":
                low = _hex4(self.text, self.i + 2)
                if low is not None and 0xDC00 <= low <= 0xDFFF:
                    self.i += 6
                    point = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                    return chr(point)
            raise CanonError("high surrogate without its low pair")
        if 0xDC00 <= unit <= 0xDFFF:
            raise CanonError("low surrogate without its high pair")
        return chr(unit)

    def parse_number(self) -> str:
        start = self.i
        if self.peek() == "-":
            self.i += 1
        if self.eof() or not _is_ascii_digit(self.peek()):
            raise CanonError("invalid number")
        if self.peek() == "0":
            self.i += 1
        else:
            while not self.eof() and _is_ascii_digit(self.peek()):
                self.i += 1
        if not self.eof() and self.peek() == ".":
            self.i += 1
            if self.eof() or not _is_ascii_digit(self.peek()):
                raise CanonError("invalid fraction")
            while not self.eof() and _is_ascii_digit(self.peek()):
                self.i += 1
        if not self.eof() and self.peek() in "eE":
            self.i += 1
            if not self.eof() and self.peek() in "+-":
                self.i += 1
            if self.eof() or not _is_ascii_digit(self.peek()):
                raise CanonError("invalid exponent")
            while not self.eof() and _is_ascii_digit(self.peek()):
                self.i += 1
        token = self.text[start : self.i]
        if len(token) > MAX_NUMBER_SPELLING:
            raise CanonError("number literal is too long")
        return canonical_number(token)


def canonical_number(token: str) -> str:
    """The ECMAScript spelling of a JSON number token, or a refusal."""
    try:
        value = float(token)
    except ValueError as err:
        raise CanonError("invalid number") from err
    if not math.isfinite(value):
        raise CanonError("number is not a finite double")
    magnitude = abs(value)
    if magnitude < TWO_POW_53:
        return _es_number(value)
    if magnitude < 1e21:
        raise CanonError("number in the refused magnitude range")
    if len(token) > MAX_LARGE_SPELLING:
        raise CanonError("large number literal exceeds 64 characters")
    spelled = _es_number(value)
    plain = not any(char in token for char in ".eE")
    if plain:
        if token != spelled:
            raise CanonError("plain integer is not its canonical spelling")
    elif not _same_decimal(token, spelled):
        raise CanonError("number does not mean its canonical spelling")
    return spelled


def _same_decimal(left: str, right: str) -> bool:
    try:
        return Decimal(left) == Decimal(right)
    except InvalidOperation:
        return False


def _es_number(value: float) -> str:
    """ECMAScript Number.toString for a finite double, as RFC 8785 uses it."""
    if value == 0:
        return "0"
    sign = ""
    if math.copysign(1.0, value) < 0:
        sign = "-"
        value = -value
    rendered = str(value)
    marker = rendered.find("e")
    # Python's shortest form is already the fixed-point spelling when it did
    # not choose an exponent. Drop a trailing ".0"; leave a real fraction.
    if marker < 0:
        if rendered.endswith(".0"):
            rendered = rendered[:-2]
        return sign + rendered
    exponent = int(rendered[marker + 1 :])
    rendered = rendered[:marker]
    point = rendered.find(".")
    if point > 0:
        digits = rendered[:point] + rendered[point + 1 :]
    else:
        digits = rendered
    if digits.strip("0") == "":
        return "0"
    position = exponent + 1
    if len(digits) <= position <= 21:
        return sign + digits + ("0" * (position - len(digits)))
    if 0 < position <= 21:
        return sign + digits[:position] + "." + digits[position:]
    if -6 < position <= 0:
        return sign + "0." + ("0" * -position) + digits
    body = digits[0]
    if len(digits) > 1:
        body += "." + digits[1:]
    power = position - 1
    if power >= 0:
        return f"{sign}{body}e+{power}"
    return f"{sign}{body}e{power}"


def _emit(value: object) -> bytes:
    chunks: list[str] = []
    _write(value, chunks)
    return "".join(chunks).encode("utf-8")


def _write(value: object, chunks: list[str]) -> None:
    if value is None:
        chunks.append("null")
    elif value is True:
        chunks.append("true")
    elif value is False:
        chunks.append("false")
    elif isinstance(value, _Number):
        chunks.append(value.spelling)
    elif isinstance(value, _String):
        _write_string(value.text, chunks)
    elif isinstance(value, _Array):
        chunks.append("[")
        for index, item in enumerate(value.items):
            if index:
                chunks.append(",")
            _write(item, chunks)
        chunks.append("]")
    elif isinstance(value, _Object):
        ordered = sorted(value.pairs, key=lambda item: item[0].encode("utf-16-be"))
        chunks.append("{")
        for index, (key, item) in enumerate(ordered):
            if index:
                chunks.append(",")
            _write_string(key, chunks)
            chunks.append(":")
            _write(item, chunks)
        chunks.append("}")
    else:
        raise CanonError("internal: unknown value")


def _write_string(text: str, chunks: list[str]) -> None:
    chunks.append('"')
    for char in text:
        code = ord(char)
        if char == '"':
            chunks.append('\\"')
        elif char == "\\":
            chunks.append("\\\\")
        elif char == "\b":
            chunks.append("\\b")
        elif char == "\f":
            chunks.append("\\f")
        elif char == "\n":
            chunks.append("\\n")
        elif char == "\r":
            chunks.append("\\r")
        elif char == "\t":
            chunks.append("\\t")
        elif code < 0x20:
            chunks.append(f"\\u{code:04x}")
        else:
            chunks.append(char)
    chunks.append('"')
