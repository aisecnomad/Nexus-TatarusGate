// Package jcs canonicalises one JSON document under RFC 8785 and the V9 Range profile.
//
// Below 2^53 in magnitude a number is the nearest IEEE-754 double, written in
// the ECMAScript form RFC 8785 requires. Magnitudes from 2^53 inclusive to
// 1e21 exclusive are refused. At or above 1e21 a number is accepted
// only when the canonical spelling of that double means exactly the decimal
// that was written, and a number written as plain digits must be that spelling.
// A large-number literal longer than 64 characters is refused. Every accepted
// document is a fixed point.
//
// The package is a contract oracle for differential tests. It does not define
// canonical bytes for any other component: those bytes are the shared vectors.
package jcs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	twoPow53          = 1 << 53
	maxLargeSpelling  = 64
	maxNumberSpelling = 4096
	maxDepth          = 64
	maxInputBytes     = 1_048_576
	maxNodes          = 200_000
)

// Error is a refusal. The input is not accepted.
type Error struct{ Reason string }

func (e *Error) Error() string { return e.Reason }

func refuse(reason string) error { return &Error{Reason: reason} }

type number struct{ spelling string }

type pair struct {
	key   string
	value any
}

// Canonicalize returns the canonical bytes of one JSON document.
func Canonicalize(raw []byte) ([]byte, error) {
	if len(raw) > maxInputBytes {
		return nil, refuse("input exceeds the size limit")
	}
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		// RFC 8259 section 8.1 forbids a byte order mark and parsers
		// differ on whether they skip one; refuse it by name, as the
		// Rust canonicaliser does.
		return nil, refuse("input starts with a byte order mark")
	}
	// encoding/json replaces invalid UTF-8 with U+FFFD and still succeeds.
	// Two different invalid inputs would then share one canonical document.
	if !utf8.Valid(raw) {
		return nil, refuse("input is not valid UTF-8")
	}
	// Lone surrogates are refused, but the scan only locates the first
	// one: the profile reports the first rule the input breaks, so a
	// lone surrogate must not outrank an earlier violation.
	loneAt, loneErr := firstLoneSurrogate(raw)
	nodes := 0
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := parseValue(raw, dec, 0, &nodes)
	if err != nil {
		if loneErr != nil && loneSurrogateFirst(loneAt, err, dec, raw) {
			return nil, loneErr
		}
		return nil, err
	}
	if loneErr != nil && int64(loneAt) <= dec.InputOffset() {
		return nil, loneErr
	}
	valueEnd := dec.InputOffset()
	if _, err := dec.Token(); err != io.EOF {
		if valueEnd > 0 && valueEnd < int64(len(raw)) &&
			raw[valueEnd-1] >= '0' && raw[valueEnd-1] <= '9' &&
			raw[valueEnd] >= '0' && raw[valueEnd] <= '9' {
			return nil, refuse("leading zero in number")
		}
		return nil, refuse("trailing data after the JSON value")
	}
	var buf bytes.Buffer
	if err := writeValue(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func chargeNode(nodes *int) error {
	*nodes++
	if *nodes > maxNodes {
		return refuse("JSON value count exceeds the node limit")
	}
	return nil
}

func parseValue(raw []byte, dec *json.Decoder, depth int, nodes *int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, refuse("invalid JSON")
	}
	if err := chargeNode(nodes); err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return parseObject(raw, dec, depth, nodes)
		case '[':
			return parseArray(raw, dec, depth, nodes)
		default:
			return nil, refuse("unexpected delimiter")
		}
	case json.Number:
		if end := dec.InputOffset(); end < int64(len(raw)) &&
			strings.ContainsRune("+-.eE0123456789", rune(raw[end])) {
			return nil, refuse("malformed number")
		}
		if len(t.String()) > maxNumberSpelling {
			return nil, refuse("number literal is too long")
		}
		spelled, err := canonicalNumber(t.String())
		if err != nil {
			return nil, err
		}
		return number{spelling: spelled}, nil
	case string:
		return t, nil
	case bool:
		return t, nil
	case nil:
		return nil, nil
	default:
		return nil, refuse("unexpected JSON token")
	}
}

func parseObject(raw []byte, dec *json.Decoder, depth int, nodes *int) ([]pair, error) {
	if depth >= maxDepth {
		return nil, refuse("JSON nesting exceeds the depth limit")
	}
	pairs := []pair{}
	seen := map[string]struct{}{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, refuse("invalid JSON")
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, refuse("object key must be a string")
		}
		if err := chargeNode(nodes); err != nil {
			return nil, err
		}
		if key == "$serde_json::private::Number" {
			// Refused by the Rust canonicaliser (serde_json
			// arbitrary_precision guard); refuse everywhere so the
			// profile has one verdict (difffuzz, 2026-12-17).
			return nil, refuse("reserved member name")
		}
		if _, dup := seen[key]; dup {
			return nil, refuse("duplicate object key")
		}
		seen[key] = struct{}{}
		value, err := parseValue(raw, dec, depth+1, nodes)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, pair{key: key, value: value})
	}
	end, err := dec.Token()
	if err != nil {
		return nil, refuse("invalid JSON")
	}
	if end != json.Delim('}') {
		return nil, refuse("expected the end of an object")
	}
	return pairs, nil
}

func parseArray(raw []byte, dec *json.Decoder, depth int, nodes *int) ([]any, error) {
	if depth >= maxDepth {
		return nil, refuse("JSON nesting exceeds the depth limit")
	}
	items := []any{}
	for dec.More() {
		item, err := parseValue(raw, dec, depth+1, nodes)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	end, err := dec.Token()
	if err != nil {
		return nil, refuse("invalid JSON")
	}
	if end != json.Delim(']') {
		return nil, refuse("expected the end of an array")
	}
	return items, nil
}

// parseFloatMantissaLimit is the mantissa length, in decimal digits, up to
// which strconv.ParseFloat is trusted. Go 1.26's ParseFloat misreads
// integer-form mantissas longer than 800 digits (every digit past 800
// divides the value by 10: an 801-digit "1" followed by 800 zeros with
// e-800 parses as 0.1 instead of 1), so longer mantissas take an exact
// math/big.Rat parse instead. Both spellings of the same value must
// canonicalise identically, whatever their length.
const parseFloatMantissaLimit = 800

// mantissaDigitCount counts the decimal digits of a JSON number's mantissa
// (integer and fraction digits, zeros included), stopping at the exponent
// marker.
func mantissaDigitCount(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == 'e' || c == 'E':
			return n
		case c >= '0' && c <= '9':
			n++
		}
	}
	return n
}

// isValidJSONNumber reports whether s conforms to the RFC 8259 section 6 number grammar.
func isValidJSONNumber(s string) bool {
	if len(s) == 0 {
		return false
	}
	i := 0
	if s[i] == '-' {
		i++
		if i >= len(s) {
			return false
		}
	}
	if s[i] == '0' {
		i++
	} else if s[i] >= '1' && s[i] <= '9' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		if i >= len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i >= len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	return i == len(s)
}

// parseFiniteDouble parses a strict JSON number spelling to its nearest float64,
// ties to even, in strictly O(len(s)) time without arbitrary-precision rationals.
// Mantissas up to parseFloatMantissaLimit digits go straight to strconv.ParseFloat.
// Longer mantissas are normalized to at most 768 significant digits plus one sticky
// digit (769 digits total, below Go's 800-digit ParseFloat truncation boundary);
// because every exact IEEE-754 binary64 midpoint has at most 768 significant decimal
// digits, this produces the exact round-to-nearest-even binary64 value.
func parseFiniteDouble(s string) (float64, error) {
	if !isValidJSONNumber(s) {
		return 0, strconv.ErrSyntax
	}
	if mantissaDigitCount(s) <= parseFloatMantissaLimit {
		return strconv.ParseFloat(s, 64)
	}
	neg := s[0] == '-'
	body := s
	if neg {
		body = s[1:]
	}
	mant, expText := body, ""
	if e := strings.IndexAny(body, "eE"); e >= 0 {
		mant, expText = body[:e], body[e+1:]
	}
	intDigits := len(mant)
	if dot := strings.IndexByte(mant, '.'); dot >= 0 {
		intDigits = dot
	}
	sign := 1.0
	if neg {
		sign = -1.0
	}

	const maxSigDigits = 768
	var sigBuf [maxSigDigits + 1]byte
	sigLen := 0
	sticky := false
	seenNonZero := false
	firstSigIdx := 0
	digitIdx := 0
	for i := 0; i < len(mant); i++ {
		c := mant[i]
		if c == '.' {
			continue
		}
		if !seenNonZero {
			if c == '0' {
				digitIdx++
				continue
			}
			seenNonZero = true
			firstSigIdx = digitIdx
		}
		if sigLen < maxSigDigits {
			sigBuf[sigLen] = c
			sigLen++
		} else if c != '0' {
			sticky = true
		}
		digitIdx++
	}
	if !seenNonZero {
		return math.Copysign(0, sign), nil
	}
	if !sticky {
		for sigLen > 1 && sigBuf[sigLen-1] == '0' {
			sigLen--
		}
	}

	var exp64 int64
	if expText != "" {
		parsedExp, err := strconv.ParseInt(expText, 10, 64)
		if err != nil {
			if !errors.Is(err, strconv.ErrRange) {
				return 0, err
			}
			if strings.HasPrefix(expText, "-") {
				return math.Copysign(0, sign), nil
			}
			return math.Copysign(math.Inf(1), sign), nil
		}
		exp64 = parsedExp
	}
	if exp64 > 10000 {
		return math.Copysign(math.Inf(1), sign), nil
	}
	if exp64 < -10000 {
		return math.Copysign(0, sign), nil
	}
	decExp := exp64 + int64(intDigits) - 1 - int64(firstSigIdx)
	if decExp < -350 {
		return math.Copysign(0, sign), nil
	}
	if decExp > 310 {
		return math.Copysign(math.Inf(1), sign), nil
	}
	if sticky {
		sigBuf[sigLen] = '1'
		sigLen++
	}

	var out [maxSigDigits + 32]byte
	n := 0
	if neg {
		out[n] = '-'
		n++
	}
	out[n] = sigBuf[0]
	n++
	if sigLen > 1 {
		out[n] = '.'
		n++
		n += copy(out[n:], sigBuf[1:sigLen])
	}
	out[n] = 'e'
	n++
	expBytes := strconv.AppendInt(out[n:n], decExp, 10)
	n += len(expBytes)
	return strconv.ParseFloat(string(out[:n]), 64)
}

func canonicalNumber(token string) (string, error) {
	if !isValidJSONNumber(token) {
		return "", refuse("malformed number")
	}
	value, err := parseFiniteDouble(token)
	if (err != nil && (!errors.Is(err, strconv.ErrRange) || math.IsInf(value, 0))) || math.IsNaN(value) || math.IsInf(value, 0) {
		return "", refuse("number is not a finite double")
	}
	magnitude := math.Abs(value)
	if magnitude < twoPow53 {
		return esNumber(value), nil
	}
	if magnitude < 1e21 {
		return "", refuse("number in the refused magnitude range")
	}
	if len(token) > maxLargeSpelling {
		return "", refuse("large number literal exceeds 64 characters")
	}
	spelled := esNumber(value)
	if !strings.ContainsAny(token, ".eE") {
		if token != spelled {
			return "", refuse("plain integer is not its canonical spelling")
		}
	} else if !sameDecimal(token, spelled) {
		return "", refuse("number does not mean its canonical spelling")
	}
	return spelled, nil
}

func sameDecimal(left, right string) bool {
	a, okA := new(big.Rat).SetString(left)
	b, okB := new(big.Rat).SetString(right)
	return okA && okB && a.Cmp(b) == 0
}

// esNumber is ECMAScript Number.toString for a finite double.
func esNumber(value float64) string {
	if value == 0 {
		return "0"
	}
	sign := ""
	if value < 0 {
		sign = "-"
		value = -value
	}
	scientific := strconv.FormatFloat(value, 'e', -1, 64)
	marker := strings.IndexByte(scientific, 'e')
	mantissa := scientific[:marker]
	exponent, _ := strconv.Atoi(scientific[marker+1:])
	digits := strings.TrimRight(strings.ReplaceAll(mantissa, ".", ""), "0")
	if digits == "" {
		return "0"
	}
	position := exponent + 1
	var buf strings.Builder
	buf.WriteString(sign)
	switch {
	case len(digits) <= position && position <= 21:
		buf.WriteString(digits)
		for i := 0; i < position-len(digits); i++ {
			buf.WriteByte('0')
		}
	case 0 < position && position <= 21:
		buf.WriteString(digits[:position])
		buf.WriteByte('.')
		buf.WriteString(digits[position:])
	case -6 < position && position <= 0:
		buf.WriteString("0.")
		for i := 0; i < -position; i++ {
			buf.WriteByte('0')
		}
		buf.WriteString(digits)
	default:
		buf.WriteByte(digits[0])
		if len(digits) > 1 {
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		power := position - 1
		buf.WriteByte('e')
		if power >= 0 {
			buf.WriteByte('+')
		}
		buf.WriteString(strconv.Itoa(power))
	}
	return buf.String()
}

func writeValue(buf *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case number:
		buf.WriteString(v.spelling)
	case string:
		writeString(buf, v)
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []pair:
		ordered := append([]pair(nil), v...)
		sortPairs(ordered)
		buf.WriteByte('{')
		for i, item := range ordered {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeString(buf, item.key)
			buf.WriteByte(':')
			if err := writeValue(buf, item.value); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return refuse(fmt.Sprintf("internal: unexpected %T", value))
	}
	return nil
}

func sortPairs(pairs []pair) {
	// Insertion sort keeps the implementation free of an extra import and the
	// inputs are policy documents, not large maps.
	for i := 1; i < len(pairs); i++ {
		item := pairs[i]
		j := i
		for j > 0 && lessUTF16(item.key, pairs[j-1].key) {
			pairs[j] = pairs[j-1]
			j--
		}
		pairs[j] = item
	}
}

func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func writeString(buf *bytes.Buffer, text string) {
	buf.WriteByte('"')
	for _, r := range text {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// loneSurrogateFirst reports whether the lone surrogate at loneAt is
// the first violation, given the parse error that stopped the decoder.
// A grammar error is ordered by its byte offset, re-derived with
// json.Unmarshal because a streaming Decoder's SyntaxError offset and
// InputOffset both name the start of the failed token. A profile
// refusal is ordered by how far the decoder had read when it fired.
func loneSurrogateFirst(loneAt int, err error, dec *json.Decoder, raw []byte) bool {
	if err.Error() == "invalid JSON" {
		var value any
		var grammar *json.SyntaxError
		if errors.As(json.Unmarshal(raw, &value), &grammar) {
			return int64(loneAt) < grammar.Offset
		}
		return loneAt < len(raw)
	}
	return int64(loneAt) <= dec.InputOffset()
}

// firstLoneSurrogate locates the first \u surrogate that is not one half
// of a pair, returning its byte offset and the refusal. An escaped
// backslash is not the start of a \u escape. A malformed \u is left for
// the JSON decoder.
func firstLoneSurrogate(data []byte) (int, error) {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(data) {
			return -1, nil
		}
		if data[i+1] != 'u' {
			i++
			continue
		}
		unit, ok := hex4(data, i+2)
		if !ok {
			return -1, nil
		}
		if unit >= 0xD800 && unit <= 0xDBFF {
			if i+11 < len(data) && data[i+6] == '\\' && data[i+7] == 'u' {
				if low, ok := hex4(data, i+8); ok && low >= 0xDC00 && low <= 0xDFFF {
					i += 11
					continue
				}
			}
			return i, refuse("high surrogate without its low pair")
		}
		if unit >= 0xDC00 && unit <= 0xDFFF {
			return i, refuse("low surrogate without its high pair")
		}
		i += 5
	}
	return -1, nil
}

func hex4(data []byte, at int) (rune, bool) {
	if at+4 > len(data) {
		return 0, false
	}
	var value rune
	for _, c := range data[at : at+4] {
		switch {
		case c >= '0' && c <= '9':
			value = value<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			value = value<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			value = value<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return value, true
}
