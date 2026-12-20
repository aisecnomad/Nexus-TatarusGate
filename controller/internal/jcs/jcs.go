// Package jcs implements strict RFC 8785 JSON Canonicalization Scheme (JCS),
// duplicate-key-rejecting bounded JSON parsing, and rfc8785-jcs-v2 tool
// definition pinning compatible with Nexus-Symbiote.
//
// Scope under ADR-0001: the Go control plane uses this package to verify and
// compare canonical bytes that the Rust trust services define and sign. It is a
// second implementation checked against the shared vectors, never the
// authority. It applies the agreed numeric range (see parseSafeNumber) and
// rejects lone surrogates.
package jcs

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Tiered payload size limits from the TatarusGate specification (Request lifecycle).
const (
	LimitMCPRequestBytes           = 1 << 20  // 1 MiB
	LimitMCPResponseBytes          = 4 << 20  // 4 MiB
	LimitA2ARequestBytes           = 2 << 20  // 2 MiB
	LimitA2AResponseBytes          = 4 << 20  // 4 MiB
	LimitLLMTextRequestBytes       = 16 << 20 // 16 MiB
	LimitLLMMultimodalRequestBytes = 32 << 20 // 32 MiB
	DefaultMaxDepth                = 64
	DefaultMaxNodes                = 200_000
	MaxNumberSpelling              = 4096

	ToolDefinitionHashScheme = "rfc8785-jcs-v2"
)

var (
	ErrPayloadTooLarge = errors.New("jcs: payload exceeds route size limit")
	ErrDepthExceeded   = errors.New("jcs: json nesting depth exceeded")
	ErrTooManyNodes    = errors.New("jcs: json node count exceeded")
	ErrDuplicateKey    = errors.New("jcs: duplicate object key rejected")
	ErrMalformedJSON   = errors.New("jcs: malformed json")
	ErrNonFiniteNumber = errors.New("jcs: non-finite float cannot be canonicalized")
	ErrUnknownField    = errors.New("jcs: unknown top-level field in tool descriptor")
	ErrUnsafeInteger   = errors.New("jcs: number outside the canonical wire profile")
	ErrLoneSurrogate   = errors.New("jcs: lone surrogate escape")
	ErrInvalidUTF8     = errors.New("jcs: string is not valid UTF-8")
	ErrByteOrderMark   = errors.New("jcs: input starts with a byte order mark")
	ErrTrailingData    = errors.New("jcs: trailing data after the JSON value")
)

// MaxSafeInteger is 2^53-1, the largest magnitude below which every integer is
// exactly representable as an IEEE-754 double (RFC 7493 section 2.2).
const MaxSafeInteger = 1<<53 - 1

// ParseOptions configures bounded, duplicate-key-rejecting JSON parsing.
type ParseOptions struct {
	MaxBytes int
	MaxDepth int
	MaxNodes int
}

// ParseStrict parses JSON bytes while enforcing byte-size limits BEFORE parsing,
// maximum nesting depth, maximum JSON node count (including object keys), strict UTF-8 validity,
// duplicate-key rejection at every nesting level, and zero trailing tokens.
func ParseStrict(data []byte, opts ParseOptions) (any, error) {
	return parseStrict(data, opts, false)
}

func parseStrict(data []byte, opts ParseOptions, resolveNumbers bool) (any, error) {
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = LimitMCPRequestBytes
	}
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	maxNodes := opts.MaxNodes
	if maxNodes <= 0 {
		maxNodes = DefaultMaxNodes
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, len(data), maxBytes)
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		// RFC 8259 section 8.1 forbids a byte order mark and parsers
		// differ on whether they skip one; refuse it by name, as the
		// Rust canonicaliser does.
		return nil, ErrByteOrderMark
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: invalid utf-8", ErrInvalidUTF8)
	}
	// encoding/json silently replaces a lone surrogate escape with U+FFFD, which
	// would make distinct strings share one canonical form, so lone surrogates
	// are refused. The scan only locates the first one: the refusal must not
	// outrank an earlier violation, because the profile reports the first rule
	// the input breaks (as the Rust canonicaliser does). A lone surrogate
	// before the point where parsing failed is therefore reported instead of
	// the parse error; one after it is not.
	loneAt, loneErr := firstLoneSurrogate(data)

	nodes := 0
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	val, err := parseValue(data, dec, 0, maxDepth, &nodes, maxNodes, resolveNumbers)
	if err != nil {
		if loneErr != nil && loneSurrogateFirst(loneAt, err, dec, data) {
			return nil, loneErr
		}
		return nil, err
	}
	if loneErr != nil && int64(loneAt) <= dec.InputOffset() {
		return nil, loneErr
	}
	// Reject any trailing tokens. A digit hard against the value's last
	// digit is a leading-zero number (01), which the grammar refuses as
	// syntax, not trailing data; encoding/json tokenises it as 0 then 1.
	valueEnd := dec.InputOffset()
	if tok, err := dec.Token(); err != io.EOF {
		if valueEnd > 0 && valueEnd < int64(len(data)) &&
			data[valueEnd-1] >= '0' && data[valueEnd-1] <= '9' &&
			data[valueEnd] >= '0' && data[valueEnd] <= '9' {
			return nil, fmt.Errorf("%w: leading zero in number", ErrMalformedJSON)
		}
		return nil, fmt.Errorf("%w: unexpected trailing token %v", ErrTrailingData, tok)
	}
	return val, nil
}

func parseValue(data []byte, dec *json.Decoder, depth, maxDepth int, nodes *int, maxNodes int, resolveNumbers bool) (any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%w: depth > %d", ErrDepthExceeded, maxDepth)
	}
	if err := countNode(nodes, maxNodes); err != nil {
		return nil, err
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedJSON, err)
	}
	return parseToken(data, dec, tok, depth, maxDepth, nodes, maxNodes, resolveNumbers)
}

func countNode(nodes *int, maxNodes int) error {
	// Check before incrementing so even a caller-supplied MaxNodes at the
	// largest int cannot wrap the counter and bypass the limit.
	if *nodes >= maxNodes {
		return fmt.Errorf("%w: > %d", ErrTooManyNodes, maxNodes)
	}
	*nodes++
	return nil
}

func parseToken(data []byte, dec *json.Decoder, tok json.Token, depth, maxDepth int, nodes *int, maxNodes int, resolveNumbers bool) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			if depth+1 > maxDepth {
				return nil, fmt.Errorf("%w: depth > %d", ErrDepthExceeded, maxDepth)
			}
			obj := make(map[string]any)
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("%w: %w", ErrMalformedJSON, err)
				}
				key, ok := ktok.(string)
				if !ok {
					return nil, fmt.Errorf("%w: expected string key", ErrMalformedJSON)
				}
				if err := countNode(nodes, maxNodes); err != nil {
					return nil, err
				}
				if key == "$serde_json::private::Number" {
					// The Rust canonicaliser refuses this member name so a
					// serde_json arbitrary_precision build cannot read a number
					// as an object; refuse it here too so the profile has one
					// verdict (difffuzz, 2026-12-17).
					return nil, fmt.Errorf("%w: reserved member name", ErrMalformedJSON)
				}
				if _, exists := obj[key]; exists {
					return nil, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
				}
				val, err := parseValue(data, dec, depth+1, maxDepth, nodes, maxNodes, resolveNumbers)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return nil, fmt.Errorf("%w: expected '}'", ErrMalformedJSON)
			}
			return obj, nil
		case '[':
			if depth+1 > maxDepth {
				return nil, fmt.Errorf("%w: depth > %d", ErrDepthExceeded, maxDepth)
			}
			arr := make([]any, 0)
			for dec.More() {
				val, err := parseValue(data, dec, depth+1, maxDepth, nodes, maxNodes, resolveNumbers)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return nil, fmt.Errorf("%w: expected ']'", ErrMalformedJSON)
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("%w: unexpected delimiter %q", ErrMalformedJSON, t)
		}
	case json.Number:
		if end := dec.InputOffset(); end < int64(len(data)) &&
			strings.ContainsRune("+-.eE0123456789", rune(data[end])) {
			// A number-continuation character hard against the token is
			// a grammar error, judged before the profile's number rules:
			// 1e17. and 9007199254740992-1 are syntax, not unsafe-number.
			return nil, fmt.Errorf("%w: malformed number", ErrMalformedJSON)
		}
		f, err := parseSafeNumber(string(t))
		if err != nil {
			return nil, err
		}
		if resolveNumbers {
			return f, nil
		}
		return t, nil
	case string, bool, nil:
		return t, nil
	default:
		return nil, fmt.Errorf("%w: unsupported token %T", ErrMalformedJSON, tok)
	}
}

// Canonicalize serializes an arbitrary Go value (or JSON-marshaled struct) into
// RFC 8785 JSON Canonicalization Scheme (JCS) bytes.
func Canonicalize(v any) ([]byte, error) {
	// If v is already a primitive/map/slice produced by ParseStrict, serialize directly;
	// otherwise validate UTF-8 across reflected Go types before marshaling so
	// encoding/json cannot silently replace invalid UTF-8 with U+FFFD.
	switch v.(type) {
	case nil, bool, string, json.Number, float64, float32, int, int64, int32, uint, uint64, uint32, []any, map[string]any:
		var buf bytes.Buffer
		if err := writeCanonical(&buf, v, 0, DefaultMaxDepth, make(map[containerKey]bool)); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	default:
		if err := validateReflectUTF8(v); err != nil {
			return nil, err
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		parsed, err := parseStrict(raw, ParseOptions{MaxBytes: LimitLLMMultimodalRequestBytes, MaxDepth: DefaultMaxDepth}, true)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := writeCanonical(&buf, parsed, 0, DefaultMaxDepth, make(map[containerKey]bool)); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
}

// CanonicalizeJSON parses raw JSON strictly (rejecting duplicate keys and limits)
// and emits RFC 8785 JCS canonical bytes.
func CanonicalizeJSON(raw []byte, opts ParseOptions) ([]byte, error) {
	v, err := parseStrict(raw, opts, true)
	if err != nil {
		return nil, err
	}
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v, 0, maxDepth, make(map[containerKey]bool)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// SHA256Digest returns "sha256:<lowercase-hex>" of data.
func SHA256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type containerKey struct {
	ptr    uintptr
	length int
	isMap  bool
}

func writeCanonical(buf *bytes.Buffer, v any, depth, maxDepth int, seen map[containerKey]bool) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: depth > %d", ErrDepthExceeded, maxDepth)
	}
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		if !utf8.ValidString(val) {
			return ErrInvalidUTF8
		}
		writeCanonicalString(buf, val)
	case json.Number:
		f, err := parseSafeNumber(string(val))
		if err != nil {
			return err
		}
		return writeCanonicalFloat(buf, f)
	case float64:
		return writeCanonicalFloat(buf, val)
	case float32:
		if math.IsNaN(float64(val)) || math.IsInf(float64(val), 0) {
			return ErrNonFiniteNumber
		}
		normalized, err := strconv.ParseFloat(strconv.FormatFloat(float64(val), 'e', -1, 32), 64)
		if err != nil {
			return err
		}
		return writeCanonicalFloat(buf, normalized)
	case int:
		return writeSafeInt(buf, int64(val))
	case int64:
		return writeSafeInt(buf, val)
	case int32:
		buf.WriteString(strconv.FormatInt(int64(val), 10))
	case uint:
		return writeSafeUint(buf, uint64(val))
	case uint64:
		return writeSafeUint(buf, val)
	case uint32:
		buf.WriteString(strconv.FormatUint(uint64(val), 10))
	case []any:
		if depth+1 > maxDepth {
			return fmt.Errorf("%w: depth > %d", ErrDepthExceeded, maxDepth)
		}
		if len(val) > 0 {
			if ptr := reflect.ValueOf(val).Pointer(); ptr != 0 {
				key := containerKey{ptr: ptr, length: len(val), isMap: false}
				if seen[key] {
					return fmt.Errorf("%w: cyclic slice", ErrDepthExceeded)
				}
				seen[key] = true
				defer delete(seen, key)
			}
		}
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem, depth+1, maxDepth, seen); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		if depth+1 > maxDepth {
			return fmt.Errorf("%w: depth > %d", ErrDepthExceeded, maxDepth)
		}
		if val != nil {
			if ptr := reflect.ValueOf(val).Pointer(); ptr != 0 {
				key := containerKey{ptr: ptr, length: len(val), isMap: true}
				if seen[key] {
					return fmt.Errorf("%w: cyclic map", ErrDepthExceeded)
				}
				seen[key] = true
				defer delete(seen, key)
			}
		}
		keys := make([]string, 0, len(val))
		for k := range val {
			if !utf8.ValidString(k) {
				return ErrInvalidUTF8
			}
			if k == "$serde_json::private::Number" {
				return fmt.Errorf("%w: reserved member name", ErrMalformedJSON)
			}
			keys = append(keys, k)
		}
		// RFC 8785 §3.2.3: sort property names by UTF-16 code units.
		sort.Slice(keys, func(i, j int) bool {
			return lessUTF16(keys[i], keys[j])
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k], depth+1, maxDepth, seen); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		if err := validateReflectUTF8(v); err != nil {
			return err
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("jcs: unsupported value type %T: %w", v, err)
		}
		remDepth := maxDepth - depth
		if remDepth <= 0 {
			return fmt.Errorf("%w: depth > %d", ErrDepthExceeded, maxDepth)
		}
		parsed, err := parseStrict(raw, ParseOptions{MaxBytes: LimitLLMMultimodalRequestBytes, MaxDepth: remDepth}, true)
		if err != nil {
			return err
		}
		return writeCanonical(buf, parsed, depth, maxDepth, seen)
	}
	return nil
}

var (
	jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
)

type visitKey struct {
	typ reflect.Type
	ptr uintptr
	len int
}

func validateReflectUTF8(v any) error {
	if v == nil {
		return nil
	}
	seen := make(map[visitKey]struct{})
	return validateReflectValue(reflect.ValueOf(v), seen)
}

func validateReflectValue(rv reflect.Value, seen map[visitKey]struct{}) error {
	for rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}
	if !rv.IsValid() {
		return nil
	}
	if rv.Kind() == reflect.Ptr && rv.IsNil() {
		return nil
	}
	if m, ok := asJSONMarshaler(rv); ok {
		b, err := m.MarshalJSON()
		if err == nil && !utf8.Valid(b) {
			return ErrInvalidUTF8
		}
		return nil
	}
	if tm, ok := asTextMarshaler(rv); ok {
		b, err := tm.MarshalText()
		if err == nil && !utf8.Valid(b) {
			return ErrInvalidUTF8
		}
		return nil
	}

	switch rv.Kind() {
	case reflect.String:
		if !utf8.ValidString(rv.String()) {
			return ErrInvalidUTF8
		}
		return nil
	case reflect.Ptr:
		key := visitKey{typ: rv.Type(), ptr: rv.Pointer()}
		if _, active := seen[key]; active {
			return nil
		}
		seen[key] = struct{}{}
		defer delete(seen, key)
		return validateReflectValue(rv.Elem(), seen)
	case reflect.Slice:
		if rv.IsNil() || rv.Len() == 0 {
			return nil
		}
		if elem := rv.Type().Elem(); elem.Kind() == reflect.Uint8 &&
			!elem.Implements(jsonMarshalerType) &&
			!elem.Implements(textMarshalerType) {
			return nil
		}
		key := visitKey{typ: rv.Type(), ptr: rv.Pointer(), len: rv.Len()}
		if _, active := seen[key]; active {
			return nil
		}
		seen[key] = struct{}{}
		defer delete(seen, key)
		for i := 0; i < rv.Len(); i++ {
			if err := validateReflectValue(rv.Index(i), seen); err != nil {
				return err
			}
		}
		return nil
	case reflect.Array:
		if elem := rv.Type().Elem(); elem.Kind() == reflect.Uint8 &&
			!elem.Implements(jsonMarshalerType) &&
			!elem.Implements(textMarshalerType) {
			return nil
		}
		for i := 0; i < rv.Len(); i++ {
			if err := validateReflectValue(rv.Index(i), seen); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		if rv.IsNil() {
			return nil
		}
		key := visitKey{typ: rv.Type(), ptr: rv.Pointer()}
		if _, active := seen[key]; active {
			return nil
		}
		seen[key] = struct{}{}
		defer delete(seen, key)
		iter := rv.MapRange()
		for iter.Next() {
			if err := validateReflectMapKey(iter.Key()); err != nil {
				return err
			}
			if err := validateReflectValue(iter.Value(), seen); err != nil {
				return err
			}
		}
		return nil
	case reflect.Struct:
		return validateStructFields(rv, seen)
	default:
		return nil
	}
}

func jsonTagName(tag string) string {
	name, _, _ := strings.Cut(tag, ",")
	return name
}

func validateStructFields(rv reflect.Value, seen map[visitKey]struct{}) error {
	t := rv.Type()
	for i := 0; i < rv.NumField(); i++ {
		sf := t.Field(i)
		if !sf.IsExported() && !(sf.Anonymous && isEmbeddedStruct(sf.Type)) {
			continue
		}
		if sf.Tag.Get("json") == "-" {
			continue
		}
		fv := rv.Field(i)
		if sf.Anonymous && jsonTagName(sf.Tag.Get("json")) == "" {
			handled, err := validateAnonymousEmbeddedField(sf, fv, seen)
			if err != nil {
				return err
			}
			if handled {
				continue
			}
		}
		if err := validateReflectValue(fv, seen); err != nil {
			return err
		}
	}
	return nil
}

func validateAnonymousEmbeddedField(sf reflect.StructField, fv reflect.Value, seen map[visitKey]struct{}) (bool, error) {
	ft := sf.Type
	if ft.Kind() == reflect.Ptr && ft.Name() == "" && ft.Elem().Kind() == reflect.Struct {
		if fv.IsNil() {
			return true, nil
		}
		key := visitKey{typ: fv.Type(), ptr: fv.Pointer()}
		if _, active := seen[key]; active {
			return true, nil
		}
		seen[key] = struct{}{}
		defer delete(seen, key)
		return true, validateStructFields(fv.Elem(), seen)
	}
	if ft.Kind() == reflect.Struct {
		return true, validateStructFields(fv, seen)
	}
	return false, nil
}

func validateReflectMapKey(rv reflect.Value) error {
	if !rv.IsValid() {
		return nil
	}
	if tm, ok := asTextMarshaler(rv); ok {
		b, err := tm.MarshalText()
		if err == nil && !utf8.Valid(b) {
			return ErrInvalidUTF8
		}
		return nil
	}
	if rv.Kind() == reflect.String && !utf8.ValidString(rv.String()) {
		return ErrInvalidUTF8
	}
	return nil
}

func asJSONMarshaler(rv reflect.Value) (json.Marshaler, bool) {
	if rv.CanInterface() && rv.Type().Implements(jsonMarshalerType) {
		m, ok := rv.Interface().(json.Marshaler)
		return m, ok
	}
	if rv.CanAddr() && rv.Addr().CanInterface() && rv.Addr().Type().Implements(jsonMarshalerType) {
		m, ok := rv.Addr().Interface().(json.Marshaler)
		return m, ok
	}
	return nil, false
}

func asTextMarshaler(rv reflect.Value) (encoding.TextMarshaler, bool) {
	if rv.CanInterface() && rv.Type().Implements(textMarshalerType) {
		m, ok := rv.Interface().(encoding.TextMarshaler)
		return m, ok
	}
	if rv.CanAddr() && rv.Addr().CanInterface() && rv.Addr().Type().Implements(textMarshalerType) {
		m, ok := rv.Addr().Interface().(encoding.TextMarshaler)
		return m, ok
	}
	return nil, false
}

func isEmbeddedStruct(t reflect.Type) bool {
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	return t.Kind() == reflect.Struct
}

func writeSafeInt(buf *bytes.Buffer, v int64) error {
	if v > MaxSafeInteger || v < -MaxSafeInteger {
		return fmt.Errorf("%w: %d", ErrUnsafeInteger, v)
	}
	buf.WriteString(strconv.FormatInt(v, 10))
	return nil
}

func writeSafeUint(buf *bytes.Buffer, v uint64) error {
	if v > MaxSafeInteger {
		return fmt.Errorf("%w: %d", ErrUnsafeInteger, v)
	}
	buf.WriteString(strconv.FormatUint(v, 10))
	return nil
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

// parseSafeNumber applies the V9 Range profile before a token loses its
// spelling. Number literals exceeding MaxNumberSpelling (4096 bytes) are
// refused. Values below 2^53 use binary64. The interval [2^53, 1e21)
// in absolute value is refused. Larger values must denote precisely the
// decimal value of the canonical spelling, with a 64-character limit.
func parseSafeNumber(s string) (float64, error) {
	if !isValidJSONNumber(s) {
		return 0, fmt.Errorf("%w: malformed number %q", ErrMalformedJSON, s)
	}
	if len(s) > MaxNumberSpelling {
		return 0, fmt.Errorf("%w: number literal exceeds %d bytes", ErrUnsafeInteger, MaxNumberSpelling)
	}
	f, err := parseFiniteDouble(s)
	if (err != nil && (!errors.Is(err, strconv.ErrRange) || math.IsInf(f, 0))) || math.IsNaN(f) || math.IsInf(f, 0) {
		// The grammar check above succeeded, so a failure here is magnitude,
		// not syntax: the number is not a finite double. That is the profile's
		// unsafe-number refusal, matching the oracles and the Rust canonicaliser.
		return 0, fmt.Errorf("%w: number is not a finite double %q", ErrUnsafeInteger, s)
	}
	if math.Abs(f) < 1<<53 {
		return f, nil
	}
	if !spellingIsFaithful(s, f) {
		return 0, fmt.Errorf("%w: %q", ErrUnsafeInteger, s)
	}
	return f, nil
}

// spellingIsFaithful checks the large-number range and spelling. The length
// bound keeps big.Rat work constant for hostile input.
func spellingIsFaithful(s string, f float64) bool {
	if len(s) > 64 {
		return false
	}
	var canon bytes.Buffer
	if writeCanonicalFloat(&canon, f) != nil {
		return false
	}
	c := canon.String()
	if !strings.ContainsAny(s, ".eE") && s != c {
		return false
	}
	written, ok1 := new(big.Rat).SetString(s)
	spelled, ok2 := new(big.Rat).SetString(c)
	return ok1 && ok2 && written.Cmp(spelled) == 0
}

// loneSurrogateFirst reports whether the lone surrogate at loneAt is
// the first violation, given the parse error that stopped the decoder.
// A grammar error is ordered by its byte offset, re-derived with
// json.Unmarshal because a streaming Decoder's SyntaxError offset and
// InputOffset both name the start of the failed token, which precedes
// a lone surrogate inside it. A profile refusal is ordered by how far
// the decoder had read when it fired.
func loneSurrogateFirst(loneAt int, err error, dec *json.Decoder, data []byte) bool {
	var syntax *json.SyntaxError
	if errors.As(err, &syntax) || errors.Is(err, io.ErrUnexpectedEOF) {
		var value any
		var grammar *json.SyntaxError
		if errors.As(json.Unmarshal(data, &value), &grammar) {
			return int64(loneAt) < grammar.Offset
		}
		// No grammar error in the whole input (the decoder stopped at
		// the end): a lone surrogate anywhere in it came first.
		return loneAt < len(data)
	}
	return int64(loneAt) <= dec.InputOffset()
}

// firstLoneSurrogate scans raw JSON text for the first \uD800-\uDBFF not
// immediately followed by a \uDC00-\uDFFF escape, or \uDC00-\uDFFF not
// immediately preceded by a high one, returning its byte offset and the
// refusal. Escaped backslashes are skipped, so the text \\ud800 (a
// backslash followed by "ud800") is not misread. Malformed \u escapes are
// left for the decoder to report.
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
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(data) {
				return -1, nil
			}
			if data[i+1] != 'u' {
				i++ // skip the escaped character, including \\ and \"
				continue
			}
			u, ok := hex4(data, i+2)
			if !ok {
				return -1, nil // the decoder rejects a malformed escape
			}
			switch {
			case u >= 0xD800 && u <= 0xDBFF:
				if i+11 < len(data) && data[i+6] == '\\' && data[i+7] == 'u' {
					if lo, ok := hex4(data, i+8); ok && lo >= 0xDC00 && lo <= 0xDFFF {
						i += 11 // consume the whole pair
						continue
					}
				}
				return i, fmt.Errorf("%w: high surrogate without a following low surrogate at byte %d", ErrLoneSurrogate, i)
			case u >= 0xDC00 && u <= 0xDFFF:
				return i, fmt.Errorf("%w: low surrogate without a preceding high surrogate at byte %d", ErrLoneSurrogate, i)
			}
			i += 5
		}
	}
	return -1, nil
}

func hex4(data []byte, at int) (rune, bool) {
	if at+4 > len(data) {
		return 0, false
	}
	var v rune
	for _, c := range data[at : at+4] {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

// lessUTF16 compares two UTF-8 strings by their UTF-16 code unit sequence per RFC 8785 §3.2.3.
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

// writeCanonicalString implements RFC 8785 §3.2.2.2 string escaping.
func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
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
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// writeCanonicalFloat applies the V9 range before RFC 8785 serialization.
func writeCanonicalFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return ErrNonFiniteNumber
	}
	if magnitude := math.Abs(f); magnitude >= 1<<53 && magnitude < 1e21 {
		return ErrUnsafeInteger
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}
	// Obtain shortest exact scientific representation from Go's Ryu/Grisu implementation.
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	eIdx := strings.IndexByte(sci, 'e')
	mantissa := sci[:eIdx]
	exp, err := strconv.Atoi(sci[eIdx+1:])
	if err != nil {
		return err
	}
	digits := strings.ReplaceAll(mantissa, ".", "")
	// Trim trailing zeros just in case.
	digits = strings.TrimRight(digits, "0")
	k := len(digits)
	n := exp + 1 // Number of digits before decimal point in fixed notation.

	if k <= n && n <= 21 {
		buf.WriteString(digits)
		for i := 0; i < n-k; i++ {
			buf.WriteByte('0')
		}
		return nil
	}
	if 0 < n && n <= 21 {
		buf.WriteString(digits[:n])
		buf.WriteByte('.')
		buf.WriteString(digits[n:])
		return nil
	}
	if -6 < n && n <= 0 {
		buf.WriteString("0.")
		for i := 0; i < -n; i++ {
			buf.WriteByte('0')
		}
		buf.WriteString(digits)
		return nil
	}
	// Exponential notation: d(.ddd)?e[+-]exp
	buf.WriteByte(digits[0])
	if k > 1 {
		buf.WriteByte('.')
		buf.WriteString(digits[1:])
	}
	buf.WriteByte('e')
	eVal := n - 1
	if eVal >= 0 {
		buf.WriteByte('+')
		buf.WriteString(strconv.Itoa(eVal))
	} else {
		buf.WriteString(strconv.Itoa(eVal))
	}
	return nil
}

// allowedToolDescriptorFields defines the exact closed set of top-level MCP tool
// descriptor fields permitted by the rfc8785-jcs-v2 pinning specification.
var allowedToolDescriptorFields = map[string]struct{}{
	"name":         {},
	"description":  {},
	"inputSchema":  {},
	"annotations":  {},
	"title":        {},
	"outputSchema": {},
	"_meta":        {},
}

// HashToolDefinition returns the pin of a descriptor that satisfies the live
// MCP profile. Registration and drift checks use this strict entry point.
func HashToolDefinition(descriptor map[string]any) (canonical []byte, digest string, err error) {
	return hashToolDefinition(descriptor, false)
}

// InventoryFingerprint returns the historical Nexus-Symbiote inventory
// fingerprint. A present null description has its own digest. Use
// HashToolDefinition when checking a descriptor for live admission.
func InventoryFingerprint(descriptor map[string]any) (canonical []byte, digest string, err error) {
	return hashToolDefinition(descriptor, true)
}

func hashToolDefinition(descriptor map[string]any, allowNullDescription bool) (canonical []byte, digest string, err error) {
	if descriptor == nil {
		return nil, "", fmt.Errorf("%w: nil tool descriptor", ErrMalformedJSON)
	}
	for k := range descriptor {
		if _, ok := allowedToolDescriptorFields[k]; !ok {
			return nil, "", fmt.Errorf("%w: %q", ErrUnknownField, k)
		}
	}
	name, ok := descriptor["name"].(string)
	if !ok || name == "" {
		return nil, "", fmt.Errorf("%w: tool descriptor missing non-empty name", ErrMalformedJSON)
	}
	norm := make(map[string]any, len(descriptor)+1)
	norm["name"] = name
	// Missing descriptions hash as an empty string in both profiles.
	norm["description"] = ""
	if desc, exists := descriptor["description"]; exists {
		_, isString := desc.(string)
		if !isString && !(allowNullDescription && desc == nil) {
			return nil, "", fmt.Errorf("%w: invalid description type", ErrMalformedJSON)
		}
		norm["description"] = desc
	}
	if value := descriptor["title"]; value != nil {
		title, ok := value.(string)
		if !ok {
			return nil, "", fmt.Errorf("%w: title must be a string", ErrMalformedJSON)
		}
		norm["title"] = title
	}
	// Absent and null annotations have the same pin as an empty object.
	norm["annotations"] = map[string]any{}
	for _, field := range []string{"annotations", "inputSchema", "outputSchema", "_meta"} {
		value := descriptor[field]
		if value == nil {
			continue
		}
		object, ok := value.(map[string]any)
		if !ok {
			return nil, "", fmt.Errorf("%w: %s must be an object", ErrMalformedJSON, field)
		}
		norm[field] = object
	}
	canonical, err = Canonicalize(norm)
	if err != nil {
		return nil, "", err
	}
	return canonical, SHA256Digest(canonical), nil
}
