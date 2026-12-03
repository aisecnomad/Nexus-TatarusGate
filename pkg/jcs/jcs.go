// Package jcs implements strict RFC 8785 JSON Canonicalization Scheme (JCS),
// duplicate-key-rejecting bounded JSON parsing, rfc8785-jcs-v2 tool definition
// pinning compatible with Nexus-Symbiote, fixed-precision decimal/currency
// canonicalization, and JSON Schema Draft 2020-12 argument validation.
package jcs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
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

	ToolDefinitionHashScheme = "rfc8785-jcs-v2"
)

var (
	ErrPayloadTooLarge = errors.New("jcs: payload exceeds route size limit")
	ErrDepthExceeded   = errors.New("jcs: json nesting depth exceeded")
	ErrDuplicateKey    = errors.New("jcs: duplicate object key rejected")
	ErrMalformedJSON   = errors.New("jcs: malformed json")
	ErrNonFiniteNumber = errors.New("jcs: non-finite float cannot be canonicalized")
	ErrUnknownField    = errors.New("jcs: unknown top-level field in tool descriptor")
	ErrInvalidDecimal  = errors.New("jcs: invalid decimal value")
	ErrInvalidCurrency = errors.New("jcs: invalid or missing ISO 4217 currency code")
)

// ParseOptions configures bounded, duplicate-key-rejecting JSON parsing.
type ParseOptions struct {
	MaxBytes int
	MaxDepth int
}

// ParseStrict parses JSON bytes while enforcing byte-size limits BEFORE parsing,
// maximum nesting depth, strict UTF-8 validity, duplicate-key rejection at every
// nesting level, and zero trailing tokens.
func ParseStrict(data []byte, opts ParseOptions) (any, error) {
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = LimitMCPRequestBytes
	}
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, len(data), maxBytes)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: invalid utf-8", ErrMalformedJSON)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	val, err := parseValue(dec, 0, maxDepth)
	if err != nil {
		return nil, err
	}
	// Reject any trailing tokens.
	if tok, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: unexpected trailing token %v", ErrMalformedJSON, tok)
	}
	return val, nil
}

func parseValue(dec *json.Decoder, depth, maxDepth int) (any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%w: depth > %d", ErrDepthExceeded, maxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedJSON, err)
	}
	return parseToken(dec, tok, depth, maxDepth)
}

func parseToken(dec *json.Decoder, tok json.Token, depth, maxDepth int) (any, error) {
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
					return nil, fmt.Errorf("%w: %v", ErrMalformedJSON, err)
				}
				key, ok := ktok.(string)
				if !ok {
					return nil, fmt.Errorf("%w: expected string key", ErrMalformedJSON)
				}
				if _, exists := obj[key]; exists {
					return nil, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
				}
				val, err := parseValue(dec, depth+1, maxDepth)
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
				val, err := parseValue(dec, depth+1, maxDepth)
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
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("%w: invalid number %q", ErrMalformedJSON, string(t))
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
	// otherwise marshal to JSON first so structs respect their json tags.
	switch v.(type) {
	case nil, bool, string, json.Number, float64, float32, int, int64, int32, uint, uint64, uint32, []any, map[string]any:
		var buf bytes.Buffer
		if err := writeCanonical(&buf, v); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		parsed, err := ParseStrict(raw, ParseOptions{MaxBytes: LimitLLMMultimodalRequestBytes, MaxDepth: DefaultMaxDepth})
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := writeCanonical(&buf, parsed); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
}

// CanonicalizeJSON parses raw JSON strictly (rejecting duplicate keys and limits)
// and emits RFC 8785 JCS canonical bytes.
func CanonicalizeJSON(raw []byte, opts ParseOptions) ([]byte, error) {
	v, err := ParseStrict(raw, opts)
	if err != nil {
		return nil, err
	}
	return Canonicalize(v)
}

// SHA256Digest returns "sha256:<lowercase-hex>" of data.
func SHA256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func writeCanonical(buf *bytes.Buffer, v any) error {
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
		writeCanonicalString(buf, val)
	case json.Number:
		f, err := strconv.ParseFloat(string(val), 64)
		if err != nil {
			return err
		}
		return writeCanonicalFloat(buf, f)
	case float64:
		return writeCanonicalFloat(buf, val)
	case float32:
		return writeCanonicalFloat(buf, float64(val))
	case int:
		buf.WriteString(strconv.FormatInt(int64(val), 10))
	case int64:
		buf.WriteString(strconv.FormatInt(val, 10))
	case int32:
		buf.WriteString(strconv.FormatInt(int64(val), 10))
	case uint:
		buf.WriteString(strconv.FormatUint(uint64(val), 10))
	case uint64:
		buf.WriteString(strconv.FormatUint(val, 10))
	case uint32:
		buf.WriteString(strconv.FormatUint(uint64(val), 10))
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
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
			if err := writeCanonical(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("jcs: unsupported value type %T: %w", v, err)
		}
		parsed, err := ParseStrict(raw, ParseOptions{MaxBytes: LimitLLMMultimodalRequestBytes, MaxDepth: DefaultMaxDepth})
		if err != nil {
			return err
		}
		return writeCanonical(buf, parsed)
	}
	return nil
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

// writeCanonicalFloat implements ECMAScript Number::toString (ES2015 §7.1.12.1) / RFC 8785 §3.2.2.3.
func writeCanonicalFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return ErrNonFiniteNumber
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

// HashToolDefinition computes the canonical JSON and sha256 digest of an MCP tool
// descriptor under profile rfc8785-jcs-v2 (byte-for-byte compatible with Nexus-Symbiote).
// Any unknown top-level field is rejected (never hashed around).
func HashToolDefinition(descriptor map[string]any) (canonical []byte, digest string, err error) {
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
	if desc, exists := descriptor["description"]; exists && desc != nil {
		norm["description"] = desc
	} else {
		norm["description"] = ""
	}
	// Omitted or nil annotations are normalized to an empty object {}.
	if ann, exists := descriptor["annotations"]; exists && ann != nil {
		norm["annotations"] = ann
	} else {
		norm["annotations"] = map[string]any{}
	}
	for _, opt := range []string{"inputSchema", "title", "outputSchema", "_meta"} {
		if val, exists := descriptor[opt]; exists && val != nil {
			norm[opt] = val
		}
	}
	canonical, err = Canonicalize(norm)
	if err != nil {
		return nil, "", err
	}
	return canonical, SHA256Digest(canonical), nil
}

// Decimal represents a Cedar-compatible fixed-point decimal with 4 fractional digits
// (scaled by 10,000), preventing floating-point rounding drift in financial policy rules.
type Decimal int64

const DecimalScale = 10000

// ParseDecimal parses an integer, decimal string, or json.Number into a 4-place Decimal.
// Rejects values with more than 4 fractional places, NaN/Inf, or non-numeric input.
func ParseDecimal(v any) (Decimal, error) {
	var raw string
	switch x := v.(type) {
	case Decimal:
		return x, nil
	case int:
		return Decimal(int64(x) * DecimalScale), nil
	case int64:
		return Decimal(x * DecimalScale), nil
	case json.Number:
		raw = string(x)
	case string:
		raw = strings.TrimSpace(x)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, ErrInvalidDecimal
		}
		raw = strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return 0, fmt.Errorf("%w: unsupported type %T", ErrInvalidDecimal, v)
	}
	if raw == "" {
		return 0, ErrInvalidDecimal
	}
	neg := false
	if strings.HasPrefix(raw, "-") {
		neg = true
		raw = raw[1:]
	} else if strings.HasPrefix(raw, "+") {
		raw = raw[1:]
	}
	parts := strings.Split(raw, ".")
	if len(parts) > 2 {
		return 0, fmt.Errorf("%w: %q", ErrInvalidDecimal, raw)
	}
	wholeStr := parts[0]
	if wholeStr == "" {
		return 0, fmt.Errorf("%w: %q", ErrInvalidDecimal, raw)
	}
	whole, err := strconv.ParseInt(wholeStr, 10, 64)
	if err != nil || whole < 0 {
		return 0, fmt.Errorf("%w: %q", ErrInvalidDecimal, raw)
	}
	var frac int64
	if len(parts) == 2 {
		fstr := parts[1]
		if len(fstr) == 0 || len(fstr) > 4 {
			return 0, fmt.Errorf("%w: fractional precision must be 1..4 digits (%q)", ErrInvalidDecimal, raw)
		}
		for len(fstr) < 4 {
			fstr += "0"
		}
		frac, err = strconv.ParseInt(fstr, 10, 64)
		if err != nil || frac < 0 {
			return 0, fmt.Errorf("%w: %q", ErrInvalidDecimal, raw)
		}
	}
	if whole > (math.MaxInt64-frac)/DecimalScale {
		return 0, fmt.Errorf("%w: overflow", ErrInvalidDecimal)
	}
	scaled := whole*DecimalScale + frac
	if neg {
		scaled = -scaled
	}
	return Decimal(scaled), nil
}

func (d Decimal) String() string {
	v := int64(d)
	sign := ""
	if v < 0 {
		sign = "-"
		v = -v
	}
	return fmt.Sprintf("%s%d.%04d", sign, v/DecimalScale, v%DecimalScale)
}

// iso4217Codes contains active ISO 4217 currency codes for strict monetary validation.
var iso4217Codes = map[string]struct{}{
	"USD": {}, "EUR": {}, "GBP": {}, "JPY": {}, "CHF": {}, "CAD": {}, "AUD": {},
	"NZD": {}, "CNY": {}, "HKD": {}, "SGD": {}, "SEK": {}, "NOK": {}, "DKK": {},
	"INR": {}, "BRL": {}, "MXN": {}, "KRW": {}, "ZAR": {}, "PLN": {}, "AED": {},
	"SAR": {}, "ILS": {}, "TRY": {}, "THB": {}, "IDR": {}, "MYR": {}, "PHP": {},
	"TWD": {}, "CZK": {}, "HUF": {}, "CLP": {}, "COP": {}, "PEN": {},
}

// ValidateISO4217 checks that code is a recognized uppercase 3-letter ISO 4217 currency code.
func ValidateISO4217(code string) error {
	if _, ok := iso4217Codes[code]; !ok {
		return fmt.Errorf("%w: %q", ErrInvalidCurrency, code)
	}
	return nil
}

// ValidateSchema validates a parsed JSON value against a JSON Schema Draft 2020-12 object.
func ValidateSchema(schema map[string]any, value any) error {
	if schema == nil {
		return nil
	}
	return validateNode(schema, value, "$")
}

func validateNode(schema map[string]any, value any, path string) error {
	if constVal, ok := schema["const"]; ok {
		c1, _ := Canonicalize(constVal)
		c2, _ := Canonicalize(value)
		if !bytes.Equal(c1, c2) {
			return fmt.Errorf("schema violation at %s: value does not match const", path)
		}
	}
	if enumRaw, ok := schema["enum"].([]any); ok {
		matched := false
		c2, _ := Canonicalize(value)
		for _, cand := range enumRaw {
			c1, _ := Canonicalize(cand)
			if bytes.Equal(c1, c2) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("schema violation at %s: value not in enum", path)
		}
	}
	if allOf, ok := schema["allOf"].([]any); ok {
		for _, sub := range allOf {
			if subMap, ok := sub.(map[string]any); ok {
				if err := validateNode(subMap, value, path); err != nil {
					return err
				}
			}
		}
	}
	if anyOf, ok := schema["anyOf"].([]any); ok {
		matched := false
		for _, sub := range anyOf {
			if subMap, ok := sub.(map[string]any); ok {
				if validateNode(subMap, value, path) == nil {
					matched = true
					break
				}
			}
		}
		if !matched {
			return fmt.Errorf("schema violation at %s: failed anyOf", path)
		}
	}
	if oneOf, ok := schema["oneOf"].([]any); ok {
		matches := 0
		for _, sub := range oneOf {
			if subMap, ok := sub.(map[string]any); ok {
				if validateNode(subMap, value, path) == nil {
					matches++
				}
			}
		}
		if matches != 1 {
			return fmt.Errorf("schema violation at %s: matched %d of oneOf (want 1)", path, matches)
		}
	}

	if expectedType, ok := schema["type"].(string); ok {
		if !matchesType(expectedType, value) {
			return fmt.Errorf("schema violation at %s: expected type %s", path, expectedType)
		}
	}

	switch v := value.(type) {
	case string:
		runeLen := utf8.RuneCountInString(v)
		if minL, ok := toInt(schema["minLength"]); ok && runeLen < minL {
			return fmt.Errorf("schema violation at %s: length %d < minLength %d", path, runeLen, minL)
		}
		if maxL, ok := toInt(schema["maxLength"]); ok && runeLen > maxL {
			return fmt.Errorf("schema violation at %s: length %d > maxLength %d", path, runeLen, maxL)
		}
		if pat, ok := schema["pattern"].(string); ok {
			re, err := regexp.Compile(pat)
			if err != nil {
				return fmt.Errorf("schema violation at %s: invalid regex %q", path, pat)
			}
			if !re.MatchString(v) {
				return fmt.Errorf("schema violation at %s: string does not match pattern", path)
			}
		}
	case json.Number, float64, int, int64:
		num, ok := toFloat(v)
		if !ok {
			return fmt.Errorf("schema violation at %s: invalid number", path)
		}
		if minV, ok := toFloat(schema["minimum"]); ok && num < minV {
			return fmt.Errorf("schema violation at %s: %v < minimum %v", path, num, minV)
		}
		if maxV, ok := toFloat(schema["maximum"]); ok && num > maxV {
			return fmt.Errorf("schema violation at %s: %v > maximum %v", path, num, maxV)
		}
		if exMin, ok := toFloat(schema["exclusiveMinimum"]); ok && num <= exMin {
			return fmt.Errorf("schema violation at %s: %v <= exclusiveMinimum %v", path, num, exMin)
		}
		if exMax, ok := toFloat(schema["exclusiveMaximum"]); ok && num >= exMax {
			return fmt.Errorf("schema violation at %s: %v >= exclusiveMaximum %v", path, num, exMax)
		}
	case map[string]any:
		if reqRaw, ok := schema["required"].([]any); ok {
			for _, r := range reqRaw {
				if rName, ok := r.(string); ok {
					if _, exists := v[rName]; !exists {
						return fmt.Errorf("schema violation at %s: missing required property %q", path, rName)
					}
				}
			}
		}
		props, _ := schema["properties"].(map[string]any)
		addProps, hasAddProps := schema["additionalProperties"]
		for k, propVal := range v {
			if props != nil {
				if propSchema, ok := props[k].(map[string]any); ok {
					if err := validateNode(propSchema, propVal, path+"."+k); err != nil {
						return err
					}
					continue
				}
			}
			if hasAddProps {
				if allowBool, ok := addProps.(bool); ok && !allowBool {
					return fmt.Errorf("schema violation at %s: additional property %q forbidden", path, k)
				}
				if addSchema, ok := addProps.(map[string]any); ok {
					if err := validateNode(addSchema, propVal, path+"."+k); err != nil {
						return err
					}
				}
			}
		}
	case []any:
		if minI, ok := toInt(schema["minItems"]); ok && len(v) < minI {
			return fmt.Errorf("schema violation at %s: %d items < minItems %d", path, len(v), minI)
		}
		if maxI, ok := toInt(schema["maxItems"]); ok && len(v) > maxI {
			return fmt.Errorf("schema violation at %s: %d items > maxItems %d", path, len(v), maxI)
		}
		if itemSchema, ok := schema["items"].(map[string]any); ok {
			for i, elem := range v {
				if err := validateNode(itemSchema, elem, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func matchesType(expected string, value any) bool {
	switch expected {
	case "null":
		return value == nil
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "number":
		_, ok := toFloat(value)
		return ok
	case "integer":
		f, ok := toFloat(value)
		return ok && math.Trunc(f) == f
	default:
		return false
	}
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := strconv.ParseFloat(string(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func toInt(v any) (int, bool) {
	f, ok := toFloat(v)
	if !ok || math.Trunc(f) != f {
		return 0, false
	}
	return int(f), true
}
