package reconcile

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	strictEnvelopeMaxDepth  = 8
	strictEnvelopeMaxNodes  = 1024
	strictPayloadMaxDepth   = 64
	strictPayloadMaxNodes   = 1_000_000
	strictMaxSafeInteger    = (1 << 53) - 1
	strictMaxNumberSpelling = 4096
)

type strictJSONNumber string

type strictJSONParser struct {
	data     []byte
	pos      int
	maxDepth int
	nodes    int
	maxNodes int
}

func parseStrictDSSEEnvelope(raw []byte) (registryDSSEEnvelope, error) {
	val, err := parseStrictJSON(raw, maxRegistryEnvelopeBytes, strictEnvelopeMaxDepth, strictEnvelopeMaxNodes)
	if err != nil {
		return registryDSSEEnvelope{}, fmt.Errorf("%w: %v", ErrInvalidSnapshotSignature, err)
	}
	obj, ok := val.(map[string]any)
	if !ok || len(obj) != 3 {
		return registryDSSEEnvelope{}, fmt.Errorf("%w: envelope must be a JSON object with exact keys payloadType, payload, signatures", ErrInvalidSnapshotSignature)
	}
	ptRaw, ok := obj["payloadType"]
	if !ok {
		return registryDSSEEnvelope{}, fmt.Errorf("%w: missing payloadType", ErrInvalidSnapshotSignature)
	}
	pt, ok := ptRaw.(string)
	if !ok || pt == "" || len(pt) > 256 {
		return registryDSSEEnvelope{}, fmt.Errorf("%w: invalid payloadType", ErrInvalidSnapshotSignature)
	}
	payloadRaw, ok := obj["payload"]
	if !ok {
		return registryDSSEEnvelope{}, fmt.Errorf("%w: missing payload", ErrInvalidSnapshotSignature)
	}
	payload, ok := payloadRaw.(string)
	if !ok || payload == "" || strings.ContainsAny(payload, "\r\n") {
		return registryDSSEEnvelope{}, fmt.Errorf("%w: invalid payload string", ErrInvalidSnapshotSignature)
	}
	sigsRaw, ok := obj["signatures"]
	if !ok {
		return registryDSSEEnvelope{}, fmt.Errorf("%w: missing signatures", ErrInvalidSnapshotSignature)
	}
	sigsList, ok := sigsRaw.([]any)
	if !ok || len(sigsList) == 0 || len(sigsList) > maxRegistrySignatures {
		return registryDSSEEnvelope{}, fmt.Errorf("%w: invalid signatures array", ErrInvalidSnapshotSignature)
	}
	sigs := make([]registryDSSESignature, 0, len(sigsList))
	for _, item := range sigsList {
		sigObj, ok := item.(map[string]any)
		if !ok || len(sigObj) != 2 {
			return registryDSSEEnvelope{}, fmt.Errorf("%w: signature entry must have exact keys keyid and sig", ErrInvalidSnapshotSignature)
		}
		keyIDRaw, ok := sigObj["keyid"]
		if !ok {
			return registryDSSEEnvelope{}, fmt.Errorf("%w: signature missing keyid", ErrInvalidSnapshotSignature)
		}
		keyID, ok := keyIDRaw.(string)
		if !ok || keyID == "" {
			return registryDSSEEnvelope{}, fmt.Errorf("%w: signature keyid must be a non-empty string", ErrInvalidSnapshotSignature)
		}
		sigStrRaw, ok := sigObj["sig"]
		if !ok {
			return registryDSSEEnvelope{}, fmt.Errorf("%w: signature missing sig", ErrInvalidSnapshotSignature)
		}
		sigStr, ok := sigStrRaw.(string)
		if !ok || sigStr == "" || strings.ContainsAny(sigStr, "\r\n") {
			return registryDSSEEnvelope{}, fmt.Errorf("%w: signature sig must be a non-empty strict base64 string", ErrInvalidSnapshotSignature)
		}
		sigs = append(sigs, registryDSSESignature{KeyID: keyID, Sig: sigStr})
	}
	return registryDSSEEnvelope{
		PayloadType: pt,
		Payload:     payload,
		Signatures:  sigs,
	}, nil
}

func parseStrictUint64(v any, allowZero bool) (uint64, bool) {
	num, ok := v.(strictJSONNumber)
	if !ok {
		return 0, false
	}
	lexeme := string(num)
	if lexeme == "" || strings.ContainsAny(lexeme, "-.eE") {
		return 0, false
	}
	parsed, err := strconv.ParseUint(lexeme, 10, 64)
	if err != nil || parsed > strictMaxSafeInteger {
		return 0, false
	}
	if !allowZero && parsed == 0 {
		return 0, false
	}
	return parsed, true
}

func parseStrictObjectArray(v any, field string) ([]map[string]any, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: %s must be an array", ErrInvalidSnapshotSignature, field)
	}
	out := make([]map[string]any, 0, len(arr))
	for _, elem := range arr {
		entry, ok := elem.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: %s entry must be an object", ErrInvalidSnapshotSignature, field)
		}
		out = append(out, entry)
	}
	return out, nil
}

func extractNamedBackends(entries []map[string]any, field string, records map[string]backendRecord, backends *[]string, namespaces map[string]string) error {
	for _, entry := range entries {
		nameRaw, ok := entry["name"]
		if !ok {
			return fmt.Errorf("%w: %s entry missing name", ErrInvalidSnapshotSignature, field)
		}
		name, ok := nameRaw.(string)
		if !ok || !isSafeLabel(name) {
			return fmt.Errorf("%w: %s entry has invalid name", ErrInvalidSnapshotSignature, field)
		}
		nsRaw, ok := entry["namespace"]
		if !ok {
			return fmt.Errorf("%w: %s entry %q missing namespace", ErrInvalidSnapshotSignature, field, name)
		}
		ns, ok := nsRaw.(string)
		if !ok || !isSafeLabel(ns) {
			return fmt.Errorf("%w: %s entry %q has invalid namespace", ErrInvalidSnapshotSignature, field, name)
		}
		if _, present := records[name]; present {
			return fmt.Errorf("%w: duplicate backend name %q in %s", ErrInvalidSnapshotSignature, name, field)
		}
		records[name] = backendRecord{kind: field, fields: entry}
		*backends = append(*backends, name)
		namespaces[name] = ns
	}
	return nil
}

// parseStrictRegistryPayload validates the canonical Rust RegistryFile v1 schema
// (`crates/tatarus-registry/src/file.rs`) under deny_unknown_fields.
func parseStrictRegistryPayload(raw []byte) (signedRegistryPayload, error) {
	val, err := parseStrictJSON(raw, maxRegistryPayloadBytes, strictPayloadMaxDepth, strictPayloadMaxNodes)
	if err != nil {
		return signedRegistryPayload{}, fmt.Errorf("%w: %v", ErrInvalidSnapshotSignature, err)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return signedRegistryPayload{}, fmt.Errorf("%w: signed payload must be a JSON object", ErrInvalidSnapshotSignature)
	}

	requiredKeys := []string{
		"schema",
		"version",
		"trust_domain",
		"generated_at",
		"agents",
		"edges",
		"backends",
		"routes",
		"approvers",
		"groups",
		"rotas",
	}
	for _, req := range requiredKeys {
		if _, ok := obj[req]; !ok {
			return signedRegistryPayload{}, fmt.Errorf("%w: signed registry payload missing required field %q", ErrInvalidSnapshotSignature, req)
		}
	}

	var out signedRegistryPayload
	var backendEntries []map[string]any
	var remoteEntries []map[string]any
	var routeEntries []map[string]any

	for k, v := range obj {
		switch k {
		case "schema":
			s, ok := v.(string)
			if !ok || s != RegistryFileSchema {
				return signedRegistryPayload{}, fmt.Errorf("%w: unexpected registry schema %q", ErrInvalidSnapshotSignature, s)
			}
			out.Schema = s
		case "version":
			parsedVer, ok := parseStrictUint64(v, false)
			if !ok {
				return signedRegistryPayload{}, fmt.Errorf("%w: version must be a positive unsigned integer", ErrInvalidSnapshotSignature)
			}
			out.Version = parsedVer
		case "trust_domain":
			s, ok := v.(string)
			if !ok || s == "" {
				return signedRegistryPayload{}, fmt.Errorf("%w: trust_domain must be a non-empty string", ErrInvalidSnapshotSignature)
			}
			out.TrustDomain = s
		case "generated_at":
			parsedTS, ok := parseStrictUint64(v, true)
			if !ok {
				return signedRegistryPayload{}, fmt.Errorf("%w: generated_at must be an unsigned integer", ErrInvalidSnapshotSignature)
			}
			out.GeneratedAt = parsedTS
		case "routes":
			routeEntries, err = parseStrictObjectArray(v, k)
			if err != nil {
				return signedRegistryPayload{}, err
			}
		case "agents", "edges", "approvers", "groups", "rotas":
			if _, err := parseStrictObjectArray(v, k); err != nil {
				return signedRegistryPayload{}, err
			}
		case "backends":
			entries, err := parseStrictObjectArray(v, "backends")
			if err != nil {
				return signedRegistryPayload{}, err
			}
			backendEntries = entries
		case "remote_saas_mcp":
			entries, err := parseStrictObjectArray(v, "remote_saas_mcp")
			if err != nil {
				return signedRegistryPayload{}, err
			}
			remoteEntries = entries
		default:
			return signedRegistryPayload{}, fmt.Errorf("%w: unknown field %q in signed registry payload", ErrInvalidSnapshotSignature, k)
		}
	}

	totalBackends := len(backendEntries) + len(remoteEntries)
	records := make(map[string]backendRecord, totalBackends)
	backends := make([]string, 0, totalBackends)
	namespaces := make(map[string]string, totalBackends)
	if err := extractNamedBackends(backendEntries, "backends", records, &backends, namespaces); err != nil {
		return signedRegistryPayload{}, err
	}
	if err := extractNamedBackends(remoteEntries, "remote_saas_mcp", records, &backends, namespaces); err != nil {
		return signedRegistryPayload{}, err
	}
	// Match RegistryFile route ownership before attributing a signed change.
	routes := make(map[string]map[string]any, len(routeEntries))
	for _, route := range routeEntries {
		id, _ := route["id"].(string)
		backend, _ := route["backend"].(string)
		ns, _ := route["namespace"].(string)
		if !isSafeLabel(id) || routes[id] != nil || ns == "" || namespaces[backend] != ns {
			return signedRegistryPayload{}, fmt.Errorf("%w: invalid signed route binding", ErrInvalidSnapshotSignature)
		}
		routes[id] = route
	}
	// Preserve every authenticated field for change detection. A backend
	// changing kind or pins is a promotion even with the same name and owner.
	// Ignore only bundle bookkeeping when comparing the shared configuration.
	for _, key := range []string{"version", "generated_at", "backends", "remote_saas_mcp", "routes"} {
		delete(obj, key)
	}
	out.material = registryMaterial{records: records, routes: routes, shared: obj}
	out.Backends = backends
	out.BackendNamespaces = namespaces
	return out, nil
}

func isCanonicalSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			return false
		}
	}
	return true
}

func parseStrictJSON(raw []byte, maxBytes, maxDepth, maxNodes int) (any, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty json")
	}
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("json size %d exceeds limit %d", len(raw), maxBytes)
	}
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, errors.New("utf-8 bom forbidden in json")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("invalid utf-8 in json")
	}
	p := strictJSONParser{
		data:     raw,
		maxDepth: maxDepth,
		maxNodes: maxNodes,
	}
	p.skipWS()
	val, err := p.readValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, errors.New("unexpected trailing tokens after json value")
	}
	return val, nil
}

func (p *strictJSONParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *strictJSONParser) readValue(depth int) (any, error) {
	if depth > p.maxDepth {
		return nil, fmt.Errorf("json nesting depth > %d", p.maxDepth)
	}
	p.nodes++
	if p.nodes > p.maxNodes {
		return nil, errors.New("json node limit exceeded")
	}
	p.skipWS()
	if p.pos >= len(p.data) {
		return nil, errors.New("unexpected end of json")
	}
	switch p.data[p.pos] {
	case '{':
		return p.readObject(depth)
	case '[':
		return p.readArray(depth)
	case '"':
		return p.readString()
	case 't':
		if bytes.HasPrefix(p.data[p.pos:], []byte("true")) {
			p.pos += 4
			return true, nil
		}
		return nil, errors.New("malformed boolean literal")
	case 'f':
		if bytes.HasPrefix(p.data[p.pos:], []byte("false")) {
			p.pos += 5
			return false, nil
		}
		return nil, errors.New("malformed boolean literal")
	case 'n':
		if bytes.HasPrefix(p.data[p.pos:], []byte("null")) {
			p.pos += 4
			return nil, nil
		}
		return nil, errors.New("malformed null literal")
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return p.readNumber()
	default:
		return nil, fmt.Errorf("unexpected json byte 0x%02x", p.data[p.pos])
	}
}

func (p *strictJSONParser) readObject(depth int) (map[string]any, error) {
	if depth+1 > p.maxDepth {
		return nil, fmt.Errorf("json nesting depth > %d", p.maxDepth)
	}
	p.pos++ // consume '{'
	p.skipWS()
	obj := make(map[string]any)
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return obj, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, errors.New("expected string key in object")
		}
		key, err := p.readString()
		if err != nil {
			return nil, err
		}
		p.nodes++
		if p.nodes > p.maxNodes {
			return nil, errors.New("json node limit exceeded")
		}
		if key == "$serde_json::private::Number" {
			return nil, errors.New("reserved member name in json object")
		}
		if _, exists := obj[key]; exists {
			return nil, fmt.Errorf("duplicate object key %q", key)
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, errors.New("expected ':' after object key")
		}
		p.pos++
		val, err := p.readValue(depth + 1)
		if err != nil {
			return nil, err
		}
		obj[key] = val
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, errors.New("unterminated json object")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return obj, nil
		default:
			return nil, errors.New("expected ',' or '}' in json object")
		}
	}
}

func (p *strictJSONParser) readArray(depth int) ([]any, error) {
	if depth+1 > p.maxDepth {
		return nil, fmt.Errorf("json nesting depth > %d", p.maxDepth)
	}
	p.pos++ // consume '['
	p.skipWS()
	arr := make([]any, 0)
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return arr, nil
	}
	for {
		val, err := p.readValue(depth + 1)
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, errors.New("unterminated json array")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return arr, nil
		default:
			return nil, errors.New("expected ',' or ']' in json array")
		}
	}
}

func (p *strictJSONParser) readString() (string, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return "", errors.New("expected opening quote")
	}
	p.pos++
	var out strings.Builder
	for p.pos < len(p.data) {
		b := p.data[p.pos]
		if b == '"' {
			p.pos++
			return out.String(), nil
		}
		if b < 0x20 {
			return "", errors.New("unescaped control byte in string")
		}
		if b == '\\' {
			p.pos++
			if p.pos >= len(p.data) {
				return "", errors.New("unterminated escape sequence")
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				out.WriteByte(esc)
			case 'b':
				out.WriteByte('\b')
			case 'f':
				out.WriteByte('\f')
			case 'n':
				out.WriteByte('\n')
			case 'r':
				out.WriteByte('\r')
			case 't':
				out.WriteByte('\t')
			case 'u':
				r1, err := p.readHex4()
				if err != nil {
					return "", err
				}
				if r1 >= 0xDC00 && r1 <= 0xDFFF {
					return "", errors.New("lone low utf-16 surrogate")
				}
				if r1 >= 0xD800 && r1 <= 0xDBFF {
					if p.pos+6 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
						return "", errors.New("lone high utf-16 surrogate")
					}
					p.pos += 2
					r2, err := p.readHex4()
					if err != nil {
						return "", err
					}
					if r2 < 0xDC00 || r2 > 0xDFFF {
						return "", errors.New("invalid low surrogate after high surrogate")
					}
					out.WriteRune(utf16.DecodeRune(rune(r1), rune(r2)))
				} else {
					out.WriteRune(rune(r1))
				}
			default:
				return "", fmt.Errorf("invalid escape sequence \\%c", esc)
			}
			continue
		}
		if b < utf8.RuneSelf {
			out.WriteByte(b)
			p.pos++
			continue
		}
		r, width := utf8.DecodeRune(p.data[p.pos:])
		if r == utf8.RuneError && width == 1 {
			return "", errors.New("invalid utf-8 in string")
		}
		out.WriteRune(r)
		p.pos += width
	}
	return "", errors.New("unterminated json string")
}

func (p *strictJSONParser) readHex4() (uint16, error) {
	if p.pos+4 > len(p.data) {
		return 0, errors.New("truncated unicode escape")
	}
	var val uint16
	for i := 0; i < 4; i++ {
		c := p.data[p.pos+i]
		var nib uint16
		switch {
		case c >= '0' && c <= '9':
			nib = uint16(c - '0')
		case c >= 'a' && c <= 'f':
			nib = uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			nib = uint16(c-'A') + 10
		default:
			return 0, errors.New("invalid hex digit in unicode escape")
		}
		val = (val << 4) | nib
	}
	p.pos += 4
	return val, nil
}

func (p *strictJSONParser) readNumber() (strictJSONNumber, error) {
	start := p.pos
	if p.data[p.pos] == '-' {
		p.pos++
		if p.pos >= len(p.data) {
			return "", errors.New("dangling minus in number")
		}
	}
	if p.data[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return "", errors.New("leading zero in number")
		}
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return "", errors.New("invalid json number")
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return "", errors.New("expected digit after decimal point")
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return "", errors.New("expected exponent digits")
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	lexeme := string(p.data[start:p.pos])
	if err := validateStrictJSONNumber(lexeme); err != nil {
		return "", fmt.Errorf("json number outside canonical profile: %w", err)
	}
	return strictJSONNumber(lexeme), nil
}

// validateStrictJSONNumber enforces the V9 JSON number profile directly inside
// the shipped reconcile package so production binaries never import differential
// controller/internal/* packages.
func validateStrictJSONNumber(s string) error {
	if len(s) > strictMaxNumberSpelling {
		return fmt.Errorf("number literal exceeds %d bytes", strictMaxNumberSpelling)
	}
	f, err := parseStrictFiniteDouble(s)
	if (err != nil && (!errors.Is(err, strconv.ErrRange) || math.IsInf(f, 0))) || math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("number is not a finite double %q", s)
	}
	magnitude := math.Abs(f)
	if magnitude < 1<<53 {
		return nil
	}
	if magnitude < 1e21 || len(s) > 64 {
		return fmt.Errorf("unsafe json number %q", s)
	}
	canon, err := strictCanonicalLargeFloat(f)
	if err != nil {
		return err
	}
	if !strings.ContainsAny(s, ".eE") && s != canon {
		return fmt.Errorf("unfaithful large integer spelling %q", s)
	}
	written, ok1 := new(big.Rat).SetString(s)
	spelled, ok2 := new(big.Rat).SetString(canon)
	if !ok1 || !ok2 || written.Cmp(spelled) != 0 {
		return fmt.Errorf("unfaithful large number spelling %q", s)
	}
	return nil
}

func strictMantissaDigitCount(s string) int {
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

func parseStrictFiniteDouble(s string) (float64, error) {
	const parseFloatMantissaLimit = 800
	if strictMantissaDigitCount(s) <= parseFloatMantissaLimit {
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

func strictCanonicalLargeFloat(f float64) (string, error) {
	var buf strings.Builder
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	eIdx := strings.IndexByte(sci, 'e')
	if eIdx < 0 {
		return "", errors.New("unexpected scientific float format")
	}
	mantissa := sci[:eIdx]
	exp, err := strconv.Atoi(sci[eIdx+1:])
	if err != nil {
		return "", err
	}
	digits := strings.TrimRight(strings.ReplaceAll(mantissa, ".", ""), "0")
	buf.WriteByte(digits[0])
	if len(digits) > 1 {
		buf.WriteByte('.')
		buf.WriteString(digits[1:])
	}
	buf.WriteByte('e')
	if exp >= 0 {
		buf.WriteByte('+')
	}
	buf.WriteString(strconv.Itoa(exp))
	return buf.String(), nil
}
