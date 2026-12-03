// Package crypto provides TatarusGate's cryptographic primitives and key
// custody abstractions: hardware-backed KeyManager interface, 12-hour certified
// working keys, node Ed25519 audit key enrollment, RFC 5869 HKDF-SHA256 per-node
// and per-pool 24-hour epoch key derivation, three-way separated AES-256-GCM
// envelope encryption with cryptographic erasure, RFC 6962 Merkle trees, and
// DSSE v1 Ed25519 signing/verification.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
)

const (
	WorkingKeyLifetime   = 12 * time.Hour
	IssuerKeyRotation    = 30 * 24 * time.Hour
	NodeAuditKeyMaxLife  = 30 * 24 * time.Hour
	DataKeyCacheLifetime = 15 * time.Minute
	EpochDuration        = 24 * time.Hour

	MerkleLeafPrefix = byte(0x00)
	MerkleNodePrefix = byte(0x01)
)

var (
	ErrUnauthorizedKeyUse = errors.New("crypto: caller SPIFFE ID not authorized for root key")
	ErrKeyDestroyed       = errors.New("crypto: data encryption key permanently destroyed (erased)")
	ErrKeyNotFound        = errors.New("crypto: key not found")
	ErrInvalidCertificate = errors.New("crypto: invalid working key certificate")
	ErrNonProductionStore = errors.New("crypto: software evaluation key store refuses high-impact routes")
	ErrInvalidDSSE        = errors.New("crypto: invalid DSSE envelope or signature")
)

// RootKeyClass enumerates the non-exportable root key classes held in the Key Manager.
type RootKeyClass string

const (
	RootIssuer      RootKeyClass = "issuer"
	RootRevocation  RootKeyClass = "revocation"
	RootFreshness   RootKeyClass = "freshness"
	RootCheckpoint  RootKeyClass = "checkpoint"
	RootAgentCard   RootKeyClass = "agent_card"
	RootArgHash     RootKeyClass = "arg_hash_master"
	RootSessionSeal RootKeyClass = "session_seal_master"
	RootApprovalMAC RootKeyClass = "approval_mac_master"
	RootWatchList   RootKeyClass = "watch_list_quorum"
)

// KeyAuditEvent records every root key operation for double-logging (HSM + Audit Ledger).
type KeyAuditEvent struct {
	Timestamp time.Time    `json:"timestamp"`
	CallerID  string       `json:"caller_spiffe_id"`
	KeyClass  RootKeyClass `json:"key_class"`
	Operation string       `json:"operation"`
	Scope     string       `json:"scope,omitempty"`
	Allowed   bool         `json:"allowed"`
}

// WorkingKeyCert is a root-signed certificate binding a short-lived (12h) working
// public key to its service class and validity window.
type WorkingKeyCert struct {
	KeyID       string       `json:"kid"`
	RootKeyID   string       `json:"root_kid"`
	KeyClass    RootKeyClass `json:"key_class"`
	Algorithm   string       `json:"alg"` // ES256 or EdDSA
	PublicKeyB64 string      `json:"pub_b64"`
	NotBefore   int64        `json:"nbf"`
	NotAfter    int64        `json:"exp"`
	Signature   string       `json:"sig"`
}

// CertifiedES256Key holds an in-memory 12-hour ES256 working key and its root certificate.
type CertifiedES256Key struct {
	Private *ecdsa.PrivateKey
	Cert    WorkingKeyCert
}

// CertifiedEd25519Key holds an in-memory 12-hour Ed25519 working key and its root certificate.
type CertifiedEd25519Key struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
	Cert    WorkingKeyCert
}

// KeyManager is the hardware-backed root custody boundary. It is NEVER called per request.
type KeyManager interface {
	IsProductionHSM() bool
	ModuleMetadata() string
	CertifyES256WorkingKey(callerSPIFFE string, class RootKeyClass, now time.Time) (*CertifiedES256Key, error)
	CertifyEd25519WorkingKey(callerSPIFFE string, class RootKeyClass, now time.Time) (*CertifiedEd25519Key, error)
	VerifyWorkingKeyCert(cert WorkingKeyCert, now time.Time) error
	DeriveEpochKey(callerSPIFFE string, class RootKeyClass, tenant, scopeID string, epochDay string) ([]byte, error)
	GetOrCreateDataKey(callerSPIFFE, tenant, dataZone, processingDomain string) (keyID string, rawKey []byte, err error)
	DestroyDataKey(callerSPIFFE, tenant, dataZone, processingDomain string) error
	AuditEvents() []KeyAuditEvent
}

// HSMKeyManager simulates a FIPS 140-3 Level 3 HSM (or evaluation store when production=false)
// enforcing strict one-identity-per-key ACLs, non-exportable roots, double audit logging,
// HKDF epoch derivation, and cryptographic erasure by key destruction.
type HSMKeyManager struct {
	mu           sync.RWMutex
	production   bool
	moduleInfo   string
	allowedCallers map[RootKeyClass]map[string]struct{}

	// Non-exportable Ed25519 root keys used to certify 12h working keys.
	rootSigners map[RootKeyClass]ed25519.PrivateKey
	rootPubs    map[RootKeyClass]ed25519.PublicKey
	rootIDs     map[RootKeyClass]string

	// Non-exportable 32-byte master secrets for HKDF derivation.
	masterSecrets map[RootKeyClass][]byte

	// Three-way separated data keys: "tenant|zone|domain" -> key (nil if destroyed).
	dataKeys      map[string][]byte
	destroyedKeys map[string]bool

	auditLog []KeyAuditEvent
}

// NewHSMKeyManager initializes a KeyManager with freshly generated non-exportable root keys.
// Set production=false for non-production evaluation (high-impact routes will be refused).
func NewHSMKeyManager(production bool, moduleInfo string, acl map[RootKeyClass][]string) (*HSMKeyManager, error) {
	km := &HSMKeyManager{
		production:     production,
		moduleInfo:     moduleInfo,
		allowedCallers: make(map[RootKeyClass]map[string]struct{}),
		rootSigners:    make(map[RootKeyClass]ed25519.PrivateKey),
		rootPubs:       make(map[RootKeyClass]ed25519.PublicKey),
		rootIDs:        make(map[RootKeyClass]string),
		masterSecrets:  make(map[RootKeyClass][]byte),
		dataKeys:       make(map[string][]byte),
		destroyedKeys:  make(map[string]bool),
	}
	for class, callers := range acl {
		set := make(map[string]struct{}, len(callers))
		for _, c := range callers {
			set[c] = struct{}{}
		}
		km.allowedCallers[class] = set
	}
	for _, class := range []RootKeyClass{RootIssuer, RootRevocation, RootFreshness, RootCheckpoint, RootAgentCard} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		km.rootSigners[class] = priv
		km.rootPubs[class] = pub
		km.rootIDs[class] = KeyFingerprint(pub)
	}
	for _, class := range []RootKeyClass{RootArgHash, RootSessionSeal, RootApprovalMAC, RootWatchList} {
		secret := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, secret); err != nil {
			return nil, err
		}
		km.masterSecrets[class] = secret
	}
	return km, nil
}

func (km *HSMKeyManager) IsProductionHSM() bool { return km.production }
func (km *HSMKeyManager) ModuleMetadata() string { return km.moduleInfo }

func (km *HSMKeyManager) checkACL(callerSPIFFE string, class RootKeyClass, op, scope string) error {
	allowed := true
	if set, restricted := km.allowedCallers[class]; restricted && len(set) > 0 {
		_, allowed = set[callerSPIFFE]
	}
	km.auditLog = append(km.auditLog, KeyAuditEvent{
		Timestamp: time.Now().UTC(),
		CallerID:  callerSPIFFE,
		KeyClass:  class,
		Operation: op,
		Scope:     scope,
		Allowed:   allowed,
	})
	if !allowed {
		return fmt.Errorf("%w: %s cannot use %s", ErrUnauthorizedKeyUse, callerSPIFFE, class)
	}
	return nil
}

func (km *HSMKeyManager) CertifyES256WorkingKey(callerSPIFFE string, class RootKeyClass, now time.Time) (*CertifiedES256Key, error) {
	km.mu.Lock()
	defer km.mu.Unlock()
	if err := km.checkACL(callerSPIFFE, class, "certify_es256", ""); err != nil {
		return nil, err
	}
	rootPriv, ok := km.rootSigners[class]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, class)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	cert := WorkingKeyCert{
		KeyID:        KeyFingerprint(pubDER),
		RootKeyID:    km.rootIDs[class],
		KeyClass:     class,
		Algorithm:    "ES256",
		PublicKeyB64: base64.RawURLEncoding.EncodeToString(pubDER),
		NotBefore:    now.UTC().Unix(),
		NotAfter:     now.UTC().Add(WorkingKeyLifetime).Unix(),
	}
	if err := signCert(&cert, rootPriv); err != nil {
		return nil, err
	}
	return &CertifiedES256Key{Private: priv, Cert: cert}, nil
}

func (km *HSMKeyManager) CertifyEd25519WorkingKey(callerSPIFFE string, class RootKeyClass, now time.Time) (*CertifiedEd25519Key, error) {
	km.mu.Lock()
	defer km.mu.Unlock()
	if err := km.checkACL(callerSPIFFE, class, "certify_ed25519", ""); err != nil {
		return nil, err
	}
	rootPriv, ok := km.rootSigners[class]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, class)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cert := WorkingKeyCert{
		KeyID:        KeyFingerprint(pub),
		RootKeyID:    km.rootIDs[class],
		KeyClass:     class,
		Algorithm:    "EdDSA",
		PublicKeyB64: base64.RawURLEncoding.EncodeToString(pub),
		NotBefore:    now.UTC().Unix(),
		NotAfter:     now.UTC().Add(WorkingKeyLifetime).Unix(),
	}
	if err := signCert(&cert, rootPriv); err != nil {
		return nil, err
	}
	return &CertifiedEd25519Key{Private: priv, Public: pub, Cert: cert}, nil
}

func (km *HSMKeyManager) VerifyWorkingKeyCert(cert WorkingKeyCert, now time.Time) error {
	km.mu.RLock()
	rootPub, ok := km.rootPubs[cert.KeyClass]
	rootID := km.rootIDs[cert.KeyClass]
	km.mu.RUnlock()
	if !ok || cert.RootKeyID != rootID {
		return fmt.Errorf("%w: unknown root key", ErrInvalidCertificate)
	}
	if now.UTC().Unix() < cert.NotBefore || now.UTC().Unix() > cert.NotAfter {
		return fmt.Errorf("%w: working key expired or not yet valid", ErrInvalidCertificate)
	}
	sig, err := base64.RawURLEncoding.DecodeString(cert.Signature)
	if err != nil {
		return fmt.Errorf("%w: bad signature encoding", ErrInvalidCertificate)
	}
	payload, err := certSigningPayload(cert)
	if err != nil {
		return err
	}
	if !ed25519.Verify(rootPub, payload, sig) {
		return fmt.Errorf("%w: signature verification failed", ErrInvalidCertificate)
	}
	return nil
}

// DeriveEpochKey derives a 32-byte key via RFC 5869 HKDF-SHA256 scoped to
// (class, tenant, scopeID [node or pool], 24-hour epochDay).
// Ensures no fleet-wide symmetric secret ever reaches an enforcement point.
func (km *HSMKeyManager) DeriveEpochKey(callerSPIFFE string, class RootKeyClass, tenant, scopeID, epochDay string) ([]byte, error) {
	km.mu.Lock()
	defer km.mu.Unlock()
	scope := fmt.Sprintf("tenant=%s|scope=%s|epoch=%s", tenant, scopeID, epochDay)
	if err := km.checkACL(callerSPIFFE, class, "hkdf_derive", scope); err != nil {
		return nil, err
	}
	master, ok := km.masterSecrets[class]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, class)
	}
	info := fmt.Sprintf("tatarusgate/v1/%s/%s/%s/%s", class, tenant, scopeID, epochDay)
	return hkdf.Key(sha256.New, master, []byte("tatarusgate-hkdf-salt-v1"), info, 32)
}

func dataKeySlot(tenant, dataZone, processingDomain string) string {
	return tenant + "|" + dataZone + "|" + processingDomain
}

// GetOrCreateDataKey returns a 32-byte AES-256-GCM data key strictly separated by
// (tenant, dataZone, processingDomain). Fails permanently if the key was destroyed.
func (km *HSMKeyManager) GetOrCreateDataKey(callerSPIFFE, tenant, dataZone, processingDomain string) (string, []byte, error) {
	km.mu.Lock()
	defer km.mu.Unlock()
	slot := dataKeySlot(tenant, dataZone, processingDomain)
	km.auditLog = append(km.auditLog, KeyAuditEvent{
		Timestamp: time.Now().UTC(),
		CallerID:  callerSPIFFE,
		KeyClass:  RootKeyClass("tenant_dek"),
		Operation: "unwrap_dek",
		Scope:     slot,
		Allowed:   true,
	})
	if km.destroyedKeys[slot] {
		return "", nil, fmt.Errorf("%w: %s", ErrKeyDestroyed, slot)
	}
	key, exists := km.dataKeys[slot]
	if !exists {
		key = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return "", nil, err
		}
		km.dataKeys[slot] = key
	}
	cp := make([]byte, len(key))
	copy(cp, key)
	return KeyFingerprint([]byte(slot)), cp, nil
}

// DestroyDataKey permanently destroys the data key for (tenant, dataZone, processingDomain),
// implementing cryptographic erasure so even restored backups yield unreadable ciphertext.
func (km *HSMKeyManager) DestroyDataKey(callerSPIFFE, tenant, dataZone, processingDomain string) error {
	km.mu.Lock()
	defer km.mu.Unlock()
	slot := dataKeySlot(tenant, dataZone, processingDomain)
	km.auditLog = append(km.auditLog, KeyAuditEvent{
		Timestamp: time.Now().UTC(),
		CallerID:  callerSPIFFE,
		KeyClass:  RootKeyClass("tenant_dek"),
		Operation: "destroy_dek",
		Scope:     slot,
		Allowed:   true,
	})
	if key, ok := km.dataKeys[slot]; ok {
		for i := range key {
			key[i] = 0
		}
		delete(km.dataKeys, slot)
	}
	km.destroyedKeys[slot] = true
	return nil
}

func (km *HSMKeyManager) AuditEvents() []KeyAuditEvent {
	km.mu.RLock()
	defer km.mu.RUnlock()
	out := make([]KeyAuditEvent, len(km.auditLog))
	copy(out, km.auditLog)
	return out
}

func signCert(cert *WorkingKeyCert, rootPriv ed25519.PrivateKey) error {
	payload, err := certSigningPayload(*cert)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(rootPriv, payload)
	cert.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return nil
}

func certSigningPayload(cert WorkingKeyCert) ([]byte, error) {
	unsigned := map[string]any{
		"kid":       cert.KeyID,
		"root_kid":  cert.RootKeyID,
		"key_class": string(cert.KeyClass),
		"alg":       cert.Algorithm,
		"pub_b64":   cert.PublicKeyB64,
		"nbf":       cert.NotBefore,
		"exp":       cert.NotAfter,
	}
	canon, err := jcs.Canonicalize(unsigned)
	if err != nil {
		return nil, err
	}
	return append([]byte("tatarusgate/working-key-cert/v1\n"), canon...), nil
}

// KeyFingerprint returns a short deterministic key ID (16 hex chars of SHA-256).
func KeyFingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return "kid_" + hex.EncodeToString(sum[:8])
}

// SealedBlob is an AES-256-GCM ciphertext envelope bound to tenant, data zone, and processing domain via AAD.
type SealedBlob struct {
	Tenant           string `json:"tenant"`
	DataZone         string `json:"data_zone"`
	ProcessingDomain string `json:"processing_domain"`
	KeyID            string `json:"key_id"`
	NonceB64         string `json:"nonce_b64"`
	CiphertextB64    string `json:"ciphertext_b64"`
}

// SealEnvelope encrypts plaintext with AES-256-GCM binding tenant, zone, and domain in AAD.
func SealEnvelope(km KeyManager, callerSPIFFE, tenant, dataZone, processingDomain string, plaintext []byte) (*SealedBlob, error) {
	kid, key, err := km.GetOrCreateDataKey(callerSPIFFE, tenant, dataZone, processingDomain)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	aad := []byte(fmt.Sprintf("tatarusgate/envelope/v1|%s|%s|%s", tenant, dataZone, processingDomain))
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return &SealedBlob{
		Tenant:           tenant,
		DataZone:         dataZone,
		ProcessingDomain: processingDomain,
		KeyID:            kid,
		NonceB64:         base64.RawURLEncoding.EncodeToString(nonce),
		CiphertextB64:    base64.RawURLEncoding.EncodeToString(ct),
	}, nil
}

// OpenEnvelope decrypts a SealedBlob, verifying tenant, zone, and domain AAD.
func OpenEnvelope(km KeyManager, callerSPIFFE string, blob *SealedBlob) ([]byte, error) {
	_, key, err := km.GetOrCreateDataKey(callerSPIFFE, blob.Tenant, blob.DataZone, blob.ProcessingDomain)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.RawURLEncoding.DecodeString(blob.NonceB64)
	if err != nil {
		return nil, err
	}
	ct, err := base64.RawURLEncoding.DecodeString(blob.CiphertextB64)
	if err != nil {
		return nil, err
	}
	aad := []byte(fmt.Sprintf("tatarusgate/envelope/v1|%s|%s|%s", blob.Tenant, blob.DataZone, blob.ProcessingDomain))
	return gcm.Open(nil, nonce, ct, aad)
}

// KeyedHash computes an HMAC-SHA256 digest returned as "hmac-sha256:<hex>".
func KeyedHash(key, data []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

// DeriveEntryCode computes the 8-character uppercase Base32/hex MAC approval code over digest H.
func DeriveEntryCode(key []byte, digestH string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("tatarusgate/approval-entry-code/v1\n"))
	mac.Write([]byte(digestH))
	sum := mac.Sum(nil)
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // unambiguous crockford-like 32-char alphabet
	out := make([]byte, 8)
	for i := 0; i < 8; i++ {
		out[i] = alphabet[sum[i]&31]
	}
	return string(out)
}

// VerifyEntryCode performs constant-time verification of a human-typed 8-character approval code.
func VerifyEntryCode(key []byte, digestH, supplied string) bool {
	expected := DeriveEntryCode(key, digestH)
	return hmac.Equal([]byte(expected), []byte(supplied))
}

// MerkleRoot computes the RFC 6962 domain-separated SHA-256 Merkle tree root over leaf payloads.
// Matches Nexus-Symbiote's \x00 leaf prefix and \x01 interior node prefix.
func MerkleRoot(leaves [][]byte) string {
	if len(leaves) == 0 {
		empty := sha256.Sum256(nil)
		return "sha256:" + hex.EncodeToString(empty[:])
	}
	level := make([][32]byte, len(leaves))
	for i, leaf := range leaves {
		h := sha256.New()
		h.Write([]byte{MerkleLeafPrefix})
		h.Write(leaf)
		copy(level[i][:], h.Sum(nil))
	}
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				continue
			}
			h := sha256.New()
			h.Write([]byte{MerkleNodePrefix})
			h.Write(level[i][:])
			h.Write(level[i+1][:])
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			next = append(next, sum)
		}
		level = next
	}
	return "sha256:" + hex.EncodeToString(level[0][:])
}

// DSSEEnvelope represents a Dead Simple Signing Envelope (used for AgentBOMs and ShadowScan findings).
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"` // base64 standard encoding
	Signatures  []DSSESignature `json:"signatures"`
}

// DSSESignature holds one DSSE signature entry.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"` // base64 standard encoding
}

// DSSEPAE computes the DSSE Pre-Authentication Encoding:
// "DSSEv1 " + LEN(type) + " " + type + " " + LEN(body) + " " + body
func DSSEPAE(payloadType string, payload []byte) []byte {
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, header...)
	out = append(out, payload...)
	return out
}

// SignDSSE wraps payload in an Ed25519-signed DSSE envelope.
func SignDSSE(payloadType string, payload []byte, keyID string, priv ed25519.PrivateKey) *DSSEEnvelope {
	pae := DSSEPAE(payloadType, payload)
	sig := ed25519.Sign(priv, pae)
	return &DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []DSSESignature{
			{
				KeyID: keyID,
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}
}

// VerifyDSSE verifies a DSSE envelope against trusted Ed25519 public keys and returns
// the decoded payload and the list of verified signer key IDs.
func VerifyDSSE(env *DSSEEnvelope, trustedKeys map[string]ed25519.PublicKey, minSigners int) ([]byte, []string, error) {
	if env == nil || env.PayloadType == "" || env.Payload == "" || len(env.Signatures) == 0 {
		return nil, nil, fmt.Errorf("%w: incomplete envelope", ErrInvalidDSSE)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid base64 payload", ErrInvalidDSSE)
	}
	pae := DSSEPAE(env.PayloadType, payload)
	seen := make(map[string]struct{})
	verified := make([]string, 0, len(env.Signatures))
	for _, s := range env.Signatures {
		if _, dup := seen[s.KeyID]; dup {
			continue
		}
		pub, ok := trustedKeys[s.KeyID]
		if !ok {
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		if ed25519.Verify(pub, pae, sigBytes) {
			seen[s.KeyID] = struct{}{}
			verified = append(verified, s.KeyID)
		}
	}
	if len(verified) < minSigners {
		return nil, verified, fmt.Errorf("%w: verified %d signers, need %d", ErrInvalidDSSE, len(verified), minSigners)
	}
	return payload, verified, nil
}

// SealedState seals and unseals legacy MCP session IDs or 2026-07-28 continuation state
// using AES-256-GCM under a pool-and-epoch-derived symmetric key.
func SealState(key []byte, aad string, payload any) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, raw, []byte(aad))
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

// OpenState decrypts and unmarshals state sealed by SealState.
func OpenState(key []byte, aad, token string, out any) error {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if len(raw) < gcm.NonceSize() {
		return errors.New("crypto: truncated sealed state")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return err
	}
	return json.Unmarshal(pt, out)
}
