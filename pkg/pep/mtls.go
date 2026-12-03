package pep

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	ErrNoMTLSClientCert = errors.New("pep: mutual TLS 1.3 client X.509-SVID required")
	ErrInvalidSPIFFESAN = errors.New("pep: X.509-SVID must carry exactly one spiffe:// URI SAN")
)

// SVIDAuthority is an in-process SPIRE-compatible X.509-SVID issuer for testing and local dev PKI.
type SVIDAuthority struct {
	TrustDomain string
	RootCert    *x509.Certificate
	RootKey     *ecdsa.PrivateKey
	Pool        *x509.CertPool
}

// NewSVIDAuthority creates a fresh ECDSA P-256 trust-domain CA.
func NewSVIDAuthority(trustDomain string) (*SVIDAuthority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "SPIRE Root CA " + trustDomain},
		NotBefore:             time.Now().UTC().Add(-time.Minute),
		NotAfter:              time.Now().UTC().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &SVIDAuthority{
		TrustDomain: trustDomain,
		RootCert:    cert,
		RootKey:     key,
		Pool:        pool,
	}, nil
}

// IssueSVID mints a 1-hour X.509-SVID bound to a SPIFFE URI SAN (and optional loopback DNS/IP SANs for servers).
func (a *SVIDAuthority) IssueSVID(spiffeID string, isServer bool, ttl time.Duration) (tls.Certificate, string, error) {
	if ttl <= 0 || ttl > time.Hour {
		ttl = time.Hour
	}
	u, err := url.Parse(spiffeID)
	if err != nil || u.Scheme != "spiffe" || u.Host != a.TrustDomain {
		return tls.Certificate{}, "", fmt.Errorf("%w: %s", ErrInvalidSPIFFESAN, spiffeID)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	extUsage := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if isServer {
		extUsage = append(extUsage, x509.ExtKeyUsageServerAuth)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().UTC().Add(-10 * time.Second),
		NotAfter:     time.Now().UTC().Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  extUsage,
		URIs:         []*url.URL{u},
	}
	if isServer {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.DNSNames = []string{"localhost"}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.RootCert, &key.PublicKey, a.RootKey)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(der)
	thumb := base64.RawURLEncoding.EncodeToString(sum[:])
	return tls.Certificate{
		Certificate: [][]byte{der, a.RootCert.Raw},
		PrivateKey:  key,
		Leaf:        leaf,
	}, thumb, nil
}

// ServerMTLSConfig returns a strict TLS 1.3 mutual-TLS server config requiring valid X.509-SVIDs.
func (a *SVIDAuthority) ServerMTLSConfig(serverCert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    a.Pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
}

// ClientMTLSConfig returns a strict TLS 1.3 mTLS client config that pins the expected backend SPIFFE ID!
func (a *SVIDAuthority) ClientMTLSConfig(clientCert tls.Certificate, pinnedPeerSPIFFE string) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      a.Pool,
		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if pinnedPeerSPIFFE == "" {
				return nil
			}
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return ErrNoMTLSClientCert
			}
			spiffe, _, err := ExtractSPIFFEFromCert(verifiedChains[0][0])
			if err != nil {
				return err
			}
			if spiffe != pinnedPeerSPIFFE {
				return fmt.Errorf("pep: backend SPIFFE pin mismatch: got %s want %s", spiffe, pinnedPeerSPIFFE)
			}
			return nil
		},
	}
}

// ExtractSPIFFEFromCert extracts the single spiffe:// URI SAN and RFC 8705 x5t#S256 thumbprint.
func ExtractSPIFFEFromCert(cert *x509.Certificate) (spiffeID string, x5tS256 string, err error) {
	if cert == nil {
		return "", "", ErrNoMTLSClientCert
	}
	var found []string
	for _, u := range cert.URIs {
		if strings.EqualFold(u.Scheme, "spiffe") {
			found = append(found, u.String())
		}
	}
	if len(found) != 1 {
		return "", "", fmt.Errorf("%w: found %d spiffe URIs", ErrInvalidSPIFFESAN, len(found))
	}
	sum := sha256.Sum256(cert.Raw)
	return found[0], base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// ExtractPeerSPIFFEAndThumbprint extracts verified SPIFFE identity and RFC 8705 x5t#S256
// directly from the TLS 1.3 handshake (never from HTTP headers).
func ExtractPeerSPIFFEAndThumbprint(r *http.Request) (spiffeID string, x5tS256 string, err error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", "", ErrNoMTLSClientCert
	}
	return ExtractSPIFFEFromCert(r.TLS.PeerCertificates[0])
}
