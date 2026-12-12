// Every key belongs to the disposable private benchmark process.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"time"
)

const actor = "spiffe://rig.test/ns/benchmark/sa/client"
const issuer = "https://issuer.rig.test"
const audience = "https://gateway.rig.test/fixture"

type identity struct {
	issuerKey       *ecdsa.PrivateKey
	clientTLS       *tls.Config
	otherTLS        *tls.Config
	thumbprint      string
	otherThumbprint string
}

func encoded(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func jwkInt(n *big.Int) string { return encoded(n.FillBytes(make([]byte, 32))) }

func writeJSON(path string, data any) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}

func credentials() (*identity, error) {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "private benchmark CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile("ca.pem", caPEM, 0600); err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	id := &identity{}
	for i, name := range []string{"gateway", "client", "other"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: name},
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature}
		if name == "gateway" {
			leaf.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			uri, err := url.Parse(actor)
			if err != nil {
				return nil, err
			}
			leaf.URIs = []*url.URL{uri}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		signed, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		if err != nil {
			return nil, err
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signed})
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
		if err := os.WriteFile(name+".pem", certPEM, 0600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(name+".key", keyPEM, 0600); err != nil {
			return nil, err
		}
		if name != "gateway" {
			client, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				return nil, err
			}
			sum := sha256.Sum256(signed)
			cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{client}}
			if name == "client" {
				id.clientTLS, id.thumbprint = cfg, encoded(sum[:])
			} else {
				id.otherTLS, id.otherThumbprint = cfg, encoded(sum[:])
			}
		}
	}
	jwtKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	jwk := map[string]string{"alg": "ES256", "use": "sig", "kid": "rig", "kty": "EC", "crv": "P-256", "x": jwkInt(jwtKey.X), "y": jwkInt(jwtKey.Y)}
	if err := writeJSON("jwks.json", map[string]any{"keys": []any{jwk}}); err != nil {
		return nil, err
	}
	id.issuerKey = jwtKey
	return id, nil
}

func (id *identity) token(scope, thumbprint string) (string, error) {
	return id.issue(actor, audience, scope, thumbprint, time.Now().Unix())
}

func (id *identity) issue(subject, resource, scope, thumbprint string, now int64) (string, error) {
	header := encoded([]byte(`{"typ":"at+jwt","alg":"ES256","kid":"rig"}`))
	claims, err := json.Marshal(map[string]any{"iss": issuer, "aud": resource, "sub": subject, "scope": scope, "iat": now, "exp": now + 60, "cnf": map[string]string{"x5t#S256": thumbprint}})
	if err != nil {
		return "", err
	}
	input := header + "." + encoded(claims)
	hash := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, id.issuerKey, hash[:])
	if err != nil {
		return "", err
	}
	wire := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + encoded(wire), nil
}
