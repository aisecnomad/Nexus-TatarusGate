package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

type credentials struct {
	serverCert string
	serverKey  string
	caPath     string
	clientTLS  *tls.Config
	clientHash [32]byte
}

func issueCredentials(directory string) (credentials, error) {
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Envoy rehearsal"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(10 * time.Minute),
		IsCA:         true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return credentials{}, err
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		return credentials{}, err
	}
	serverCert := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    root.NotBefore,
		NotAfter:     root.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	clientCert := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		NotBefore:    root.NotBefore,
		NotAfter:     root.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{{Scheme: "spiffe", Host: "envoy-rehearsal.test", Path: "/caller"}},
	}
	serverDER, serverKey, err := issue(root, rootKey, serverCert)
	if err != nil {
		return credentials{}, err
	}
	clientDER, clientKey, err := issue(root, rootKey, clientCert)
	if err != nil {
		return credentials{}, err
	}
	serverPKCS8, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		return credentials{}, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	rootCertificate, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return credentials{}, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(rootCertificate)
	result := credentials{
		serverCert: filepath.Join(directory, "server.pem"),
		serverKey:  filepath.Join(directory, "server-key.pem"),
		caPath:     filepath.Join(directory, "ca.pem"),
		clientTLS:  &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{{Certificate: [][]byte{clientDER}, PrivateKey: clientKey}}, MinVersion: tls.VersionTLS13},
		clientHash: sha256.Sum256(clientDER),
	}
	for file, content := range map[string][]byte{
		result.serverCert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}),
		result.serverKey:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverPKCS8}),
		result.caPath:     caPEM,
	} {
		if err := os.WriteFile(file, content, 0o600); err != nil {
			return credentials{}, err
		}
	}
	return result, nil
}

func issue(parent *x509.Certificate, rootKey *ecdsa.PrivateKey, leaf *x509.Certificate) ([]byte, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, &key.PublicKey, rootKey)
	return der, key, err
}
