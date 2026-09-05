// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

func main() {
	output := flag.String("output", "integration/runtime/pki", "生成先Directory")
	validity := flag.Duration("validity", 30*time.Minute, "Lab credential validity")
	flag.Parse()
	if err := generate(*output, *validity); err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(1)
	}
	fmt.Printf("隔離Lab用Workload credentialを生成しました: %s\n", *output)
}

func generate(output string, validity time.Duration) error {
	if validity < time.Minute || validity > 24*time.Hour {
		return fmt.Errorf("validityは1分以上24時間以下である必要があります")
	}
	if err := os.MkdirAll(output, 0o700); err != nil {
		return err
	}
	now := time.Now().UTC().Add(-time.Minute)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: "zero-trust-definitive-lab-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(validity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	if err := writeCertificate(filepath.Join(output, "ca.crt"), caDER); err != nil {
		return err
	}
	if err := issue(output, "envoy", "spiffe://zero-trust.test/envoy", nil, ca, caKey, now, validity, true, false); err != nil {
		return err
	}
	return issue(output, "resource", "spiffe://zero-trust.test/resource", []string{"resource"}, ca, caKey, now, validity, false, true)
}

func issue(output, name, spiffeID string, dnsNames []string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, now time.Time, validity time.Duration, client, server bool) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	uri, err := url.Parse(spiffeID)
	if err != nil {
		return err
	}
	usages := make([]x509.ExtKeyUsage, 0, 2)
	if client {
		usages = append(usages, x509.ExtKeyUsageClientAuth)
	}
	if server {
		usages = append(usages, x509.ExtKeyUsageServerAuth)
	}
	template := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now,
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usages,
		URIs:         []*url.URL{uri},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeCertificate(filepath.Join(output, name+".crt"), der); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(output, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func writeCertificate(path string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func randomSerial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		panic(err)
	}
	return serial
}
