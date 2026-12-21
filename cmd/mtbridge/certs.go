// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/client-go/kubernetes"

	"go.ate.dev/substrate/internal/localca"
	"go.ate.dev/substrate/internal/substratex509"
)

// certSpec is one credential bundle mtbridge certs keeps fresh for a static
// pod, in the layout podCertificate projected volumes use:
// <outDir>/<signer>/{credential-bundle.pem,trust-bundle.pem}.
type certSpec struct {
	signer   string // "servicedns.podcert.ate.dev" or "podidentity.podcert.ate.dev"
	pool     localca.Pool
	dnsNames []string // servicedns
	// namespace and serviceAccount give the podidentity SPIFFE ID and
	// PodIdentity extension; node names the KCP.
	namespace, serviceAccount, node string
}

// template returns the leaf the podcertificate-controller's signer of the
// same name would issue for this identity.
func (s certSpec) template(notBefore, notAfter time.Time) (*x509.Certificate, error) {
	t := &x509.Certificate{
		Subject:               pkix.Name{CommonName: rand.Text()},
		BasicConstraintsValid: true,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:              s.dnsNames,
	}
	if s.serviceAccount == "" {
		return t, nil
	}
	t.URIs = []*url.URL{{Scheme: "spiffe", Host: "cluster.local", Path: path.Join("ns", s.namespace, "sa", s.serviceAccount)}}
	err := substratex509.AddPodIdentityToCertificate(&substratex509.PodIdentity{
		Namespace:          s.namespace,
		ServiceAccountName: s.serviceAccount,
		ServiceAccountUID:  string(uuid.NewUUID()),
		PodName:            s.serviceAccount + "-" + s.node,
		PodUID:             string(uuid.NewUUID()),
		NodeName:           s.node,
		NodeUID:            string(uuid.NewUUID()),
	}, t)
	return t, err
}

// write issues a fresh leaf for s and writes the bundle files atomically.
func (s certSpec) write(outDir string, lifetime time.Duration) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	notBefore := time.Now().Add(-2 * time.Minute)
	tmpl, err := s.template(notBefore, notBefore.Add(lifetime))
	if err != nil {
		return err
	}
	chain, err := s.pool.CreateCertificate(tmpl, key.Public())
	if err != nil {
		return fmt.Errorf("signing %s certificate: %w", s.signer, err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	var bundle, trust bytes.Buffer
	_ = pem.Encode(&bundle, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	for _, der := range chain {
		_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	anchors, err := s.pool.TrustAnchors()
	if err != nil {
		return err
	}
	for _, a := range anchors {
		_ = pem.Encode(&trust, &pem.Block{Type: "CERTIFICATE", Bytes: a.Raw})
	}
	dir := filepath.Join(outDir, s.signer)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, "trust-bundle.pem"), trust.Bytes(), 0o644); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "credential-bundle.pem"), bundle.Bytes(), 0o600)
}

func writeAtomic(name string, data []byte, mode os.FileMode) error {
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

// loadPool reads a localca pool from file, or else from the "pool" key of a
// Secret the podcertificate-controller reads its CA from.
func loadPool(ctx context.Context, kc kubernetes.Interface, file, namespace, secret string) (localca.Pool, error) {
	if file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("reading CA pool: %w", err)
		}
		return localca.Unmarshal(raw)
	}
	sec, err := kc.CoreV1().Secrets(namespace).Get(ctx, secret, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("reading CA pool Secret %s/%s: %w", namespace, secret, err)
	}
	return localca.Unmarshal(sec.Data["pool"])
}

// keepFresh writes every spec now and again after two thirds of lifetime,
// until ctx ends. once writes them a single time.
func keepFresh(ctx context.Context, outDir string, specs []certSpec, lifetime time.Duration, once bool) error {
	for {
		for _, s := range specs {
			if err := s.write(outDir, lifetime); err != nil {
				return err
			}
		}
		if once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(lifetime * 2 / 3):
		}
	}
}
