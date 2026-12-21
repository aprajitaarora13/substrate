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
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"go.ate.dev/substrate/internal/credbundle"
	"go.ate.dev/substrate/internal/localca"
	"go.ate.dev/substrate/internal/substratex509"
	"go.ate.dev/substrate/internal/tenancy"
)

func TestTargetAllowlists(t *testing.T) {
	cidrs := []netip.Prefix{netip.MustParsePrefix("10.8.0.0/14")}
	for target, want := range map[string]bool{
		"10.8.1.2:21998":     true,
		"10.8.1.2:22":        false, // port
		"10.20.0.1:21998":    false, // other tenant's range
		"pod.local:21998":    false, // names are never dialed
		"169.254.169.254:80": false,
	} {
		if got := targetAllowed(target, cidrs, []int{21998}); got != want {
			t.Errorf("targetAllowed(%q) = %v, want %v", target, got, want)
		}
	}
	for target, want := range map[string]bool{"ateapi:443": true, "ateapi:5432": false, "10.0.0.1:443": false} {
		_, err := kcpDialer([]int{443})(context.Background(), target)
		if allowed := err == nil || !isNotAllowed(err); allowed != want {
			t.Errorf("kcpDialer(%q) allowed = %v (%v), want %v", target, allowed, err, want)
		}
	}
	for from, to := range map[string]string{"kcp": "tenant:t1", "tenant:t1": "kcp"} {
		if !mayOpen(from, to) {
			t.Errorf("mayOpen(%s, %s) = false", from, to)
		}
	}
	for from, to := range map[string]string{"tenant:t1": "tenant:t2", "kcp": "kcp", "tenant:t2": "tenant:t2"} {
		if mayOpen(from, to) {
			t.Errorf("mayOpen(%s, %s) = true", from, to)
		}
	}
}

func isNotAllowed(err error) bool { return err != nil && errors.Is(err, errNotAllowed) }

func TestPodTenants(t *testing.T) {
	cfg, err := tenancy.Parse([]byte(`{"tenants":{"t1":{"namespaces":["t1-system"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	p := newPodTenants(cfg)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "t1-system", Name: "atelet"}, Status: corev1.PodStatus{PodIPs: []corev1.PodIP{{IP: "10.8.0.5"}}}}
	p.set(pod)
	p.set(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "x"}, Status: corev1.PodStatus{PodIPs: []corev1.PodIP{{IP: "10.8.0.6"}}}})
	if got, ok := p.lookup("10.8.0.5"); !ok || got != "t1" {
		t.Errorf("lookup(tenant pod) = %q, %v", got, ok)
	}
	if _, ok := p.lookup("10.8.0.6"); ok {
		t.Error("pod outside any tenant mapped")
	}
	p.remove(pod)
	if _, ok := p.lookup("10.8.0.5"); ok {
		t.Error("deleted pod still mapped")
	}
}

// TestBridgeEndToEnd runs a relay, a kcp agent and two tenant agents in
// process: the KCP reaches a tenant "atelet" through the CONNECT proxy, a
// tenant reaches the KCP "ateapi" through its forward listener, and nothing
// crosses tenants.
func TestBridgeEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cert, roots := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	go newRelay(map[string]string{"k": "kcp", "a": "tenant:t1", "b": "tenant:t2"}).serve(ctx, ln)
	newTestAgent := func(token string) *agent {
		return &agent{relayAddr: ln.Addr().String(), token: token, tlsConfig: &tls.Config{RootCAs: roots, ServerName: "relay"}}
	}

	_, ateletPort := echoServer(t, "atelet:")
	_, ateapiPort := echoServer(t, "ateapi:")

	kcp := newTestAgent("k")
	kcp.dialTarget = kcpDialer([]int{ateapiPort})
	go kcp.run(ctx)
	t1 := newTestAgent("a")
	t1.dialTarget = tenantDialer([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, []int{ateletPort})
	go t1.run(ctx)
	fwd, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go forwardToKCP(ctx, t1, fwd, ateapiPort)

	proxy := httptest.NewServer(&connectProxy{agent: kcp, pods: staticPods{"127.0.0.1": "t1", "127.0.0.2": "t2"}})
	defer proxy.Close()
	waitRegistered(t, kcp, t1)

	// KCP -> tenant atelet.
	if got := connectEcho(t, proxy.Listener.Addr().String(), "127.0.0.1:"+strconv.Itoa(ateletPort)); got != "atelet:hi" {
		t.Errorf("KCP->atelet = %q", got)
	}
	// Tenant -> KCP ateapi.
	c, err := net.Dial("tcp", fwd.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if got := echo(t, c); got != "ateapi:hi" {
		t.Errorf("tenant->ateapi = %q", got)
	}
	// Port the tenant does not allow: refused.
	if code := connectCode(t, proxy.Listener.Addr().String(), "127.0.0.1:22"); code != http.StatusBadGateway {
		t.Errorf("CONNECT to non-allowlisted port = %d, want 502", code)
	}
	// IP of no tenant: refused by the proxy.
	if code := connectCode(t, proxy.Listener.Addr().String(), "127.0.0.9:"+strconv.Itoa(ateletPort)); code != http.StatusForbidden {
		t.Errorf("CONNECT to unmapped IP = %d, want 403", code)
	}
	// Tenant t2 (not connected) and tenant-to-tenant opens are refused.
	if code := connectCode(t, proxy.Listener.Addr().String(), "127.0.0.2:"+strconv.Itoa(ateletPort)); code != http.StatusBadGateway {
		t.Errorf("CONNECT to disconnected tenant = %d, want 502", code)
	}
	if _, err := newTestAgent("b").open(ctx, "tenant:t1", "127.0.0.1:"+strconv.Itoa(ateletPort)); err == nil {
		t.Error("tenant t2 opened a stream to tenant t1")
	}
	if _, err := newTestAgent("bogus").open(ctx, "kcp", "ateapi:"+strconv.Itoa(ateapiPort)); err == nil {
		t.Error("unauthenticated caller opened a stream")
	}
}

func TestCertsLayout(t *testing.T) {
	ca, err := localca.GenerateCA("test", localca.KeyTypeECDSAP256, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pool := &localca.ConcretePool{CAs: []*localca.CA{ca}, ActiveForSigning: "test"}
	dir := t.TempDir()
	specs := []certSpec{
		{signer: "servicedns.podcert.ate.dev", pool: pool, dnsNames: []string{"api.ate-system.svc"}},
		{signer: "podidentity.podcert.ate.dev", pool: pool, namespace: "ate-system", serviceAccount: "ate-api-server", node: "kcp"},
	}
	if err := keepFresh(context.Background(), dir, specs, time.Hour, true); err != nil {
		t.Fatal(err)
	}
	svc, err := credbundle.Parse(filepath.Join(dir, "servicedns.podcert.ate.dev", "credential-bundle.pem"))
	if err != nil {
		t.Fatal(err)
	}
	trust, err := credbundle.ParsePool(filepath.Join(dir, "servicedns.podcert.ate.dev", "trust-bundle.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Leaf.Verify(x509.VerifyOptions{DNSName: "api.ate-system.svc", Roots: trust}); err != nil {
		t.Errorf("servicedns leaf does not verify: %v", err)
	}
	id, err := credbundle.Parse(filepath.Join(dir, "podidentity.podcert.ate.dev", "credential-bundle.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if got := id.Leaf.URIs[0].String(); got != "spiffe://cluster.local/ns/ate-system/sa/ate-api-server" {
		t.Errorf("SPIFFE ID = %q", got)
	}
	if pi, err := substratex509.PodIdentityFromCertificate(id.Leaf); err != nil || pi == nil || pi.NodeName != "kcp" {
		t.Errorf("PodIdentity = %+v, %v", pi, err)
	}
}

type staticPods map[string]string

func (s staticPods) lookup(ip string) (string, bool) { t, ok := s[ip]; return t, ok }

func waitRegistered(t *testing.T, agents ...*agent) {
	t.Helper()
	// Registration is asynchronous; poll until a trivial open stops failing
	// with "not connected" for each direction used.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		c1, e1 := agents[0].open(context.Background(), "tenant:t1", "0.0.0.0:0")
		c2, e2 := agents[1].open(context.Background(), "kcp", "ateapi:0")
		for _, c := range []net.Conn{c1, c2} {
			if c != nil {
				c.Close()
			}
		}
		if !containsNotConnected(e1) && !containsNotConnected(e2) {
			return
		}
	}
	t.Fatal("agents did not register")
}

func containsNotConnected(err error) bool {
	return err != nil && strings.Contains(err.Error(), "not connected")
}

func echoServer(t *testing.T, prefix string) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				io.WriteString(c, prefix+line)
			}()
		}
	}()
	return ln, ln.Addr().(*net.TCPAddr).Port
}

func echo(t *testing.T, c net.Conn) string {
	t.Helper()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "hi\n")
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("echo: %v", err)
	}
	return line[:len(line)-1]
}

func connectRaw(t *testing.T, proxy, target string) (net.Conn, *bufio.Reader, int) {
	t.Helper()
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return c, br, resp.StatusCode
}

func connectCode(t *testing.T, proxy, target string) int {
	c, _, code := connectRaw(t, proxy, target)
	c.Close()
	return code
}

func connectEcho(t *testing.T, proxy, target string) string {
	c, br, code := connectRaw(t, proxy, target)
	defer c.Close()
	if code != http.StatusOK {
		t.Fatalf("CONNECT %s = %d", target, code)
	}
	io.WriteString(c, "hi\n")
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return line[:len(line)-1]
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay"}, DNSNames: []string{"relay"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, roots
}
