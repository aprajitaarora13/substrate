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

// Command mtbridge is a PROTOTYPE stand-in for GKE MT Konnectivity. It lets a
// Substrate control plane on the GKE KCP reach tenant pod IPs (atelet), and
// tenant pods reach the KCP's ate-api, when neither side can route to the
// other. Modes:
//
//	mtbridge relay  --listen=:443 --cert=... --key=... --tokens-file=...
//	mtbridge kcp    --relay=host:443 ... --tenant-config=... --kubeconfig=...
//	mtbridge tenant --relay=host:443 ... --tenant-cidrs=10.0.0.0/8
//	mtbridge certs  --kubeconfig=... --out-dir=/run/kcp-certs ...
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/pflag"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"

	"go.ate.dev/substrate/internal/tenancy"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mtbridge relay|kcp|tenant|certs [flags]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1], os.Args[2:]); err != nil {
		slog.Error("mtbridge failed", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, mode string, args []string) error {
	fs := pflag.NewFlagSet(mode, pflag.ExitOnError)
	// relay
	listen := fs.String("listen", ":443", "relay: TLS listen address")
	certFile := fs.String("cert", "", "relay: TLS certificate (PEM)")
	keyFile := fs.String("key", "", "relay: TLS key (PEM)")
	tokensFile := fs.String("tokens-file", "", `relay: lines of "<token> <identity>", identity "kcp" or "tenant:<id>"`)
	// agents
	relayAddr := fs.String("relay", "", "kcp/tenant: relay address host:port")
	relayCA := fs.String("relay-ca", "", "kcp/tenant: PEM CA (or the self-signed cert) the relay's certificate must chain to")
	relayName := fs.String("relay-server-name", "", "kcp/tenant: name expected on the relay certificate (default: relay host)")
	tokenFile := fs.String("token-file", "", "kcp/tenant: file holding this agent's relay token")
	// kcp
	proxyListen := fs.String("proxy-listen", "127.0.0.1:3128", "kcp: HTTP CONNECT proxy address for ate-api's --atelet-dial-proxy")
	ateapiPorts := fs.IntSlice("ateapi-ports", []int{443, 8445}, "kcp: local ports tenants may reach (ate-api gRPC, objectstore exchange)")
	tenantConfig := fs.String("tenant-config", "", "kcp: tenant config (same file as ate-api --tenant-config)")
	kubeconfig := fs.String("kubeconfig", "", "kcp/certs: kubeconfig of the tenant cluster")
	// tenant
	tenantCIDRs := fs.StringSlice("tenant-cidrs", nil, "tenant: CIDRs of the tenant's pods the KCP may reach")
	tenantPorts := fs.IntSlice("tenant-ports", []int{21998}, "tenant: pod ports the KCP may reach (atelet)")
	forwards := fs.StringSlice("forward", []string{"443:443", "8445:8445"}, "tenant: <listen port>:<KCP ateapi port> to carry to the KCP")
	// certs
	outDir := fs.String("out-dir", "/run/kcp-certs", "certs: directory for <signer>/{credential-bundle,trust-bundle}.pem")
	caNamespace := fs.String("ca-namespace", "podcertificate-controller-system", "certs: namespace of the podcertificate-controller CA pool Secrets")
	serviceDNSPoolFile := fs.String("servicedns-ca-pool-file", "", "certs: servicedns CA pool file (default: Secret service-dns-ca-pool)")
	podIdentityPoolFile := fs.String("podidentity-ca-pool-file", "", "certs: podidentity CA pool file (default: Secret pod-identity-ca-pool)")
	dnsNames := fs.StringSlice("servicedns-names", nil, "certs: DNS names of a servicedns serving bundle; empty writes none")
	identity := fs.String("podidentity", "", "certs: <namespace>/<serviceaccount> of a podidentity bundle; empty writes none")
	node := fs.String("node-name", "kcp", "certs: node name for the PodIdentity extension")
	lifetime := fs.Duration("lifetime", 24*time.Hour, "certs: leaf lifetime; renewed after two thirds")
	once := fs.Bool("once", false, "certs: write once and exit (init container)")
	_ = fs.Parse(args)

	switch mode {
	case "relay":
		tokens, err := readTokens(*tokensFile)
		if err != nil {
			return err
		}
		cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			return err
		}
		ln, err := tls.Listen("tcp", *listen, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
		if err != nil {
			return err
		}
		slog.Info("Relay listening", "addr", ln.Addr())
		return newRelay(tokens).serve(ctx, ln)

	case "kcp", "tenant":
		a, err := newAgent(*relayAddr, *relayCA, *relayName, *tokenFile)
		if err != nil {
			return err
		}
		if mode == "kcp" {
			return runKCP(ctx, a, *ateapiPorts, *tenantConfig, *kubeconfig, *proxyListen)
		}
		return runTenant(ctx, a, *tenantCIDRs, *tenantPorts, *forwards)

	case "certs":
		kc, err := kubeClient(*kubeconfig)
		if err != nil {
			return err
		}
		var specs []certSpec
		if len(*dnsNames) > 0 {
			pool, err := loadPool(ctx, kc, *serviceDNSPoolFile, *caNamespace, "service-dns-ca-pool")
			if err != nil {
				return err
			}
			specs = append(specs, certSpec{signer: "servicedns.podcert.ate.dev", pool: pool, dnsNames: *dnsNames})
		}
		if *identity != "" {
			ns, sa, ok := strings.Cut(*identity, "/")
			if !ok {
				return fmt.Errorf("--podidentity must be <namespace>/<serviceaccount>")
			}
			pool, err := loadPool(ctx, kc, *podIdentityPoolFile, *caNamespace, "pod-identity-ca-pool")
			if err != nil {
				return err
			}
			specs = append(specs, certSpec{signer: "podidentity.podcert.ate.dev", pool: pool, namespace: ns, serviceAccount: sa, node: *node})
		}
		return keepFresh(ctx, *outDir, specs, *lifetime, *once)
	}
	return fmt.Errorf("unknown mode %q", mode)
}

func runKCP(ctx context.Context, a *agent, ports []int, tenantConfig, kubeconfig, proxyListen string) error {
	cfg, err := tenancy.Load(tenantConfig)
	if err != nil || cfg == nil {
		return fmt.Errorf("--tenant-config is required: %v", err)
	}
	kc, err := kubeClient(kubeconfig)
	if err != nil {
		return err
	}
	pods := newPodTenants(cfg)
	if !cache.WaitForCacheSync(ctx.Done(), pods.watch(ctx, kc)) {
		return fmt.Errorf("pod cache did not sync")
	}
	a.dialTarget = kcpDialer(ports)
	go a.run(ctx)
	srv := &http.Server{Addr: proxyListen, Handler: &connectProxy{agent: a, pods: pods}}
	go func() { <-ctx.Done(); srv.Close() }()
	slog.Info("CONNECT proxy listening", "addr", proxyListen)
	return srv.ListenAndServe()
}

func runTenant(ctx context.Context, a *agent, cidrs []string, ports []int, forwards []string) error {
	var prefixes []netip.Prefix
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return err
		}
		prefixes = append(prefixes, p)
	}
	a.dialTarget = tenantDialer(prefixes, ports)
	for _, f := range forwards {
		local, remote, _ := strings.Cut(f, ":")
		remotePort, err := strconv.Atoi(remote)
		if err != nil {
			return fmt.Errorf("--forward %q: %w", f, err)
		}
		ln, err := net.Listen("tcp", ":"+local)
		if err != nil {
			return err
		}
		go forwardToKCP(ctx, a, ln, remotePort)
	}
	a.run(ctx)
	return nil
}

func newAgent(relayAddr, caFile, serverName, tokenFile string) (*agent, error) {
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificates in %s", caFile)
	}
	if serverName == "" {
		serverName, _, _ = net.SplitHostPort(relayAddr)
	}
	return &agent{
		relayAddr: relayAddr,
		token:     strings.TrimSpace(string(token)),
		tlsConfig: &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS13},
	}, nil
}

func readTokens(file string) (map[string]string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	tokens := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) == 2 && !strings.HasPrefix(f[0], "#") {
			tokens[f[0]] = f[1]
		}
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("no tokens in %s", file)
	}
	return tokens, nil
}

func kubeClient(kubeconfig string) (kubernetes.Interface, error) {
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return nil, err
	}
	return kubernetes.NewForConfig(cfg)
}
