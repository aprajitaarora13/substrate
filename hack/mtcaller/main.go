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

// Command mtcaller is a PROTOTYPE in-cluster stand-in for `kubectl ate proxy
// actor` on clusters where the API server cannot port-forward to tenant pods
// (GKE MT tenant nodes have no Konnectivity path). Run as a Job in the
// tenant's namespace under the atenet-client ServiceAccount, it opens the same
// mTLS CONNECT tunnel through atenet-router and sends HTTP requests to an
// actor. Its output is also written to the termination log.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"go.ate.dev/substrate/internal/ateclient"
	"go.ate.dev/substrate/internal/atenet"
	"go.ate.dev/substrate/internal/resources"
)

func main() {
	router := flag.String("router", "atenet-router:8444", "atenet-router CONNECT-TLS address")
	serverName := flag.String("server-name", "", "name on the router's serving certificate")
	cert := flag.String("cert", "/run/podidentity/credential-bundle.pem", "client credential bundle (key and chain)")
	ca := flag.String("ca", "/run/servicedns-ca/trust-bundle.pem", "router CA bundle")
	actor := flag.String("actor", "", "<atespace>/<actor>")
	port := flag.Int("port", 80, "actor port")
	path := flag.String("path", "/", "HTTP path")
	count := flag.Int("count", 1, "requests to send")
	flag.Parse()

	var out strings.Builder
	err := run(&out, *router, *serverName, *cert, *ca, *actor, *port, *path, *count)
	if err != nil {
		fmt.Fprintf(&out, "ERROR: %v\n", err)
	}
	fmt.Print(out.String())
	_ = os.WriteFile("/dev/termination-log", []byte(out.String()), 0o644)
	if err != nil {
		os.Exit(1)
	}
}

func run(out io.Writer, router, serverName, certFile, caFile, actor string, port int, path string, count int) error {
	atespace, name, ok := strings.Cut(actor, "/")
	if !ok {
		return fmt.Errorf("--actor must be <atespace>/<actor>")
	}
	pair, err := tls.LoadX509KeyPair(certFile, certFile)
	if err != nil {
		return err
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12}
	ref := resources.ActorRef{Atespace: atespace, Name: name}
	client := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return ateclient.ConnectActorWithHeaders(ctx, router, tlsCfg, ref, port,
				http.Header{atenet.TargetActorHeader: []string{ref.String()}}, nil)
		},
		DisableKeepAlives: true,
	}}
	for i := 0; i < count; i++ {
		start := time.Now()
		resp, err := client.Get("http://" + name + path)
		if err != nil {
			return fmt.Errorf("request %d to %s via %s: %w", i+1, ref, router, err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		resp.Body.Close()
		fmt.Fprintf(out, "%s %s -> %d in %v: %s\n", ref, path, resp.StatusCode, time.Since(start).Round(time.Millisecond), strings.TrimSpace(string(body)))
	}
	return nil
}
