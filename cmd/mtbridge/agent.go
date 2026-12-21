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
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"go.ate.dev/substrate/internal/tenancy"
)

// ateapiTargetPrefix names the KCP's ateapi in stream targets: "ateapi:<port>".
const ateapiTargetPrefix = "ateapi:"

// kcpDialer dials the local ateapi for streams tenants open, on allowlisted
// ports only.
func kcpDialer(ports []int) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, target string) (net.Conn, error) {
		port, err := strconv.Atoi(strings.TrimPrefix(target, ateapiTargetPrefix))
		if !strings.HasPrefix(target, ateapiTargetPrefix) || err != nil || !slices.Contains(ports, port) {
			return nil, fmt.Errorf("%w: %q", errNotAllowed, target)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}
}

// tenantDialer dials pod IPs inside the tenant's CIDRs, on allowlisted ports
// only, for streams the KCP opens.
func tenantDialer(cidrs []netip.Prefix, ports []int) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, target string) (net.Conn, error) {
		if !targetAllowed(target, cidrs, ports) {
			return nil, fmt.Errorf("%w: %q", errNotAllowed, target)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", target)
	}
}

func targetAllowed(target string, cidrs []netip.Prefix, ports []int) bool {
	ap, err := netip.ParseAddrPort(target)
	if err != nil || !slices.Contains(ports, int(ap.Port())) {
		return false
	}
	return slices.ContainsFunc(cidrs, func(p netip.Prefix) bool { return p.Contains(ap.Addr()) })
}

// forwardToKCP accepts tenant connections on ln and carries each to the
// KCP's ateapi port through the relay.
func forwardToKCP(ctx context.Context, a *agent, ln net.Listener, ateapiPort int) {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			up, err := a.open(ctx, "kcp", ateapiTargetPrefix+strconv.Itoa(ateapiPort))
			if err != nil {
				slog.Warn("Opening stream to KCP ateapi failed", "port", ateapiPort, "err", err)
				c.Close()
				return
			}
			splice(c, up)
		}()
	}
}

// podTenants maps tenant pod IPs to their tenant.
type podTenants struct {
	cfg  *tenancy.Config
	mu   sync.RWMutex
	byIP map[string]string
	ips  map[string][]string // pod namespace/name -> IPs
}

func newPodTenants(cfg *tenancy.Config) *podTenants {
	return &podTenants{cfg: cfg, byIP: map[string]string{}, ips: map[string][]string{}}
}

func (p *podTenants) lookup(ip string) (string, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	t, ok := p.byIP[ip]
	return t, ok
}

func (p *podTenants) set(pod *corev1.Pod) {
	key := pod.Namespace + "/" + pod.Name
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, ip := range p.ips[key] {
		delete(p.byIP, ip)
	}
	delete(p.ips, key)
	tenant, ok := p.cfg.TenantForNamespace(pod.Namespace)
	if !ok || pod.DeletionTimestamp != nil {
		return
	}
	for _, ip := range pod.Status.PodIPs {
		p.byIP[ip.IP] = tenant
		p.ips[key] = append(p.ips[key], ip.IP)
	}
}

func (p *podTenants) remove(pod *corev1.Pod) {
	pod = pod.DeepCopy()
	pod.Status.PodIPs = nil
	p.set(pod)
}

// watch keeps p up to date from a cluster-wide pod informer.
func (p *podTenants) watch(ctx context.Context, kc kubernetes.Interface) cache.InformerSynced {
	factory := informers.NewSharedInformerFactory(kc, 0)
	inf := factory.Core().V1().Pods().Informer()
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(o any) { p.set(o.(*corev1.Pod)) },
		UpdateFunc: func(_, o any) { p.set(o.(*corev1.Pod)) },
		DeleteFunc: func(o any) {
			if t, ok := o.(cache.DeletedFinalStateUnknown); ok {
				o = t.Obj
			}
			if pod, ok := o.(*corev1.Pod); ok {
				p.remove(pod)
			}
		},
	})
	factory.Start(ctx.Done())
	return inf.HasSynced
}

// connectProxy is an HTTP CONNECT proxy that carries each tunnel to the
// tenant that owns the target pod IP.
type connectProxy struct {
	agent *agent
	pods  interface {
		lookup(ip string) (string, bool)
	}
}

func (p *connectProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "bad target", http.StatusBadRequest)
		return
	}
	tenant, ok := p.pods.lookup(host)
	if !ok {
		http.Error(w, "target is not a tenant pod", http.StatusForbidden)
		return
	}
	up, err := p.agent.open(r.Context(), "tenant:"+tenant, r.Host)
	if err != nil {
		slog.Warn("Opening stream to tenant failed", "tenant", tenant, "target", r.Host, "err", err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	c, brw, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	_, _ = brw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
	if err := brw.Flush(); err != nil {
		c.Close()
		up.Close()
		return
	}
	splice(&bufConn{Conn: c, r: brw.Reader}, up)
}
