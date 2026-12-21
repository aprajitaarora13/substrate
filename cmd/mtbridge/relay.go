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
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
)

// The relay pairs TCP streams between agents that cannot reach each other.
// Every connection to it is TLS and starts with one line,
// "<token> <VERB> <args...>", where the token names the caller's identity
// ("kcp" or "tenant:<id>"):
//
//	REGISTER            the caller's long-lived control connection. The relay
//	                    writes "DIAL <stream> <target>" lines to it.
//	OPEN <dest> <target> asks dest's agent to dial target. On "OK" the
//	                    connection carries the stream.
//	ACCEPT <stream>     the dest agent dialed target; on "OK" the connection
//	                    carries the stream.
//	REJECT <stream>     the dest agent refused or failed to dial target.
//
// kcp may OPEN only tenant:<id> destinations, and a tenant only kcp, so a
// tenant can never reach another tenant through the relay.
type relay struct {
	tokens map[string]string // token -> identity

	mu      sync.Mutex
	agents  map[string]*controlConn
	pending map[string]*pendingStream
}

type controlConn struct {
	mu   sync.Mutex
	conn net.Conn
}

type pendingStream struct {
	dest string // identity that must ACCEPT
	ch   chan net.Conn
}

const streamTimeout = 15 * time.Second

func newRelay(tokens map[string]string) *relay {
	return &relay{tokens: tokens, agents: map[string]*controlConn{}, pending: map[string]*pendingStream{}}
}

// mayOpen reports whether identity from may open a stream to identity to.
func mayOpen(from, to string) bool {
	if from == "kcp" {
		return strings.HasPrefix(to, "tenant:") && len(to) > len("tenant:")
	}
	return strings.HasPrefix(from, "tenant:") && to == "kcp"
}

func (r *relay) serve(ctx context.Context, ln net.Listener) error {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go r.handle(c)
	}
}

func (r *relay) handle(c net.Conn) {
	conn, fields, err := readLine(c)
	if err != nil || len(fields) < 2 {
		c.Close()
		return
	}
	identity := r.tokens[fields[0]]
	if identity == "" {
		reply(conn, "ERR unauthenticated")
		conn.Close()
		return
	}
	switch verb, args := fields[1], fields[2:]; {
	case verb == "REGISTER" && len(args) == 0:
		r.register(identity, conn)
	case verb == "OPEN" && len(args) == 2:
		r.open(identity, conn, args[0], args[1])
	case (verb == "ACCEPT" || verb == "REJECT") && len(args) >= 1:
		r.answer(identity, conn, args[0], verb == "ACCEPT")
	default:
		reply(conn, "ERR bad request")
		conn.Close()
	}
}

func (r *relay) register(identity string, conn net.Conn) {
	cc := &controlConn{conn: conn}
	r.mu.Lock()
	if old := r.agents[identity]; old != nil {
		old.conn.Close()
	}
	r.agents[identity] = cc
	r.mu.Unlock()
	slog.Info("Agent registered", "identity", identity, "remote", conn.RemoteAddr())
	reply(conn, "OK")
	_, _ = io.Copy(io.Discard, conn) // until the agent goes away
	r.mu.Lock()
	if r.agents[identity] == cc {
		delete(r.agents, identity)
	}
	r.mu.Unlock()
	conn.Close()
	slog.Info("Agent left", "identity", identity)
}

func (r *relay) open(from string, conn net.Conn, dest, target string) {
	if !mayOpen(from, dest) {
		reply(conn, "ERR forbidden")
		conn.Close()
		return
	}
	id := rand.Text()
	ps := &pendingStream{dest: dest, ch: make(chan net.Conn, 1)}
	r.mu.Lock()
	cc := r.agents[dest]
	if cc != nil {
		r.pending[id] = ps
	}
	r.mu.Unlock()
	if cc == nil {
		reply(conn, "ERR "+dest+" is not connected")
		conn.Close()
		return
	}
	cc.mu.Lock()
	_, err := fmt.Fprintf(cc.conn, "DIAL %s %s\n", id, target)
	cc.mu.Unlock()
	var peer net.Conn
	if err == nil {
		select {
		case peer = <-ps.ch:
		case <-time.After(streamTimeout):
		}
	}
	r.mu.Lock()
	delete(r.pending, id)
	r.mu.Unlock()
	if peer == nil {
		reply(conn, "ERR "+dest+" did not accept "+target)
		conn.Close()
		return
	}
	reply(conn, "OK")
	splice(conn, peer)
}

func (r *relay) answer(from string, conn net.Conn, id string, accept bool) {
	r.mu.Lock()
	ps := r.pending[id]
	r.mu.Unlock()
	if ps == nil || ps.dest != from {
		reply(conn, "ERR unknown stream")
		conn.Close()
		return
	}
	if !accept {
		conn.Close()
		ps.ch <- nil
		return
	}
	reply(conn, "OK")
	select {
	case ps.ch <- conn:
	default: // answered twice
		conn.Close()
	}
}

// bufConn is a net.Conn whose reads start with what a bufio.Reader already
// buffered.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *bufConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// readLine reads the first line of c and returns c, wrapped so that no bytes
// after the line are lost, and the line's fields.
func readLine(c net.Conn) (net.Conn, []string, error) {
	_ = c.SetReadDeadline(time.Now().Add(streamTimeout))
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, nil, err
	}
	return &bufConn{Conn: c, r: br}, strings.Fields(line), nil
}

func reply(c net.Conn, msg string) { _, _ = io.WriteString(c, msg+"\n") }

// splice copies both ways between a and b until both directions finish.
func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

// agent is the kcp or tenant side: it keeps a control connection to the
// relay, dials targets the relay asks for if allow permits them, and opens
// streams to its peer.
type agent struct {
	relayAddr string
	tlsConfig *tls.Config
	token     string
	// dialTarget dials a target the peer asked for, or refuses it.
	dialTarget func(ctx context.Context, target string) (net.Conn, error)
}

// request dials the relay, sends one request line and waits for "OK".
func (a *agent) request(ctx context.Context, verb string, args ...string) (net.Conn, error) {
	raw, err := (&tls.Dialer{Config: a.tlsConfig}).DialContext(ctx, "tcp", a.relayAddr)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(raw, "%s %s %s\n", a.token, verb, strings.Join(args, " ")); err != nil {
		raw.Close()
		return nil, err
	}
	conn, fields, err := readLine(raw)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if len(fields) == 0 || fields[0] != "OK" {
		raw.Close()
		return nil, fmt.Errorf("relay: %s", strings.Join(fields, " "))
	}
	return conn, nil
}

// open opens a stream through the relay to target via dest's agent.
func (a *agent) open(ctx context.Context, dest, target string) (net.Conn, error) {
	return a.request(ctx, "OPEN", dest, target)
}

// run keeps the control connection up until ctx ends.
func (a *agent) run(ctx context.Context) {
	for ctx.Err() == nil {
		if err := a.control(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("Relay control connection lost", "err", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}

func (a *agent) control(ctx context.Context) error {
	conn, err := a.request(ctx, "REGISTER")
	if err != nil {
		return err
	}
	defer conn.Close()
	go func() { <-ctx.Done(); conn.Close() }()
	slog.Info("Registered with relay", "relay", a.relayAddr)
	br := bufio.NewReader(conn)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if f := strings.Fields(line); len(f) == 3 && f[0] == "DIAL" {
			go a.serveStream(ctx, f[1], f[2])
		}
	}
}

func (a *agent) serveStream(ctx context.Context, id, target string) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	up, err := a.dialTarget(dctx, target)
	if err != nil {
		slog.Warn("Refusing stream", "target", target, "err", err)
		if c, err := a.request(dctx, "REJECT", id); err == nil {
			c.Close()
		}
		return
	}
	c, err := a.request(dctx, "ACCEPT", id)
	if err != nil {
		up.Close()
		return
	}
	splice(c, up)
}

var errNotAllowed = errors.New("target not allowed")
