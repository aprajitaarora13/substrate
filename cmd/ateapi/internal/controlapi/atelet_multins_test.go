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

package controlapi

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/cache"
)

func TestAteletPodIndexersMultiNamespace(t *testing.T) {
	idx := cache.NewIndexer(cache.MetaNamespaceKeyFunc, ateletPodIndexers("t1-system", "t2-system"))
	for _, p := range []struct{ ns, node string }{{"t1-system", "n1"}, {"t2-system", "n2"}, {"rogue", "n1"}} {
		if err := idx.Add(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: p.ns, Name: "atelet", UID: types.UID("uid-" + p.ns)}, Spec: corev1.PodSpec{NodeName: p.node}}); err != nil {
			t.Fatal(err)
		}
	}
	d := &AteletDialer{ateletIndexer: idx}
	pod, err := d.ateletOnNode("n1")
	if err != nil || pod.Namespace != "t1-system" {
		t.Fatalf("ateletOnNode(n1) = %v, %v; want the t1-system atelet, rogue namespace ignored", pod, err)
	}
	if got, _ := idx.ByIndex(byUID, "uid-rogue"); len(got) != 0 {
		t.Errorf("rogue pod indexed by UID: %v", got)
	}
	// No namespaces: every pod is indexed, as before.
	all := cache.NewIndexer(cache.MetaNamespaceKeyFunc, ateletPodIndexers())
	_ = all.Add(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "any", Name: "a", UID: "u"}, Spec: corev1.PodSpec{NodeName: "n"}})
	if got, _ := all.ByIndex(byNode, "n"); len(got) != 1 {
		t.Errorf("single-namespace indexer dropped a pod: %v", got)
	}
}

func TestDialHTTPConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect || req.Host != "10.0.0.5:21998" {
					io.WriteString(c, "HTTP/1.1 403 Forbidden\r\n\r\n")
					return
				}
				io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				io.Copy(c, c) // echo
			}()
		}
	}()

	conn, err := DialHTTPConnect(context.Background(), ln.Addr().String(), "10.0.0.5:21998")
	if err != nil {
		t.Fatalf("DialHTTPConnect() = %v", err)
	}
	io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Errorf("echo = %q, %v", buf, err)
	}
	conn.Close()

	if _, err := DialHTTPConnect(context.Background(), ln.Addr().String(), "10.0.0.6:22"); err == nil {
		t.Error("DialHTTPConnect() succeeded through a refusing proxy")
	}
}
