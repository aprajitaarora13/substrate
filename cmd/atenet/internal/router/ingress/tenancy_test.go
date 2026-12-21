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

package ingress

import (
	"context"
	"errors"
	"testing"

	envoy_type "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/cmd/atenet/internal/router/extproc"
	"go.ate.dev/substrate/internal/tenancy"
)

func TestHandleRequestHeadersTenancy(t *testing.T) {
	const actor = "/123e4567-e89b-12d3-a456-426614174000"
	cfg, err := tenancy.Parse([]byte(`{"tenants":{"t1":{"atespaces":["t1-a"],"namespaces":["t1-workload"]},"t2":{"atespaces":["t2-a"],"namespaces":["t2-workload"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	t1Caller := "spiffe://cluster.local/ns/t1-workload/sa/client"

	for _, tc := range []struct {
		name    string
		cfg     *tenancy.Config
		target  string
		attrs   map[string]string
		allowed bool
	}{
		{"same tenant via peer SAN", cfg, "t1-a" + actor, map[string]string{extproc.PeerURISANAttribute: t1Caller}, true},
		{"same tenant via CONNECT filter state", cfg, "t1-a" + actor, map[string]string{extproc.IngressCallerIdentityFilterStateAttribute: t1Caller}, true},
		{"cross tenant denied", cfg, "t2-a" + actor, map[string]string{extproc.PeerURISANAttribute: t1Caller}, false},
		{"unowned atespace denied", cfg, "other" + actor, map[string]string{extproc.PeerURISANAttribute: t1Caller}, false},
		{"no caller identity denied", cfg, "t1-a" + actor, nil, false},
		{"no config unchanged", nil, "t2-a" + actor, map[string]string{extproc.PeerURISANAttribute: t1Caller}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resumed := false
			h := New(&mockClient{
				resumeFn: func(context.Context, *ateapi.ResumeActorRequest, ...grpc.CallOption) (*ateapi.ResumeActorResponse, error) {
					resumed = true
					return &ateapi.ResumeActorResponse{Actor: &ateapi.Actor{
						Status: &ateapi.ActorStatus{WorkerAssignment: &ateapi.WorkerAssignment{WorkerSpiffeId: testWorkerSPIFFEID, WorkerPodIps: []string{"10.0.0.52"}}},
					}}, nil
				},
			}, ParkedRequestConfig{}, nil)
			h.SetTenancy(tc.cfg)
			fields := map[string]*structpb.Value{extproc.TargetActorFilterStateAttribute: structpb.NewStringValue(tc.target)}
			for k, v := range tc.attrs {
				fields[k] = structpb.NewStringValue(v)
			}
			md := extproc.NewRequestMetadata(nil, map[string]*structpb.Struct{"envoy.filters.http.ext_proc": {Fields: fields}})

			_, err := h.HandleRequestHeaders(context.Background(), md)
			if tc.allowed {
				if err != nil || !resumed {
					t.Fatalf("HandleRequestHeaders() = %v, resumed = %v; want allowed", err, resumed)
				}
				return
			}
			var reqErr *extproc.ReqError
			if !errors.As(err, &reqErr) || reqErr.StatusCode != int(envoy_type.StatusCode_Forbidden) {
				t.Fatalf("HandleRequestHeaders() error = %v, want 403", err)
			}
			if resumed {
				t.Error("ResumeActor called for a denied request")
			}
		})
	}
}
