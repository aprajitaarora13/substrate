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

package authz

import (
	"context"
	"testing"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/internal/apierror"
	"go.ate.dev/substrate/internal/principal"
	"go.ate.dev/substrate/internal/tenancy"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
)

func TestTenantUnaryServerInterceptor(t *testing.T) {
	cfg, err := tenancy.Parse([]byte(`
tenants:
  t1: {atespaces: [t1-a], namespaces: [t1-workload]}
  t2: {atespaces: [t2-a], namespaces: [t2-workload]}
`))
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddSystemPrincipals("spiffe://cluster.local/ns/t1-workload/sa/router")
	as := func(id string) context.Context {
		return principal.InjectContext(context.Background(), principal.PrincipalInfo{ID: id, Kind: principal.KindMTLS})
	}
	t1 := as("spiffe://cluster.local/ns/t1-workload/sa/client")
	getActor := func(atespace string) *ateapi.GetActorRequest {
		return &ateapi.GetActorRequest{Actor: &ateapi.ObjectRef{Atespace: atespace, Name: "a"}}
	}

	for _, tc := range []struct {
		name   string
		cfg    *tenancy.Config
		ctx    context.Context
		method string
		req    any
		want   codes.Code
	}{
		{"own atespace allowed", cfg, t1, ateapi.Control_GetActor_FullMethodName, getActor("t1-a"), codes.OK},
		{"cross-tenant denied", cfg, t1, ateapi.Control_GetActor_FullMethodName, getActor("t2-a"), codes.PermissionDenied},
		{"unowned atespace denied", cfg, t1, ateapi.Control_GetActor_FullMethodName, getActor("other"), codes.PermissionDenied},
		{"list own atespace allowed", cfg, t1, ateapi.Control_ListActors_FullMethodName, &ateapi.ListActorsRequest{Atespace: "t1-a"}, codes.OK},
		{"list all atespaces denied", cfg, t1, ateapi.Control_ListActors_FullMethodName, &ateapi.ListActorsRequest{}, codes.PermissionDenied},
		{"system namespace bypasses", cfg, as("spiffe://cluster.local/ns/ate-system/sa/controller"), ateapi.Control_GetActor_FullMethodName, getActor("t2-a"), codes.OK},
		{"system principal bypasses", cfg, as("spiffe://cluster.local/ns/t1-workload/sa/router"), ateapi.Control_ListActors_FullMethodName, &ateapi.ListActorsRequest{}, codes.OK},
		{"no config unchanged", nil, t1, ateapi.Control_GetActor_FullMethodName, getActor("t2-a"), codes.OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			_, err := TenantUnaryServerInterceptor(tc.cfg)(tc.ctx, tc.req, &grpc.UnaryServerInfo{FullMethod: tc.method}, func(context.Context, any) (any, error) {
				called = true
				return nil, nil
			})
			if got := apierror.Code(err); got != tc.want {
				t.Fatalf("code = %v (%v), want %v", got, err, tc.want)
			}
			if called != (tc.want == codes.OK) {
				t.Errorf("handler called = %v", called)
			}
		})
	}
}
