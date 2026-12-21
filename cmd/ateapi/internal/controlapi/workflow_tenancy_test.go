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
	"slices"
	"testing"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/internal/tenancy"
)

func TestSchedulingConstraintsTenancy(t *testing.T) {
	cfg, err := tenancy.Parse([]byte(`{"tenants":{"t1":{"atespaces":["t1-a"],"namespaces":["t1-workload"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	actor := func(atespace string) *ateapi.Actor {
		return &ateapi.Actor{Metadata: &ateapi.ResourceMetadata{Atespace: atespace, Name: "a"}}
	}
	tmpl := &ateapi.ActorTemplate{}

	if got := (&ActorWorkflow{}).schedulingConstraints(actor("t1-a"), tmpl).AllowedWorkerNamespaces; got != nil {
		t.Errorf("no config: AllowedWorkerNamespaces = %v, want nil", got)
	}
	w := &ActorWorkflow{tenancy: cfg}
	if got := w.schedulingConstraints(actor("t1-a"), tmpl).AllowedWorkerNamespaces; !slices.Equal(got, []string{"t1-workload"}) {
		t.Errorf("tenant atespace: AllowedWorkerNamespaces = %v, want [t1-workload]", got)
	}
	if got := w.schedulingConstraints(actor("other"), tmpl).AllowedWorkerNamespaces; got == nil || len(got) != 0 {
		t.Errorf("unowned atespace: AllowedWorkerNamespaces = %#v, want empty non-nil (fail closed)", got)
	}
}
