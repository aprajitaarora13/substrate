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

package tenancy

import "testing"

const testYAML = `
tenants:
  t1:
    atespaces: [t1-a]
    atespacePrefix: t1-
    namespaces: [t1-workload, t1-system]
  t2:
    atespaces: [t2-a]
    namespaces: [t2-workload]
systemPrincipals: [spiffe://cluster.local/ns/t1-system/sa/atenet-router]
`

func TestConfig(t *testing.T) {
	c, err := Parse([]byte(testYAML))
	if err != nil {
		t.Fatal(err)
	}
	for as, want := range map[string]string{"t1-a": "t1", "t1-other": "t1", "t2-a": "t2", "nobody": ""} {
		if got, _ := c.TenantForAtespace(as); got != want {
			t.Errorf("TenantForAtespace(%q) = %q, want %q", as, got, want)
		}
	}
	if _, err := c.WorkerNamespaces("nobody"); err == nil {
		t.Error("WorkerNamespaces(unowned) succeeded, want fail closed")
	}
	for id, want := range map[string]string{
		"spiffe://cluster.local/ns/t1-workload/sa/x":           "t1",
		"system:serviceaccount:t2-workload:alice":              "t2",
		"spiffe://cluster.local/ns/ate-system/sa/controller":   "",
		"spiffe://cluster.local/ns/t1-system/sa/atenet-router": "", // system principal
		"https://issuer/user":                                  "",
	} {
		if got, _ := c.TenantForPrincipal(id); got != want {
			t.Errorf("TenantForPrincipal(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestNilConfigAllowsAll(t *testing.T) {
	var c *Config
	if ns, err := c.WorkerNamespaces("any"); ns != nil || err != nil {
		t.Errorf("nil WorkerNamespaces = %v, %v", ns, err)
	}
	if _, ok := c.TenantForPrincipal("system:serviceaccount:a:b"); ok {
		t.Error("nil TenantForPrincipal reported a tenant")
	}
}

func TestParseRejectsSharedNamespace(t *testing.T) {
	if _, err := Parse([]byte(`{"tenants":{"a":{"namespaces":["x"]},"b":{"namespaces":["x"]}}}`)); err == nil {
		t.Error("Parse accepted a namespace in two tenants")
	}
}

func TestDataPlaneNamespace(t *testing.T) {
	c, err := Parse([]byte(`
tenants:
  t1: {namespaces: [t1-provider, t1-workload], dataPlaneNamespace: t1-provider}
  t2: {namespaces: [t2-workload]}
`))
	if err != nil {
		t.Fatal(err)
	}
	for ns, want := range map[string]string{"t1-workload": "t1-provider", "t1-provider": "t1-provider", "t2-workload": "", "other": ""} {
		if got, ok := c.DataPlaneNamespace(ns); got != want || ok != (want != "") {
			t.Errorf("DataPlaneNamespace(%q) = %q, %v, want %q", ns, got, ok, want)
		}
	}
	var nilCfg *Config
	if _, ok := nilCfg.DataPlaneNamespace("t1-workload"); ok {
		t.Error("nil DataPlaneNamespace reported a namespace")
	}
	if _, err := Parse([]byte(`{"tenants":{"a":{"namespaces":["x"],"dataPlaneNamespace":"y"}}}`)); err == nil {
		t.Error("Parse accepted a dataPlaneNamespace outside the tenant's namespaces")
	}
}
