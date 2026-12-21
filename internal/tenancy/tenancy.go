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

// Package tenancy maps the tenants sharing one Substrate control plane to the
// atespaces and Kubernetes namespaces each owns. A nil *Config means a
// single-tenant install and every method allows everything.
package tenancy

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"sigs.k8s.io/yaml"
)

// Tenant is what one tenant owns.
type Tenant struct {
	// Atespaces are the atespaces the tenant owns by exact name.
	Atespaces []string `json:"atespaces,omitempty"`
	// AtespacePrefix, when set, also gives the tenant every atespace whose
	// name starts with it.
	AtespacePrefix string `json:"atespacePrefix,omitempty"`
	// Namespaces are the tenant's Kubernetes namespaces: where its WorkerPools
	// run and where its callers' service accounts live.
	Namespaces []string `json:"namespaces"`
	// DataPlaneNamespace, when set, is the one of Namespaces where the
	// tenant's own data plane (atelet, atenet-router, atenet-egress) runs. A
	// shared control plane uses it for the identities and NetworkPolicy peers
	// of the tenant's workers instead of its own namespace.
	DataPlaneNamespace string `json:"dataPlaneNamespace,omitempty"`
}

// Config is the --tenant-config file.
type Config struct {
	Tenants map[string]Tenant `json:"tenants"`
	// SystemPrincipals bypass tenant checks (in addition to any principal whose
	// namespace belongs to no tenant).
	SystemPrincipals []string `json:"systemPrincipals,omitempty"`

	nsTenant map[string]string
	asTenant map[string]string
	system   map[string]bool
}

// Load reads a YAML or JSON tenant config. An empty path returns nil.
func Load(path string) (*Config, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading tenant config: %w", err)
	}
	return Parse(b)
}

// Parse parses and validates a YAML or JSON tenant config.
func Parse(b []byte) (*Config, error) {
	c := &Config{}
	if err := yaml.UnmarshalStrict(b, c); err != nil {
		return nil, fmt.Errorf("parsing tenant config: %w", err)
	}
	c.nsTenant, c.asTenant, c.system = map[string]string{}, map[string]string{}, map[string]bool{}
	for id, t := range c.Tenants {
		if len(t.Namespaces) == 0 {
			return nil, fmt.Errorf("tenant %q: at least one namespace is required", id)
		}
		for _, ns := range t.Namespaces {
			if other, ok := c.nsTenant[ns]; ok {
				return nil, fmt.Errorf("namespace %q is in tenants %q and %q", ns, other, id)
			}
			c.nsTenant[ns] = id
		}
		if t.DataPlaneNamespace != "" && !contains(t.Namespaces, t.DataPlaneNamespace) {
			return nil, fmt.Errorf("tenant %q: dataPlaneNamespace %q is not one of its namespaces", id, t.DataPlaneNamespace)
		}
		for _, as := range t.Atespaces {
			if other, ok := c.asTenant[as]; ok {
				return nil, fmt.Errorf("atespace %q is in tenants %q and %q", as, other, id)
			}
			c.asTenant[as] = id
		}
	}
	for _, p := range c.SystemPrincipals {
		c.system[p] = true
	}
	return c, nil
}

// AddSystemPrincipals adds principals that bypass tenant checks.
func (c *Config) AddSystemPrincipals(ids ...string) {
	if c == nil {
		return
	}
	for _, id := range ids {
		if id != "" {
			c.system[id] = true
		}
	}
}

// TenantForAtespace returns the tenant that owns atespace.
func (c *Config) TenantForAtespace(atespace string) (string, bool) {
	if c == nil {
		return "", false
	}
	if id, ok := c.asTenant[atespace]; ok {
		return id, true
	}
	match := ""
	for id, t := range c.Tenants {
		if t.AtespacePrefix != "" && strings.HasPrefix(atespace, t.AtespacePrefix) && len(t.AtespacePrefix) > len(c.Tenants[match].AtespacePrefix) {
			match = id
		}
	}
	return match, match != ""
}

// WorkerNamespaces returns the namespaces an actor in atespace may be placed
// in. It returns nil when tenancy is off, and an error when it is on and the
// atespace belongs to no tenant, so placement fails closed.
func (c *Config) WorkerNamespaces(atespace string) ([]string, error) {
	if c == nil {
		return nil, nil
	}
	id, ok := c.TenantForAtespace(atespace)
	if !ok {
		return nil, fmt.Errorf("atespace %q belongs to no tenant", atespace)
	}
	return c.Tenants[id].Namespaces, nil
}

// TenantForNamespace returns the tenant that owns a Kubernetes namespace.
// DataPlaneNamespace returns the data-plane namespace of the tenant that owns
// namespace ns, or false when ns belongs to no tenant or its tenant sets none.
func (c *Config) DataPlaneNamespace(ns string) (string, bool) {
	id, ok := c.TenantForNamespace(ns)
	if !ok || c.Tenants[id].DataPlaneNamespace == "" {
		return "", false
	}
	return c.Tenants[id].DataPlaneNamespace, true
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (c *Config) TenantForNamespace(ns string) (string, bool) {
	if c == nil {
		return "", false
	}
	t, ok := c.nsTenant[ns]
	return t, ok
}

// TenantForPrincipal returns the tenant a caller acts for. ok is false for a
// system caller: a configured system principal, a principal whose namespace
// belongs to no tenant, or any caller when tenancy is off.
func (c *Config) TenantForPrincipal(id string) (string, bool) {
	if c == nil || c.system[id] {
		return "", false
	}
	ns, ok := NamespaceFromPrincipal(id)
	if !ok {
		return "", false
	}
	t, ok := c.nsTenant[ns]
	return t, ok
}

// NamespaceFromPrincipal returns the Kubernetes namespace of a service account
// principal: spiffe://<td>/ns/<ns>/sa/<sa> or system:serviceaccount:<ns>:<sa>.
func NamespaceFromPrincipal(id string) (string, bool) {
	if rest, ok := strings.CutPrefix(id, "system:serviceaccount:"); ok {
		ns, sa, ok := strings.Cut(rest, ":")
		return ns, ok && ns != "" && sa != ""
	}
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "spiffe" {
		return "", false
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "ns" || parts[2] != "sa" || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}
