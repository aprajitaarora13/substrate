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

// Package signerdomain names the Kubernetes signers and ClusterTrustBundles
// Substrate uses. Signer names and ClusterTrustBundles are cluster-scoped, so
// two Substrate installs in one cluster collide on them. Setting
// ATE_SIGNER_DOMAIN to a short install id (for example "tenanta") in every
// Substrate pod moves the install onto its own signers:
//
//	servicedns.podcert.ate.dev/identity -> servicedns.tenanta.podcert.ate.dev/identity
//	egress-mitm.ate.dev/mitm            -> egress-mitm.tenanta.ate.dev/mitm
//
// Unset (the default) keeps the canonical names.
package signerdomain

import (
	"os"
	"strings"
)

// Env is the environment variable holding the install's signer domain.
const Env = "ATE_SIGNER_DOMAIN"

// Domain is the signer domain read from Env at startup; empty means canonical.
var Domain = os.Getenv(Env)

// Signer names for this install.
var (
	ServiceDNS  = podcert(Domain, "servicedns")
	PodIdentity = podcert(Domain, "podidentity")
	Postgres    = podcert(Domain, "postgres")
	EgressMITM  = egressMITM(Domain)
)

func podcert(domain, kind string) string {
	return kind + infix(domain) + ".podcert.ate.dev/identity"
}

func egressMITM(domain string) string {
	return "egress-mitm" + infix(domain) + ".ate.dev/mitm"
}

func infix(domain string) string {
	if domain == "" {
		return ""
	}
	return "." + domain
}

// CTBPrefix returns the prefix Kubernetes requires on the names of
// ClusterTrustBundles for signer: the signer name with "/" replaced by ":",
// followed by ":".
func CTBPrefix(signer string) string {
	return strings.ReplaceAll(signer, "/", ":") + ":"
}

// PrimaryBundle returns the name of the "primary-bundle" ClusterTrustBundle
// Substrate publishes for signer.
func PrimaryBundle(signer string) string {
	return CTBPrefix(signer) + "primary-bundle"
}
