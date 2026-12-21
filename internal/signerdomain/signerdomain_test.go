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

package signerdomain

import "testing"

func TestNames(t *testing.T) {
	for _, tc := range []struct {
		domain                                  string
		serviceDNS, podIdentity, postgres, mitm string
	}{
		{
			domain:      "",
			serviceDNS:  "servicedns.podcert.ate.dev/identity",
			podIdentity: "podidentity.podcert.ate.dev/identity",
			postgres:    "postgres.podcert.ate.dev/identity",
			mitm:        "egress-mitm.ate.dev/mitm",
		},
		{
			domain:      "tenanta",
			serviceDNS:  "servicedns.tenanta.podcert.ate.dev/identity",
			podIdentity: "podidentity.tenanta.podcert.ate.dev/identity",
			postgres:    "postgres.tenanta.podcert.ate.dev/identity",
			mitm:        "egress-mitm.tenanta.ate.dev/mitm",
		},
	} {
		for got, want := range map[string]string{
			podcert(tc.domain, "servicedns"):  tc.serviceDNS,
			podcert(tc.domain, "podidentity"): tc.podIdentity,
			podcert(tc.domain, "postgres"):    tc.postgres,
			egressMITM(tc.domain):             tc.mitm,
		} {
			if got != want {
				t.Errorf("domain %q: got %q, want %q", tc.domain, got, want)
			}
		}
	}
}

func TestDefaultsAreCanonical(t *testing.T) {
	if Domain != "" {
		t.Skipf("%s is set in the test environment", Env)
	}
	for got, want := range map[string]string{
		ServiceDNS:                "servicedns.podcert.ate.dev/identity",
		PodIdentity:               "podidentity.podcert.ate.dev/identity",
		Postgres:                  "postgres.podcert.ate.dev/identity",
		EgressMITM:                "egress-mitm.ate.dev/mitm",
		CTBPrefix(ServiceDNS):     "servicedns.podcert.ate.dev:identity:",
		PrimaryBundle(EgressMITM): "egress-mitm.ate.dev:mitm:primary-bundle",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestBundleNames(t *testing.T) {
	s := podcert("tenanta", "podidentity")
	if got, want := CTBPrefix(s), "podidentity.tenanta.podcert.ate.dev:identity:"; got != want {
		t.Errorf("CTBPrefix = %q, want %q", got, want)
	}
	if got, want := PrimaryBundle(egressMITM("tenanta")), "egress-mitm.tenanta.ate.dev:mitm:primary-bundle"; got != want {
		t.Errorf("PrimaryBundle = %q, want %q", got, want)
	}
}
