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


package rendezvous

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	clocktesting "k8s.io/utils/clock/testing"
)

func TestEnsureLeaseOwnerReference(t *testing.T) {
	for _, tc := range []struct {
		uid      types.UID
		wantRefs int
	}{{uid: "uid-1", wantRefs: 1}, {uid: "", wantRefs: 0}} {
		kc := fake.NewClientset()
		h := New(kc, "ns", "app", "replica", tc.uid, clocktesting.NewFakeClock(metav1.Now().Time))
		if err := h.ensureLease(context.Background()); err != nil {
			t.Fatalf("uid %q: ensureLease: %v", tc.uid, err)
		}
		lease, err := kc.CoordinationV1().Leases("ns").Get(context.Background(), "replica", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("uid %q: get lease: %v", tc.uid, err)
		}
		if got := len(lease.OwnerReferences); got != tc.wantRefs {
			t.Errorf("uid %q: %d owner references, want %d", tc.uid, got, tc.wantRefs)
		}
	}
}
