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

package workerservice

import (
	"testing"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/cmd/ateapi/internal/ateletauth/ateletauthtest"
	"go.ate.dev/substrate/cmd/ateapi/internal/store/storetest"
	"go.ate.dev/substrate/internal/apierror"
	"go.ate.dev/substrate/internal/installdefaults"
	"go.ate.dev/substrate/internal/preview"
	"go.ate.dev/substrate/internal/tenancy"
	"google.golang.org/grpc/codes"
)

// A per-tenant atelet may touch only Workers of its own tenant. The seeded
// Worker lives in ate-system, which the config gives to tenant t1.
func TestAcquireWorkerEpoch_TenantAtelet(t *testing.T) {
	cfg, err := tenancy.Parse([]byte(`{"tenants":{"t1":{"namespaces":["ate-system","t1-system"]},"t2":{"namespaces":["t2-system"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	ids := testAteletSPIFFEID + "," + installdefaults.SPIFFEID("t1-system", installdefaults.AteletServiceAccount) + "," + installdefaults.SPIFFEID("t2-system", installdefaults.AteletServiceAccount)
	for _, tc := range []struct {
		name, atelet string
		cfg          *tenancy.Config
		want         codes.Code
	}{
		{"same tenant atelet", "t1-system", cfg, codes.OK},
		{"other tenant atelet", "t2-system", cfg, codes.NotFound},
		{"no config: any listed atelet", "t2-system", nil, codes.OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, cleanup := storetest.SetupTestStore(t)
			defer cleanup()
			s := New(st, &fakeControl{}, ids, nil, "", nil, preview.NewForTest(t))
			s.SetTenancy(tc.cfg)
			seedReportedWorker(t, st, testNode, &ateapi.WorkerResources{Actors: 1})
			_, err := s.AcquireWorkerEpoch(ateletauthtest.ContextWith(ateletauthtest.CertIn(t, tc.atelet, testNode)), &ateapi.AcquireWorkerEpochRequest{Worker: &ateapi.ObjectRef{Name: testWorkerName}})
			if got := apierror.Code(err); got != tc.want {
				t.Fatalf("code = %v (err %v), want %v", got, err, tc.want)
			}
		})
	}
}
