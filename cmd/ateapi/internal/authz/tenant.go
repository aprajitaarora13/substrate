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
	"net/url"
	"strings"

	"go.ate.dev/substrate/internal/apierror"
	"go.ate.dev/substrate/internal/principal"
	"go.ate.dev/substrate/internal/tenancy"
	"google.golang.org/grpc"
)

// TenantUnaryServerInterceptor confines a caller whose namespace belongs to a
// tenant to that tenant's atespaces. It runs after UnaryServerInterceptor and
// reuses its per-RPC check extraction: every object a request is checked on
// must be in one of the tenant's atespaces. Objects outside any atespace
// (global:root for cluster-wide lists and CreateAtespace, workers, CSI drivers,
// volume classes) are denied to tenant callers. System callers (configured
// system principals, or a namespace of no tenant) and handler-authorized RPCs
// are not checked here. A nil cfg returns a pass-through interceptor.
func TenantUnaryServerInterceptor(cfg *tenancy.Config) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if cfg == nil || IsBypassed(ctx) {
			return handler(ctx, req)
		}
		rule, ok := defaultRPCPermissions[info.FullMethod]
		if !ok || rule.extract == nil {
			return handler(ctx, req)
		}
		p, _ := principal.FromContext(ctx)
		tenant, ok := cfg.TenantForPrincipal(p.ID)
		if !ok {
			return handler(ctx, req)
		}
		checks, err := rule.extract(req)
		if err != nil {
			return nil, err
		}
		for _, c := range checks {
			atespace, ok := objectAtespace(c.object)
			if !ok {
				return nil, apierror.PermissionDenied("permission denied: tenant %q may only name its own atespaces", tenant)
			}
			if owner, _ := cfg.TenantForAtespace(atespace); owner != tenant {
				return nil, apierror.PermissionDenied("permission denied: atespace %q is not in tenant %q", atespace, tenant)
			}
		}
		return handler(ctx, req)
	}
}

// objectAtespace returns the atespace an OpenFGA object is in: the atespace
// itself, or the first segment of an atespaced object ID.
func objectAtespace(object string) (string, bool) {
	typ, id, _ := strings.Cut(object, ":")
	switch typ {
	case "atespace":
	case "actor", "actor_template", "tag", "external_volume":
		id, _, _ = strings.Cut(id, "/")
	default:
		return "", false
	}
	atespace, err := url.PathUnescape(id)
	return atespace, err == nil && atespace != ""
}
