#!/usr/bin/env bash
# Copyright 2026 The Agent Substrate Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# PROTOTYPE. Renders one per-tenant Substrate install from manifests/ate-install
# so several installs can share a cluster (for example a GKE Multi-Tenant
# cluster). Only the cluster-wide CRDs are shared; install them once with
#   kubectl apply -f manifests/ate-install/generated/ate.dev_workerpools.yaml \
#                 -f manifests/ate-install/generated/ate.dev_sandboxconfigs.yaml
#
# Usage:
#   TENANT=tenanta NAMESPACE=t123-suba-provider WORKER_NAMESPACE=t123-suba-workers \
#     hack/mt/render-tenant.sh > tenanta.yaml
#
# Optional: NODE_POOL=<gke node pool> pins the atelet DaemonSet to one node
# pool. atelet uses fixed host paths (/var/lib/ate, /var/lib/atelet, kubelet
# plugin sockets), so two installs must not share nodes.
#
# The output:
#   - moves every namespaced object (and every "ate-system" /
#     "podcertificate-controller-system" reference in args, DNS names and
#     RoleBinding subjects) to $NAMESPACE;
#   - sets ATE_SIGNER_DOMAIN=$TENANT on every container and rewrites signer
#     names (projected volumes, RBAC resourceNames) to the tenant's signers,
#     matching internal/signerdomain;
#   - suffixes cluster-scoped RBAC names with -$TENANT (and roleRefs to them);
#   - passes --watch-namespace=$WORKER_NAMESPACE to ate-controller and atelet;
#   - drops Namespace and CustomResourceDefinition objects.

set -euo pipefail

: "${TENANT:?TENANT (short DNS label, e.g. tenanta) is required}"
: "${NAMESPACE:?NAMESPACE (control-plane namespace) is required}"
: "${WORKER_NAMESPACE:?WORKER_NAMESPACE (WorkerPool namespace) is required}"
NODE_POOL="${NODE_POOL:-}"

if ! [[ "${TENANT}" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]]; then
  echo "TENANT must be a short lowercase DNS label" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALL="${ROOT}/manifests/ate-install"

# The base kustomization's resources, plus the pieces ate-setup applies on its
# own (pod certificate controller, egress, postgres, controller RBAC).
FILES=()
while read -r f; do FILES+=("${INSTALL}/base/${f}"); done < <(
  sed -n '/^resources:/,/^[^ ]/s/^  - //p' "${INSTALL}/base/kustomization.yaml")
FILES+=(
  "${INSTALL}/pod-certificate-controller.yaml"
  "${INSTALL}/atenet-egress.yaml"
  "${INSTALL}/postgres/postgres.yaml"
  "${INSTALL}/generated/role.yaml"
)

TENANT="${TENANT}" NAMESPACE="${NAMESPACE}" WORKER_NAMESPACE="${WORKER_NAMESPACE}" \
NODE_POOL="${NODE_POOL}" python3 - "${FILES[@]}" <<'EOF'
import os, re, sys
import yaml

tenant = os.environ["TENANT"]
ns = os.environ["NAMESPACE"]
worker_ns = os.environ["WORKER_NAMESPACE"]
node_pool = os.environ["NODE_POOL"]

# Signer names, as in internal/signerdomain. Mount paths such as
# /run/servicedns.podcert.ate.dev/ are left alone (preceded by "/"), as are
# the "podcert.ate.dev/canarying" label and "postgres.podcert.ate.dev/username"
# annotation.
signer_re = re.compile(
    r"(?<![/\w.-])(servicedns|podidentity|postgres)\.podcert\.ate\.dev(/identity|/\*|:identity:)")
mitm_re = re.compile(r"(?<![/\w.-])egress-mitm\.ate\.dev(/mitm|/\*|:mitm:)")

CLUSTER_RBAC = {"ClusterRole", "ClusterRoleBinding"}
DROP = {"Namespace", "CustomResourceDefinition"}

def rewrite_text(s):
    s = s.replace("podcertificate-controller-system", ns)
    s = s.replace("ate-system", ns)
    s = signer_re.sub(lambda m: f"{m.group(1)}.{tenant}.podcert.ate.dev{m.group(2)}", s)
    s = mitm_re.sub(lambda m: f"egress-mitm.{tenant}.ate.dev{m.group(1)}", s)
    return s

def pod_spec(obj):
    spec = obj.get("spec") or {}
    if obj["kind"] in ("Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job"):
        return (spec.get("template") or {}).get("spec")
    if obj["kind"] == "Pod":
        return spec
    return None

out = []
for path in sys.argv[1:]:
    with open(path) as f:
        text = rewrite_text(f.read())
    for obj in yaml.safe_load_all(text):
        if not obj or obj.get("kind") in DROP:
            continue
        kind, meta = obj["kind"], obj.setdefault("metadata", {})
        if kind in CLUSTER_RBAC:
            meta["name"] = f"{meta['name']}-{tenant}"
        else:
            meta["namespace"] = ns
        ref = obj.get("roleRef")
        if ref and ref.get("kind") == "ClusterRole" and not ref["name"].startswith("system:"):
            ref["name"] = f"{ref['name']}-{tenant}"
        ps = pod_spec(obj)
        if ps is None:
            out.append(obj)
            continue
        for c in (ps.get("initContainers") or []) + (ps.get("containers") or []):
            env = [e for e in (c.get("env") or []) if e.get("name") != "ATE_SIGNER_DOMAIN"]
            c["env"] = [{"name": "ATE_SIGNER_DOMAIN", "value": tenant}] + env
            if c.get("name") == meta.get("name") and c["name"] in ("ate-controller", "atelet"):
                c["args"] = [a for a in (c.get("args") or []) if not a.startswith("--watch-namespace")]
                c["args"].append(f"--watch-namespace={worker_ns}")
        if node_pool and kind == "DaemonSet" and meta.get("name") == "atelet":
            ps.setdefault("nodeSelector", {})["cloud.google.com/gke-nodepool"] = node_pool
        out.append(obj)

yaml.safe_dump_all(out, sys.stdout, sort_keys=False, width=1 << 20)
EOF
