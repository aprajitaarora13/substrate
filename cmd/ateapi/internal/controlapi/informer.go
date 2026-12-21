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

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

const (
	byNode = "by-node"
	byUID  = "by-uid"
)

// ateletPodIndexers indexes atelet pods. When namespaces is non-empty, pods in
// any other namespace are left out of the indexes, so the dialer never picks
// them.
func ateletPodIndexers(namespaces ...string) cache.Indexers {
	index := func(key func(*corev1.Pod) string) cache.IndexFunc {
		return func(obj any) ([]string, error) {
			pod := obj.(*corev1.Pod)
			if len(namespaces) > 0 && !slices.Contains(namespaces, pod.Namespace) {
				return nil, nil
			}
			return []string{key(pod)}, nil
		}
	}
	return cache.Indexers{
		byNode: index(func(p *corev1.Pod) string { return p.Spec.NodeName }),
		byUID:  index(func(p *corev1.Pod) string { return string(p.UID) }),
	}
}

// AteletInformer creates a SharedInformerFactory and SharedIndexInformer for
// Atelet pods in the given namespaces. More than one namespace (per-tenant
// atelets) watches atelet pods cluster-wide and indexes only those in
// ateletNamespaces.
func AteletInformer(kc kubernetes.Interface, ateletNamespaces ...string) (informers.SharedInformerFactory, cache.SharedIndexInformer) {
	scope := informers.WithNamespace(ateletNamespaces[0])
	var filter []string
	if len(ateletNamespaces) > 1 {
		scope, filter = informers.WithNamespace(metav1.NamespaceAll), ateletNamespaces
	}
	factory := informers.NewSharedInformerFactoryWithOptions(kc, 0,
		scope,
		informers.WithTweakListOptions(func(options *metav1.ListOptions) {
			options.LabelSelector = `app in (atelet)`
		}),
	)
	ateletInformer := factory.Core().V1().Pods().Informer()
	ateletInformer.AddIndexers(ateletPodIndexers(filter...))
	return factory, ateletInformer
}
