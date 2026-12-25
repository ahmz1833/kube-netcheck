// Package discovery turns the DaemonSet's own pods into mesh peers.
package discovery

import (
	"context"
	"maps"
	"net/netip"
	"sync"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"github.com/ahmz1833/kube-netcheck/internal/config"
)

type Peer struct {
	Node  string
	Addrs map[config.Family]netip.Addr
}

type Watcher struct {
	self     string
	factory  informers.SharedInformerFactory
	informer cache.SharedIndexInformer
	changed  chan struct{}

	mu    sync.Mutex
	peers map[string]Peer
}

func New(client kubernetes.Interface, namespace, selector, self string) *Watcher {
	factory := informers.NewSharedInformerFactoryWithOptions(client, 0,
		informers.WithNamespace(namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) { o.LabelSelector = selector }),
		informers.WithTransform(trim),
	)
	w := &Watcher{
		self:     self,
		factory:  factory,
		informer: factory.Core().V1().Pods().Informer(),
		changed:  make(chan struct{}, 1),
		peers:    map[string]Peer{},
	}
	refresh := func() { w.refresh() }
	_, _ = w.informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { refresh() },
		UpdateFunc: func(any, any) { refresh() },
		DeleteFunc: func(any) { refresh() },
	})
	return w
}

// trim keeps only what peers need: the cache would otherwise dominate the memory limit.
func trim(obj any) (any, error) {
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return obj, nil
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: pod.Name, Namespace: pod.Namespace, UID: pod.UID, ResourceVersion: pod.ResourceVersion,
			CreationTimestamp: pod.CreationTimestamp, DeletionTimestamp: pod.DeletionTimestamp,
		},
		Spec:   corev1.PodSpec{NodeName: pod.Spec.NodeName},
		Status: corev1.PodStatus{Phase: pod.Status.Phase, PodIP: pod.Status.PodIP, PodIPs: pod.Status.PodIPs},
	}, nil
}

// Run blocks until the first list succeeds, then keeps watching until ctx ends.
func (w *Watcher) Run(ctx context.Context) bool {
	w.factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), w.informer.HasSynced) {
		return false
	}
	w.refresh()
	return true
}

// Changed signals that Peers may return something new. Signals are coalesced.
func (w *Watcher) Changed() <-chan struct{} { return w.changed }

func (w *Watcher) Peers() map[string]Peer {
	w.mu.Lock()
	defer w.mu.Unlock()
	return maps.Clone(w.peers)
}

// HasAddr reports whether a belongs to a peer.
func (w *Watcher) HasAddr(a netip.Addr) bool {
	for _, p := range w.Peers() {
		if p.Addrs[config.FamilyOf(a)] == a {
			return true
		}
	}
	return false
}

func (w *Watcher) refresh() {
	pods := w.informer.GetStore().List()
	peers := peersFrom(pods, w.self)

	w.mu.Lock()
	w.peers = peers
	w.mu.Unlock()

	select {
	case w.changed <- struct{}{}:
	default:
	}
}

// peersFrom keeps NotReady pods, because a dead node must show up as unreachable rather than
// disappear. Terminating pods are dropped: their IP may be reused.
func peersFrom(pods []any, self string) map[string]Peer {
	newest := map[string]*corev1.Pod{}
	for _, obj := range pods {
		pod, ok := obj.(*corev1.Pod)
		if !ok || !usable(pod) || pod.Spec.NodeName == self {
			continue
		}
		if old, dup := newest[pod.Spec.NodeName]; dup && !old.CreationTimestamp.Before(&pod.CreationTimestamp) {
			continue
		}
		newest[pod.Spec.NodeName] = pod
	}
	peers := make(map[string]Peer, len(newest))
	for node, pod := range newest {
		peers[node] = Peer{Node: node, Addrs: addrs(pod)}
	}
	return peers
}

func usable(pod *corev1.Pod) bool {
	return pod.DeletionTimestamp == nil && pod.Spec.NodeName != "" && len(addrs(pod)) > 0 &&
		pod.Status.Phase != corev1.PodFailed && pod.Status.Phase != corev1.PodSucceeded
}

func addrs(pod *corev1.Pod) map[config.Family]netip.Addr {
	found := map[config.Family]netip.Addr{}
	for _, ip := range pod.Status.PodIPs {
		if a, err := netip.ParseAddr(ip.IP); err == nil {
			found[config.FamilyOf(a)] = a.Unmap()
		}
	}
	return found
}
