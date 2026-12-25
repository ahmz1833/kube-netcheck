package discovery

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/ahmz1833/kube-netcheck/internal/config"
)

func pod(name, node string, age time.Duration, ips ...string) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "ns", Labels: map[string]string{"app": "x"},
			CreationTimestamp: metav1.NewTime(time.Now().Add(-age)),
		},
		Spec:   corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	for _, ip := range ips {
		p.Status.PodIPs = append(p.Status.PodIPs, corev1.PodIP{IP: ip})
	}
	return p
}

func TestPeersFrom(t *testing.T) {
	terminating := pod("terminating", "c", time.Hour, "10.0.0.9")
	terminating.DeletionTimestamp = &metav1.Time{Time: time.Now()}
	failed := pod("failed", "d", time.Hour, "10.0.0.8")
	failed.Status.Phase = corev1.PodFailed

	peers := peersFrom([]any{
		pod("self", "a", time.Hour, "10.0.0.1"),
		pod("old", "b", time.Hour, "10.0.0.2"),
		pod("new", "b", time.Minute, "10.0.0.3", "fd00::3"),
		pod("pending", "e", time.Minute),
		terminating, failed,
	}, "a")

	if len(peers) != 1 {
		t.Fatalf("peers = %v, want only b", peers)
	}
	b := peers["b"]
	if b.Addrs[config.IPv4].String() != "10.0.0.3" || b.Addrs[config.IPv6].String() != "fd00::3" {
		t.Errorf("addrs = %v, want those of the newest pod", b.Addrs)
	}
}

func TestWatcherFollowsPods(t *testing.T) {
	client := fake.NewSimpleClientset(pod("one", "b", time.Hour, "10.0.0.2"))
	w := New(client, "ns", "app=x", "a")
	if !w.Run(t.Context()) {
		t.Fatal("no sync")
	}
	if len(w.Peers()) != 1 {
		t.Fatalf("peers = %v", w.Peers())
	}
	if err := client.CoreV1().Pods("ns").Delete(t.Context(), "one", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for len(w.Peers()) > 0 {
		select {
		case <-w.Changed():
		case <-deadline:
			t.Fatal("peer was not removed")
		}
	}
}
