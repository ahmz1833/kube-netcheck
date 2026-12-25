#!/usr/bin/env bash
# Installs the chart on a throwaway kind cluster and checks what the probers report.
# Usage: run.sh [kindnet|calico|cilium]
set -euo pipefail

cni=${1:-kindnet}
cluster=netcheck-e2e-$cni
namespace=netcheck
image=${IMAGE:-localhost/kube-netcheck:e2e}
root=$(cd "$(dirname "$0")/../.." && pwd)
calico_version=v3.33.1
cilium_version=1.20.6

work=$(mktemp -d)
export KUBECONFIG=$work/kubeconfig
cleanup() {
  status=$?
  if ((status)); then
    kubectl get pods -A -o wide || true
    kubectl -n "$namespace" logs -l app.kubernetes.io/instance=e2e --prefix --tail=30 || true
  fi
  kind delete cluster --name "$cluster" || true
  rm -rf "$work"
}
trap cleanup EXIT

kind create cluster --name "$cluster" --config - <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes: [{role: control-plane}, {role: worker}, {role: worker}]
networking:
  disableDefaultCNI: $([[ $cni == kindnet ]] && echo false || echo true)
  podSubnet: 10.244.0.0/16
YAML

case $cni in
kindnet) ;;
calico) kubectl apply --server-side -f "https://raw.githubusercontent.com/projectcalico/calico/$calico_version/manifests/calico.yaml" >/dev/null ;;
cilium) helm install cilium cilium --repo https://helm.cilium.io --version "$cilium_version" -n kube-system --set ipam.mode=kubernetes >/dev/null ;;
*) echo "unknown CNI: $cni" >&2; exit 2 ;;
esac
kubectl wait --for=condition=Ready nodes --all --timeout=240s

"${DOCKER:-docker}" save "$image" -o "$work/image.tar"
kind load image-archive --name "$cluster" "$work/image.tar"

kubectl create namespace "$namespace"
kubectl label namespace "$namespace" pod-security.kubernetes.io/enforce=privileged
helm install e2e "$root/charts/kube-netcheck" -n "$namespace" -f "$root/test/e2e/values.yaml" \
  --set image.repository="${image%:*}" --set image.tag="${image##*:}" --wait --timeout 3m

metrics() {
  for pod in $(kubectl -n "$namespace" get pods -l app.kubernetes.io/instance=e2e -o jsonpath='{.items[*].metadata.name}'); do
    kubectl get --raw "/api/v1/namespaces/$namespace/pods/$pod:19427/proxy/metrics" | grep '^netcheck_'
  done
}

# 3 nodes make 6 directed pairs, in 2 modes, over 4 protocols.
expect() {
  local want=$1 pattern=$2 got
  got=$(grep -cE "$pattern" "$work/metrics" || true)
  [[ $got == "$want" ]] || { echo "  $got of $want: $pattern"; return 1; }
}
healthy() {
  metrics >"$work/metrics" &&
    expect 48 '^netcheck_mesh_peer_up\{.*\} 1$' &&
    expect 12 '^netcheck_mesh_mtu_ok\{.*size="auto".*\} 1$' &&
    expect 6 '^netcheck_mesh_bandwidth_bytes_per_second\{' &&
    expect 6 '^netcheck_dns_answer_ok\{.*query="kubernetes".*\} 1$' &&
    expect 6 '^netcheck_endpoint_up\{.*target="apiserver".*\} 1$'
}

for _ in {1..30}; do
  if healthy; then
    echo "e2e passed on $cni"
    exit 0
  fi
  sleep 3
done
echo "e2e failed on $cni" >&2
exit 1
