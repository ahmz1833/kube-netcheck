# kube-netcheck

[![CI](https://github.com/ahmz1833/kube-netcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmz1833/kube-netcheck/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/ahmz1833/kube-netcheck)](LICENSE)

CNI-agnostic network health checks and alerts for Kubernetes: one Go binary, one Helm chart. It replaces separate `blackbox-exporter` and `goldpinger` deployments.

Every node runs two probers, one in the host network and one in the pod network. Comparing them shows whether a fault is in the underlay or in the CNI.

| Check | What it finds |
|---|---|
| **Mesh** | Unreachable nodes, latency, jitter, packet loss and MTU blackholes between every pair, over UDP, TCP, HTTP and ICMP |
| **Bandwidth** | Achievable throughput of each directed pair (off by default) |
| **DNS** | Failing resolvers, wrong answers and poisoned answers |
| **Endpoints** | HTTP and TCP targets: status, body and TLS expiry |
| **Reputation** | Egress IP changes and blocklist entries, per IP version (off by default) |

Alerts render as `PrometheusRule` or `VMRule`. Every rule, threshold and severity is set in `values.yaml`, and optional rules cover nodes, workloads and CoreDNS.

## Install

```sh
kubectl create namespace netcheck
kubectl label namespace netcheck pod-security.kubernetes.io/enforce=privileged
helm install netcheck oci://ghcr.io/ahmz1833/charts/kube-netcheck -n netcheck
```

- The namespace must have no restricting NetworkPolicy.
- Nodes must reach each other on TCP and UDP port 19427. Keep that port closed to everyone else: it serves metrics without authentication.
- Scraping and alerts are off until you enable them, because they need the CRDs of your monitoring operator:

```yaml
scrape:
  enabled: true
  format: servicemonitor # or vmservicescrape
alerts:
  enabled: true
  format: prometheusrule # or vmrule
```

## Documentation

- [Chart guide](charts/kube-netcheck/README.md) and [all values](charts/kube-netcheck/values.yaml)
- [Alerts](docs/ALERTS.md)
- [Design and metrics](docs/DESIGN.md)
- [Contributing](CONTRIBUTING.md)

## License

[Apache-2.0](LICENSE)
