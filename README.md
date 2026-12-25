# kube-netcheck

CNI-agnostic network health checks and alerts for Kubernetes: one Go binary, one Helm chart.

> In design. Nothing is released yet.

It will probe, from both the host network and the pod network of every node:

- **Mesh:** node-to-node reachability, latency, packet loss and MTU
- **DNS:** resolver health and poisoned answers
- **Endpoints:** HTTP, TCP and TLS expiry
- **Reputation:** egress IP changes and blocklists

Alerts render as `PrometheusRule` or `VMRule`.

## License

[Apache-2.0](LICENSE)
