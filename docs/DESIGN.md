# Design

`kube-netcheck` is one Go binary and one Helm chart. The binary runs as two DaemonSets: `node` (host network) and `pod` (pod network). It makes no assumptions about the CNI.

## Layout

```text
cmd/kube-netcheck/        flags, wiring, shutdown
internal/
  config/                 YAML schema, defaults, validation
  schedule/  netutil/     jittered intervals; routes and address families
  discovery/              pod watch -> peers
  server/  echo/          /metrics, /healthz, /readyz, /ping; UDP echo
  metrics/                collectors and series cleanup
  mesh/  bandwidth/       udp, tcp, http, icmp, mtu; throughput
  dns/  endpoints/  reputation/
charts/kube-netcheck/
  Chart.yaml  values.yaml  values.schema.json  README.md
  templates/              daemonsets, configmap, rbac, services, scrape, rules/
  tests/                  helm-unittest
test/
  rules/                  promtool alert tests
  e2e/                    kind: kindnet, Calico, Cilium
docs/                     DESIGN, ALERTS, RELEASING
.github/                  ci, nightly, release, issue forms, PR template, dependabot
Dockerfile  Makefile  CHANGELOG.md  CONTRIBUTING.md  SECURITY.md  CODE_OF_CONDUCT.md  LICENSE
```

## Metrics

All names start with `netcheck_`. `node` is the probing node; `mode` is `node` or `pod`. `family` is `ipv4` or `ipv6`. Durations are gauges.

| Metric | Type | Labels |
|---|---|---|
| `build_info` | gauge | `node`, `mode`, `version`, `revision` |
| `mesh_peers` | gauge | `node`, `mode` |
| `mesh_peer_up` | gauge | `source_node`, `target_node`, `mode`, `family`, `protocol` |
| `mesh_rtt_seconds` | gauge | same |
| `mesh_failures_total` | counter | same |
| `mesh_jitter_seconds` | gauge | `source_node`, `target_node`, `mode`, `family` |
| `mesh_packets_sent_total`, `mesh_packets_lost_total` | counter | same |
| `mesh_mtu_ok` | gauge | same + `size` |
| `mesh_mtu_blackhole` | gauge | same + `size` |
| `mesh_bandwidth_bytes_per_second` | gauge | same as `mesh_jitter_seconds` |
| `mesh_bandwidth_last_success_timestamp_seconds` | gauge | same |
| `dns_up` | gauge | `node`, `mode`, `resolver`, `query`, `type` |
| `dns_answer_ok` | gauge | same |
| `dns_poisoned` | gauge | same |
| `dns_poisoned_total` | counter | same + `cidr` |
| `dns_rtt_seconds` | gauge | same as `dns_up` |
| `dns_responses_total` | counter | same + `rcode` |
| `endpoint_up` | gauge | `node`, `mode`, `target`, `family` |
| `endpoint_duration_seconds` | gauge | same |
| `endpoint_status_code` | gauge | same |
| `endpoint_tls_not_after_timestamp_seconds` | gauge | same |
| `egress_ip_info` | gauge | `node`, `family`, `ip` |
| `egress_ip_expected` | gauge | `node`, `family` |
| `egress_ip_changes_total` | counter | `node`, `family` |
| `egress_ip_last_success_timestamp_seconds` | gauge | `node`, `family` |
| `reputation_listed` | gauge | `node`, `family`, `provider`, `list`, `category` |
| `reputation_score` | gauge | `node`, `family`, `provider` |
| `reputation_last_success_timestamp_seconds` | gauge | `node`, `family`, `provider`, `list` |

- `dns_up`: a response arrived and was not `SERVFAIL` or `REFUSED`. `dns_answer_ok`: `NOERROR` with at least one record of the requested type, not poisoned, and every record matches `expect`.
- `mesh_mtu_ok`: the large packet arrived. `mesh_mtu_blackhole`: it was lost without an ICMP error while a small one passed. An ICMP error means path MTU discovery works, so it is not a blackhole.
- Counters start at 0 before the first probe, and last-success timestamps at 0 meaning never, so alerts also cover checks that have never succeeded.
- `size` is the configured value (`auto`, `1392`), so the series survives an MTU change.
- Packet loss is two counters rather than a ratio, so alerts can use any window.
- Raw DNS answers are logged, never used as labels.

A full mesh with the defaults has 17 series per directed pair, mode and IP version. Single-stack totals:

| Nodes | Series, both modes |
|---|---|
| 8 | 1,904 |
| 50 | 83,300 |
| 100 | 336,600 |

Dual-stack doubles these and bandwidth adds two series per pair. `mesh.maxPeers` caps them for large clusters.

## Behavior

**Discovery.** Pods are watched in the release namespace, so a namespaced `Role` is enough. NotReady pods stay in the mesh, otherwise a dead node would vanish instead of alerting. If the API server is unreachable, the last known peers stay in use. Series of deleted peers are removed. Peers are keyed by node and mode and track the current pod UID; terminating pods are ignored, so a rollout neither probes recycled IPs nor drops the replacement's series. Readiness depends only on local startup, never on peers. Node mode rejects `maxSurge`, because two pods cannot share the host port.

**UDP echo.** Packets carry a magic value, a type, a sequence number and a random run ID. Only requests are answered, so two servers cannot loop. A reply is never larger than its request.

**MTU.** Large requests with DF set get a small reply, so a failure names one direction. Sockets use `IP_PMTUDISC_PROBE` (and the IPv6 equivalent): `IP_PMTUDISC_DO` obeys the kernel's path MTU cache, so one past ICMP error would make later probes fail locally. `auto` is the MTU the kernel would use for that peer (`IP_MTU`), because some CNIs set a lower MTU on the route than on the interface. ICMP replies are as large as the request, so `protocol: icmp` tests the round trip only.

**ICMP.** Pod mode uses unprivileged ping sockets through the safe `net.ipv4.ping_group_range` sysctl, which must include the pinned group ID 65532. That sysctl cannot be set with host networking, so node mode runs as root with every capability dropped except `NET_RAW`. Without ICMP it runs as non-root.

**DNS.** Node mode uses `ClusterFirstWithHostNet`; otherwise host-network pods would silently test the node's resolver instead of cluster DNS.

**Reputation.** Results are dropped when the egress IP changes, so an old IP's status is never reported for the new one.

**IP versions.** IPv4 and IPv6 are separate checks with separate results. The mesh uses every address family in the peer's `status.podIPs`; endpoints use the families the target resolves to. A family the node has no route for is skipped, but once seen, losing it is a failure rather than a skip.

**Bandwidth.** The sender streams TCP to the peer, which discards the data and reports what it received after warm-up. That is achievable throughput for the pair at that moment, not link capacity: CPU, distance and other traffic all lower it. A test needs both nodes idle and a busy peer is retried later, so tests never compete on a node and the two directions of a pair never overlap. Nodes sharing an uplink still can. Peers only ever receive data, so the port cannot be used to make a node send traffic. Node mode accepts tests from known peers only, or a stranger could keep a node busy; pod mode cannot check, because some CNIs masquerade pod traffic.

**Exposure.** Node mode listens only on the node's IP. The port, including `/metrics`, should be reachable from cluster nodes and the metrics scraper only.

**Namespace.** It must have no restricting NetworkPolicy, and its Pod Security level must allow host networking (`privileged`). The chart ships no NetworkPolicy.

## Releases

One SemVer version covers the image and the chart. Conventional Commits feed `release-please`, which keeps a release PR with the version bump and changelog up to date using the built-in GitHub token. The release workflow runs CI on that PR itself, because PRs opened with that token do not trigger workflows. Merging it tags the release, then publishes:

- `ghcr.io/ahmz1833/kube-netcheck` (linux/amd64)
- `oci://ghcr.io/ahmz1833/charts/kube-netcheck`

Both are signed with cosign and carry an SBOM and provenance.
