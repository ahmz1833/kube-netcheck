# Alert reference

The chart emits PrometheusRule or VMRule objects when `alerts.enabled` is true. Each level has its own severity and hold time. The following names use the default rule groups.

| Alert | Meaning | First step |
|---|---|---|
| `NetcheckMeshDown` | Almost every pair fails in a mode and IP family. The per-node and pair alerts stay quiet meanwhile. | Check that the prober port is open between nodes. |
| `NetcheckMeshTargetUnreachable` | Enough distinct sources fail to reach one target in a mode and IP family. | Check the target’s health and inbound firewall. |
| `NetcheckMeshSourceIsolated` | One source fails to reach enough distinct peers. | Inspect its routes and outbound filtering. |
| `NetcheckMeshPairUnreachable` | All selected non-ICMP protocols fail in one direction without a wider outage. An ICMP-only mesh uses ping. | Test the same direction and address family from the source. |
| `NetcheckMeshPodPathDown` | A pod probe fails while the node probe succeeds for the same direction, protocol and IP family in one cluster. | Check pod routes, network policies and path MTU. |
| `NetcheckMeshProtocolDown` | One non-ICMP protocol fails while another works. | Check protocol-specific filters and listeners. |
| `NetcheckMeshIcmpDown` | Ping fails. | Verify whether the target accepts echo requests. |
| `NetcheckMeshPacketLoss` | The fraction of lost UDP packets exceeds the limit. | Inspect interface drop counters and congestion. |
| `NetcheckMeshMtuBlackhole` | Small packets pass but a large packet disappears without an ICMP error. | Check path MTU and ICMP filtering. |
| `NetcheckMeshLatencyAnomaly` | Recent median latency exceeds both the relative and absolute increases over the historical median. Pairs without `minHistory` of data are skipped. | Compare routes and link utilization with the baseline. |
| `NetcheckMeshLatencyCeiling` | A protocol’s round-trip time exceeds the fixed limit. | Recheck the path with that protocol. |
| `NetcheckMeshBandwidthDrop` | Measured throughput falls below a fraction of its historical median. | Check competing traffic and CPU pressure. |
| `NetcheckMeshBandwidthFloor` | Throughput falls below the configured bits per second. | Check link load and the test byte cap. |
| `NetcheckDnsPoisoned` | A current or recent answer matches a poisoned range. | Move to a clean upstream resolver and flush affected caches. |
| `NetcheckDnsClusterResolverDown` | Every query through a system resolver failed on one node and mode. | Check the pod’s resolver configuration and cluster DNS reachability. |
| `NetcheckDnsExternalResolverDown` | Every query to a configured resolver address failed on one node and mode. | Test the configured address, port and transport. |
| `NetcheckDnsAnswerMismatch` | A usable response is empty or unexpected without evidence of poisoning. | Compare the returned records with expected ranges. |
| `NetcheckEndpointsDown` | The configured share of probers fails for an endpoint and IP family. | Check the endpoint and ingress health. |
| `NetcheckEndpointsPartiallyDown` | Some probers fail and no down level applies. | Compare routes from working and failing nodes. |
| `NetcheckEndpointsTlsExpiry` | A certificate in the served chain is near or past expiry. | Inspect the chain and renew the affected certificate. |
| `NetcheckReputationUnexpectedIp` | A public egress IP falls outside the expected ranges. | Verify NAT and the node’s expected IPs. |
| `NetcheckReputationIpChanged` | A public egress IP changed during the window. | Check recent routing and NAT changes. |
| `NetcheckReputationListed` | A provider reports a non-policy listing. | Investigate outbound traffic and the listing reason. |
| `NetcheckReputationPolicyListed` | A provider lists the address under a policy category. | Review the provider’s policy for the range. |
| `NetcheckReputationStale` | IP lookup or provider checks have never succeeded or are too old. | Check connectivity, credentials and rate limits. |
| `NetcheckProberMissing` | A peer is known but has no build series for that mode, or all probers disappeared. | Check DaemonSet placement, pod health and scrape discovery. |
| `NetcheckNodeNotReady` | Kubernetes reports a node as unready or unknown. | Inspect node conditions and kubelet events. |
| `NetcheckNodeDiskFree` | Available filesystem space falls below the limit. | Identify growing files on the affected mount. |
| `NetcheckNodeMemoryAvailable` | Available memory falls below the limit. | Check the largest memory consumers. |
| `NetcheckWorkloadsCrashLooping` | A container repeatedly enters CrashLoopBackOff. | Read its previous logs and termination reason. |
| `NetcheckWorkloadsReplicasMissing` | A Deployment, StatefulSet or DaemonSet has fewer available or ready replicas than desired. | Check rollout status and scheduling events. |
| `NetcheckCorednsDown` | No matching CoreDNS scrape target is up. | Check DNS pods and target discovery. |
| `NetcheckCorednsServfail` | The share of DNS responses with SERVFAIL exceeds the limit. | Inspect CoreDNS logs and test upstream resolvers. |

## Comparing pod and node paths

Enable `alerts.groups.mesh.rules.podPathDown.enabled` with both modes enabled and
`mesh.runIn: both`. The default warning waits five minutes. Missing measurements
on either path do not qualify. The rule ignores ICMP unless it is the only protocol.
The mesh-wide outage condition suppresses these per-path alerts in the affected
cluster, mode and IP family. With the mesh-wide rule disabled, each failing direction
and protocol can alert independently. Use a shared `cluster` label when evaluating multiple clusters together.
