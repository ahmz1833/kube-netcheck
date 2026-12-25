# kube-netcheck

Run network probes from each node’s host network and pod network. Compare the two modes to narrow down routing, firewall, DNS and endpoint failures. The chart requires Kubernetes 1.27 or newer and defaults to Linux on amd64.

## Install

Use a dedicated namespace with no restricting NetworkPolicy. The default host-network DaemonSet requires the Pod Security `privileged` level. Both containers drop all capabilities. Only the host prober with ICMP enabled runs as root and adds `NET_RAW`. Pod ICMP uses unprivileged ping sockets with group 65532.

```sh
kubectl create namespace netcheck
kubectl label namespace netcheck pod-security.kubernetes.io/enforce=privileged
helm upgrade --install netcheck oci://ghcr.io/ahmz1833/charts/kube-netcheck \
  --namespace netcheck
kubectl -n netcheck get daemonsets,pods
```

Keep TCP and UDP port 19427 free on each host. The prober binds both transports even when UDP probing is disabled. Allow TCP and, for UDP probes or UDP MTU checks, UDP between peers. Allow ICMP echo when configured. Restrict access to trusted cluster nodes, pods and metrics scrapers. The TCP port also exposes unauthenticated metrics and health endpoints. In node mode it listens only on the node’s IP, so `kubectl port-forward` works for pod-mode probers but not for node-mode ones; query `http://<node IP>:19427/metrics` from the node itself or another cluster node instead. The chart creates a headless Service for each enabled mode and no NetworkPolicy.

The release ServiceAccount needs `get`, `list` and `watch` on pods in its namespace. The chart grants these permissions by default. To supply your own account and permissions, set `serviceAccount.create: false`, `serviceAccount.name` and `rbac.create: false`.

## Configure

Pass overrides with `-f overrides.yaml` on install or upgrade. See [values.yaml](values.yaml) for all defaults. Each key under `modes.node` or `modes.pod` replaces the corresponding shared DaemonSet setting. The mode port overrides the top-level port. Host networking requires zero rollout surge.

### Limit mesh traffic and disable ping

```yaml
mesh:
  protocols: [udp, tcp, http]
  maxPeers: 10
  mtu:
    protocol: udp
modes:
  pod:
    port: 19428
```

Set `maxPeers: 0` to check every peer. Probe intervals range from 1 second to 1 hour. Bandwidth checks allow up to 24 hours and are disabled by default because they can saturate links. Select one mode with `mesh.bandwidth.runIn` and budget for `maxBytes` per peer and family.

### Change DNS queries and add an endpoint

```yaml
clusterDomain: example.internal
dns:
  queries:
    public: null
    web:
      name: web.example.com.
      types: [A, AAAA]
endpoints:
  targets:
    web:
      type: http
      url: https://web.example.com/health
      expectedStatus: [200]
      alerts:
        down:
          page: {threshold: 0.75, for: 2m}
```

Map entries set to `null` are removed. Only DNS query names are Helm templates. An empty resolver address uses the pod’s resolver configuration. Choose `dns.poisonedCidrs` for your network. The default Kubernetes service query skips poisoning checks because service IPs may overlap those ranges.

### Enable scraping and alerts

Install the matching operator CRDs first. Set the extra labels needed by your monitoring stack’s object selectors.

```yaml
scrape:
  enabled: true
  format: servicemonitor
alerts:
  enabled: true
  format: prometheusrule
  groups:
    mesh:
      rules:
        packetLoss:
          levels:
            warning: null
            page: {threshold: 0.10, for: 5m}
```

For VictoriaMetrics use `scrape.format: vmservicescrape` and `alerts.format: vmrule`. Use the selected operator’s relabeling syntax. Keep `honorLabels` enabled at the operator to retain the prober’s node and mode labels.

Each severity is a level. Remove one with `null` or `enabled: false`. A target’s `alerts.<rule>` replaces all levels for that target and rule. Multiple matching severities can fire together. Use `alerts.selectors.global` for shared matchers such as `cluster="example"`. They apply to every generated metric selector, including cluster vitals. Scope rules to one cluster for complete outage detection with `absent()`. Raw `alerts.extraGroups` pass through unchanged.

Optional `alerts.clusterVitals` uses kube-state-metrics, node_exporter and CoreDNS metrics. Adjust the job and namespace matchers before enabling it. See the [alert reference](https://github.com/ahmz1833/kube-netcheck/blob/main/docs/ALERTS.md).

### Enable egress IP reputation checks

Reputation checks send public IPs to third parties and run only in node mode. Review the configured lookup URLs, blocklists and provider terms first. For HTTP authentication, create a Secret in the release namespace and reference its key.

```yaml
reputation:
  enabled: true
  providers:
    http:
      example:
        enabled: true
        url: "https://example.com/check?ip={ip}"
        secretHeaders:
          Authorization: {secretName: reputation, secretKey: authorization}
        scorePath: data.score
        listedAbove: 50
```

Store the complete header value in the Secret. Restart the node DaemonSet after rotating credentials because Secret-backed environment variables are read at startup.
