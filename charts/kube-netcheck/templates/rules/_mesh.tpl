{{- define "netcheck.rules.mesh" -}}
{{- $mesh := .values.mesh -}}
{{- $pair := "cluster, mode, family, source_node, target_node" -}}
{{- $protocols := without $mesh.protocols "icmp" | default $mesh.protocols -}}
{{- $filter := printf "protocol=~%q" (join "|" $protocols) -}}
{{- $up := include "netcheck.metric" (list . "netcheck_mesh_peer_up" $filter) -}}
{{- $working := printf "max by (%s) (%s)" $pair $up -}}
{{- $failed := printf "(%s == bool 0)" $working -}}
{{- $uncovered := printf "(%s == 0)" $working -}}
{{- $meshDown := "" -}}
{{- if $protocols -}}
  {{- $scope := "cluster, mode, family" -}}
  {{- range $severity, $level := include "netcheck.levels" (list .rules.down .rules.down.levels) | fromYaml -}}
    {{- $expr := printf "avg by (%s) (%s) >= %v\nand count by (%s) (max by (%s, source_node) (%s) == 1) >= %v" $scope $failed $level.threshold $scope $scope $failed $level.minNodes -}}
    {{- $meshDown = printf "%s\nunless on (%s) (%s)" $meshDown $scope $expr -}}
    {{- include "netcheck.add" (list $ "down" $severity $level $expr "Nodes cannot reach each other ({{ $labels.mode }}, {{ $labels.family }})" "Check that firewalls and network policies allow the prober port between nodes.") -}}
  {{- end -}}
  {{- $uncovered = print $uncovered $meshDown -}}
  {{- range $key, $node := dict "targetUnreachable" "target_node" "sourceIsolated" "source_node" -}}
    {{- $rule := index $.rules $key -}}
    {{- $by := printf "cluster, mode, family, %s" $node -}}
    {{- range $severity, $level := include "netcheck.levels" (list $rule $rule.levels) | fromYaml -}}
      {{- $expr := printf "avg by (%s) (%s) >= %v\nand sum by (%s) (%s) >= %v" $by $failed $level.threshold $by $failed $level.minPeers -}}
      {{- $uncovered = printf "%s\nunless on (%s) (%s)" $uncovered $by $expr -}}
      {{- $expr = print $expr $meshDown -}}
      {{- if eq $key "targetUnreachable" -}}
        {{- include "netcheck.add" (list $ $key $severity $level $expr "Multiple peers cannot reach {{ $labels.target_node }}" "Check the target node and inbound traffic for {{ $labels.mode }} over {{ $labels.family }}.") -}}
      {{- else -}}
        {{- include "netcheck.add" (list $ $key $severity $level $expr "{{ $labels.source_node }} cannot reach multiple peers" "Check outbound routing and filtering for {{ $labels.mode }} over {{ $labels.family }}.") -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $path := "from {{ $labels.source_node }} to {{ $labels.target_node }} ({{ $labels.mode }}, {{ $labels.family }})" -}}
{{- $rtt := include "netcheck.metric" (list . "netcheck_mesh_rtt_seconds") -}}
{{- $speed := include "netcheck.metric" (list . "netcheck_mesh_bandwidth_bytes_per_second") -}}
{{- range $key, $rule := .rules -}}
  {{- range $severity, $level := include "netcheck.levels" (list $rule $rule.levels) | fromYaml -}}
    {{- $args := list $ $key $severity $level -}}
    {{- if and (eq $key "pairUnreachable") $protocols -}}
      {{- include "netcheck.add" (concat $args (list $uncovered (printf "No connectivity %s" $path) "Check the route and firewall between the two peers.")) -}}
    {{- else if and (eq $key "podPathDown") $protocols (eq $mesh.runIn "both") $.values.modes.node.enabled $.values.modes.pod.enabled -}}
      {{- $pods := include "netcheck.metric" (list $ "netcheck_mesh_peer_up" $filter "mode=\"pod\"") -}}
      {{- $nodes := include "netcheck.metric" (list $ "netcheck_mesh_peer_up" $filter "mode=\"node\"") -}}
      {{- $expr := printf "max by (%s, protocol) (%s) == 0\nand on (cluster, family, source_node, target_node, protocol) %s == 1" $pair $pods $nodes -}}
      {{- include "netcheck.add" (concat $args (list (print $expr $meshDown) (printf "{{ $labels.protocol }} failed %s while the node probe succeeded" $path) "Check pod routing, network policies and path MTU.")) -}}
    {{- else if and (eq $key "protocolDown") (gt (len $protocols) 1) -}}
      {{- $expr := printf "%s == 0 and on (%s) %s == 1" $up $pair $working -}}
      {{- include "netcheck.add" (concat $args (list $expr (printf "{{ $labels.protocol }} failed %s" $path) "Other protocols work. Check protocol-specific filtering.")) -}}
    {{- else if and (eq $key "icmpDown") (has "icmp" $mesh.protocols) -}}
      {{- $expr := printf "%s == 0" (include "netcheck.metric" (list $ "netcheck_mesh_peer_up" "protocol=\"icmp\"")) -}}
      {{- if not (has "icmp" $protocols) -}}
        {{- $expr = printf "%s and on (%s) %s == 1" $expr $pair $working -}}
      {{- end -}}
      {{- include "netcheck.add" (concat $args (list $expr (printf "Ping failed %s" $path) "Check whether ICMP echo is allowed.")) -}}
    {{- else if and (eq $key "packetLoss") (has "udp" $mesh.protocols) -}}
      {{- $lost := include "netcheck.metric" (list $ "netcheck_mesh_packets_lost_total") -}}
      {{- $sent := include "netcheck.metric" (list $ "netcheck_mesh_packets_sent_total") -}}
      {{- $udp := include "netcheck.metric" (list $ "netcheck_mesh_peer_up" "protocol=\"udp\"") -}}
      {{- /* Losses during a full outage belong to the reachability alerts; without this every peer of a rebooted node would fire. */ -}}
      {{- $outage := printf "max by (%s) (1 - avg_over_time(%s[%s]))" $pair $udp $rule.window -}}
      {{- $expr := printf "increase(%s[%s]) / increase(%s[%s])\n- on (%s) %s > %v" $lost $rule.window $sent $rule.window $pair $outage $level.threshold -}}
      {{- include "netcheck.add" (concat $args (list $expr (printf "UDP packet loss %s" $path) "Check congestion and interface drop counters.")) -}}
    {{- else if and (eq $key "mtuBlackhole") $mesh.mtu.enabled -}}
      {{- $expr := printf "%s == 1" (include "netcheck.metric" (list $ "netcheck_mesh_mtu_blackhole")) -}}
      {{- include "netcheck.add" (concat $args (list $expr (printf "MTU blackhole %s" $path) "Check path MTU and ICMP errors for payload size {{ $labels.size }}.")) -}}
    {{- else if and (eq $key "latencyAnomaly") $protocols -}}
      {{- $recent := printf "quantile_over_time(0.5, %s[%s])" $rtt $rule.window -}}
      {{- $baseline := printf "quantile_over_time(0.5, %s[%s])" $rtt $rule.baselineWindow -}}
      {{- $expr := printf "%s > %v * %s\nand %s - %s > %v\nand present_over_time(%s[%s] offset %s)" $recent $level.ratio $baseline $recent $baseline $level.minIncreaseSeconds $rtt $rule.baselineWindow $rule.minHistory -}}
      {{- include "netcheck.add" (concat $args (list $expr (printf "Unusual {{ $labels.protocol }} latency %s" $path) "Check for congestion or a route change on this path.")) -}}
    {{- else if and (eq $key "latencyCeiling") $protocols -}}
      {{- include "netcheck.add" (concat $args (list (printf "%s > %v" $rtt $level.threshold) (printf "High {{ $labels.protocol }} latency %s" $path) "Inspect congestion and route changes.")) -}}
    {{- else if and (eq $key "bandwidthDrop") $mesh.bandwidth.enabled -}}
      {{- $expr := printf "%s < %v * quantile_over_time(0.5, %s[%s])" $speed $level.ratio $speed $rule.baselineWindow -}}
      {{- include "netcheck.add" (concat $args (list $expr (printf "Throughput dropped %s" $path) "Compare CPU and link utilization with the baseline.")) -}}
    {{- else if and (eq $key "bandwidthFloor") $mesh.bandwidth.enabled -}}
      {{- include "netcheck.add" (concat $args (list (printf "%s * 8 < %v" $speed $level.bitsPerSecond) (printf "Low throughput %s" $path) "Check link utilization and the bandwidth test byte limit.")) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}
