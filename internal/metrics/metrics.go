// Package metrics defines every exported series.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

const namespace = "netcheck"

type Metrics struct {
	Registry *prometheus.Registry

	BuildInfo *prometheus.GaugeVec

	Peers            prometheus.Gauge
	PeerUp           *prometheus.GaugeVec
	RTT              *prometheus.GaugeVec
	PeerFailures     *prometheus.CounterVec
	Jitter           *prometheus.GaugeVec
	PacketsSent      *prometheus.CounterVec
	PacketsLost      *prometheus.CounterVec
	MTUOK            *prometheus.GaugeVec
	MTUBlackhole     *prometheus.GaugeVec
	Bandwidth        *prometheus.GaugeVec
	BandwidthSuccess *prometheus.GaugeVec

	DNSUp            *prometheus.GaugeVec
	DNSAnswerOK      *prometheus.GaugeVec
	DNSPoisoned      *prometheus.GaugeVec
	DNSPoisonedTotal *prometheus.CounterVec
	DNSRTT           *prometheus.GaugeVec
	DNSResponses     *prometheus.CounterVec

	EndpointUp          *prometheus.GaugeVec
	EndpointDuration    *prometheus.GaugeVec
	EndpointStatus      *prometheus.GaugeVec
	EndpointTLSNotAfter *prometheus.GaugeVec

	EgressIP          *prometheus.GaugeVec
	EgressExpected    *prometheus.GaugeVec
	EgressChanges     *prometheus.CounterVec
	EgressSuccess     *prometheus.GaugeVec
	ReputationListed  *prometheus.GaugeVec
	ReputationScore   *prometheus.GaugeVec
	ReputationSuccess *prometheus.GaugeVec
}

// New registers all metrics. Probes pass only the variable labels; node and mode are fixed
// for the life of the process.
func New(node, mode string) *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	source := factory{prometheus.WrapRegistererWith(prometheus.Labels{"source_node": node, "mode": mode}, reg)}
	local := factory{prometheus.WrapRegistererWith(prometheus.Labels{"node": node, "mode": mode}, reg)}
	egress := factory{prometheus.WrapRegistererWith(prometheus.Labels{"node": node}, reg)}

	pair := []string{"target_node", "family"}
	protocol := append(pair[:2:2], "protocol")
	size := append(pair[:2:2], "size")
	query := []string{"resolver", "query", "type"}
	target := []string{"target", "family"}
	list := []string{"family", "provider", "list"}

	return &Metrics{
		Registry:  reg,
		BuildInfo: local.gauge("build_info", "Build of the running prober.", "version", "revision"),

		Peers:            local.gauge("mesh_peers", "Peers currently probed.").WithLabelValues(),
		PeerUp:           source.gauge("mesh_peer_up", "Whether the peer answered the last probe.", protocol...),
		RTT:              source.gauge("mesh_rtt_seconds", "Round-trip time of the last successful probe.", protocol...),
		PeerFailures:     source.counter("mesh_failures_total", "Failed probes.", protocol...),
		Jitter:           source.gauge("mesh_jitter_seconds", "Mean difference between consecutive UDP round trips.", pair...),
		PacketsSent:      source.counter("mesh_packets_sent_total", "UDP probe packets sent.", pair...),
		PacketsLost:      source.counter("mesh_packets_lost_total", "UDP probe packets without a reply.", pair...),
		MTUOK:            source.gauge("mesh_mtu_ok", "Whether an unfragmented packet of this size arrived.", size...),
		MTUBlackhole:     source.gauge("mesh_mtu_blackhole", "Whether packets of this size vanish without an ICMP error while small ones pass.", size...),
		Bandwidth:        source.gauge("mesh_bandwidth_bytes_per_second", "TCP throughput measured by the receiver.", pair...),
		BandwidthSuccess: source.gauge("mesh_bandwidth_last_success_timestamp_seconds", "Last completed bandwidth test.", pair...),

		DNSUp:            local.gauge("dns_up", "Whether the resolver gave a usable response.", query...),
		DNSAnswerOK:      local.gauge("dns_answer_ok", "Whether the answer has records, is not poisoned and matches expectations.", query...),
		DNSPoisoned:      local.gauge("dns_poisoned", "Whether the last answer was in a poisoned range.", query...),
		DNSPoisonedTotal: local.counter("dns_poisoned_total", "Poisoned answers.", append(query[:3:3], "cidr")...),
		DNSRTT:           local.gauge("dns_rtt_seconds", "Duration of the last answered query.", query...),
		DNSResponses:     local.counter("dns_responses_total", "Responses by code.", append(query[:3:3], "rcode")...),

		EndpointUp:          local.gauge("endpoint_up", "Whether the endpoint passed every check.", target...),
		EndpointDuration:    local.gauge("endpoint_duration_seconds", "Duration of the last check.", target...),
		EndpointStatus:      local.gauge("endpoint_status_code", "Last HTTP status, 0 without a response.", target...),
		EndpointTLSNotAfter: local.gauge("endpoint_tls_not_after_timestamp_seconds", "Earliest expiry in the served certificate chain.", target...),

		EgressIP:          egress.gauge("egress_ip_info", "Current public egress IP.", "family", "ip"),
		EgressExpected:    egress.gauge("egress_ip_expected", "Whether the egress IP is in expectedIps.", "family"),
		EgressChanges:     egress.counter("egress_ip_changes_total", "Egress IP changes seen since start.", "family"),
		EgressSuccess:     egress.gauge("egress_ip_last_success_timestamp_seconds", "Last successful IP lookup, 0 if never.", "family"),
		ReputationListed:  egress.gauge("reputation_listed", "Whether the egress IP is listed.", append(list[:3:3], "category")...),
		ReputationScore:   egress.gauge("reputation_score", "Score reported by the provider.", "family", "provider"),
		ReputationSuccess: egress.gauge("reputation_last_success_timestamp_seconds", "Last successful check, 0 if never.", list...),
	}
}

type factory struct{ prometheus.Registerer }

func (f factory) gauge(name, help string, labels ...string) *prometheus.GaugeVec {
	v := prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: namespace, Name: name, Help: help}, labels)
	f.MustRegister(v)
	return v
}

func (f factory) counter(name, help string, labels ...string) *prometheus.CounterVec {
	v := prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: name, Help: help}, labels)
	f.MustRegister(v)
	return v
}

func Bool(ok bool) float64 {
	if ok {
		return 1
	}
	return 0
}

type partialDeleter interface {
	DeletePartialMatch(prometheus.Labels) int
}

func (m *Metrics) DeletePair(target, family string) {
	labels := prometheus.Labels{"target_node": target, "family": family}
	for _, v := range []partialDeleter{
		m.PeerUp, m.RTT, m.PeerFailures, m.Jitter, m.PacketsSent, m.PacketsLost,
		m.MTUOK, m.MTUBlackhole, m.Bandwidth, m.BandwidthSuccess,
	} {
		v.DeletePartialMatch(labels)
	}
}
