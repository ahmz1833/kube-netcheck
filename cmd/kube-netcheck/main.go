// Command kube-netcheck probes a node's network and exports the results as metrics.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sync/errgroup"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/ahmz1833/kube-netcheck/internal/bandwidth"
	"github.com/ahmz1833/kube-netcheck/internal/config"
	"github.com/ahmz1833/kube-netcheck/internal/discovery"
	"github.com/ahmz1833/kube-netcheck/internal/dns"
	"github.com/ahmz1833/kube-netcheck/internal/endpoints"
	"github.com/ahmz1833/kube-netcheck/internal/mesh"
	"github.com/ahmz1833/kube-netcheck/internal/metrics"
	"github.com/ahmz1833/kube-netcheck/internal/reputation"
	"github.com/ahmz1833/kube-netcheck/internal/server"
)

// Set by the linker.
var (
	version  = "dev"
	revision = "unknown"
)

func main() {
	path := flag.String("config", "/etc/kube-netcheck/config.yaml", "configuration file")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version, revision)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path); err != nil {
		slog.Error("exiting", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path string) error {
	pod, err := podFromEnv()
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: pod.logLevel})))
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}

	m := metrics.New(pod.node, string(pod.mode))
	m.BuildInfo.WithLabelValues(version, revision).Set(1)
	srv, err := server.Listen(ctx, pod.listenAddrs(), pod.port, m.Registry)
	if err != nil {
		return err
	}
	g, ctx := errgroup.WithContext(ctx)

	if cfg.Mesh.Enabled && cfg.Mesh.RunIn.Includes(pod.mode) {
		watcher, err := newWatcher(pod)
		if err != nil {
			return err
		}
		sender := setUpBandwidth(cfg.Mesh.Bandwidth, pod, watcher, srv)
		g.Go(func() error {
			if watcher.Run(ctx) {
				mesh.New(cfg.Mesh, cfg.IPFamilies, pod.node, pod.port, watcher, m, sender).Run(ctx)
			}
			return nil
		})
	}
	if cfg.DNS.Enabled {
		g.Go(func() error {
			dns.New(cfg.DNS, pod.mode, config.FamilyOf(pod.ips[0]), m).Run(ctx)
			return nil
		})
	}
	if cfg.Endpoints.Enabled {
		g.Go(func() error {
			endpoints.New(cfg.Endpoints, cfg.IPFamilies, pod.mode, m).Run(ctx)
			return nil
		})
	}
	if cfg.Reputation.Enabled && pod.mode == config.ModeNode {
		g.Go(func() error {
			reputation.New(cfg.Reputation, cfg.IPFamilies, pod.node, m).Run(ctx)
			return nil
		})
	}

	g.Go(func() error { return srv.Serve(ctx) })
	// Peers and the API server are deliberately not part of readiness: a network fault must
	// not stall a rollout or take the metrics away.
	srv.SetReady()
	slog.Info("started", "version", version, "node", pod.node, "mode", pod.mode, "port", pod.port)
	return g.Wait()
}

// setUpBandwidth returns nil if tests are off in this mode.
func setUpBandwidth(cfg config.Bandwidth, pod *podInfo, watcher *discovery.Watcher, srv *server.Server) *bandwidth.Sender {
	if !cfg.Enabled || !cfg.RunIn.Includes(pod.mode) {
		return nil
	}
	allowed, sources := watcher.HasAddr, pod.ips
	if pod.mode == config.ModePod {
		// Some CNIs masquerade pod traffic, so its source address proves nothing.
		allowed, sources = func(netip.Addr) bool { return true }, nil
	}
	gate := &bandwidth.Gate{}
	bandwidth.NewReceiver(cfg, gate, allowed).Register(srv.Mux())
	return bandwidth.NewSender(cfg, gate, sources)
}

func newWatcher(pod *podInfo) (*discovery.Watcher, error) {
	restConfig, err := rest.InClusterConfig()
	if err != nil {
		return nil, err
	}
	client, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, err
	}
	return discovery.New(client, pod.namespace, pod.selector, pod.node), nil
}

type podInfo struct {
	mode      config.Mode
	node      string
	namespace string
	selector  string
	port      uint16
	ips       []netip.Addr
	logLevel  slog.Level
}

// listenAddrs adds loopback in the pod network, where kubectl port-forward connects.
func (p *podInfo) listenAddrs() []netip.Addr {
	if p.mode == config.ModePod {
		return append(slices.Clone(p.ips), netip.MustParseAddr("127.0.0.1"))
	}
	return p.ips
}

func podFromEnv() (*podInfo, error) {
	p := &podInfo{
		mode: config.Mode(os.Getenv("NETCHECK_MODE")), node: os.Getenv("NODE_NAME"),
		namespace: os.Getenv("POD_NAMESPACE"), selector: os.Getenv("NETCHECK_PEER_SELECTOR"),
	}
	var errs []error
	if p.mode != config.ModeNode && p.mode != config.ModePod {
		errs = append(errs, errors.New("NETCHECK_MODE must be node or pod"))
	}
	for name, value := range map[string]string{"NODE_NAME": p.node, "POD_NAMESPACE": p.namespace, "NETCHECK_PEER_SELECTOR": p.selector} {
		if value == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	port, err := strconv.ParseUint(os.Getenv("NETCHECK_PORT"), 10, 16)
	if err != nil || port == 0 {
		errs = append(errs, errors.New("NETCHECK_PORT must be a port number"))
	}
	p.port = uint16(port)
	for ip := range strings.SplitSeq(os.Getenv("POD_IPS"), ",") {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			errs = append(errs, fmt.Errorf("POD_IPS: %w", err))
			continue
		}
		p.ips = append(p.ips, addr.Unmap())
	}
	if level := os.Getenv("NETCHECK_LOG_LEVEL"); level != "" {
		if err := p.logLevel.UnmarshalText([]byte(level)); err != nil {
			errs = append(errs, fmt.Errorf("NETCHECK_LOG_LEVEL: %w", err))
		}
	}
	return p, errors.Join(errs...)
}
