// Package server exposes metrics, health and the endpoints that peers probe.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/errgroup"

	"github.com/ahmz1833/kube-netcheck/internal/echo"
)

type Server struct {
	mux       *http.ServeMux
	ready     atomic.Bool
	listeners []net.Listener
	packets   []net.PacketConn
}

// Listen binds TCP and UDP to each address only, so that a host-network prober is not
// reachable on the node's other interfaces.
func Listen(ctx context.Context, addrs []netip.Addr, port uint16, reg *prometheus.Registry) (*Server, error) {
	s := &Server{mux: http.NewServeMux()}
	var lc net.ListenConfig
	for _, a := range addrs {
		target := netip.AddrPortFrom(a, port).String()
		l, err := lc.Listen(ctx, "tcp", target)
		if err != nil {
			s.close()
			return nil, err
		}
		s.listeners = append(s.listeners, l)
		p, err := lc.ListenPacket(ctx, "udp", target)
		if err != nil {
			s.close()
			return nil, err
		}
		s.packets = append(s.packets, p)
	}
	if len(s.listeners) == 0 {
		return nil, errors.New("no addresses to listen on")
	}
	s.mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	s.mux.HandleFunc("GET /healthz", ok)
	s.mux.HandleFunc("GET /ping", ok)
	s.mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if !s.ready.Load() {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		ok(w, r)
	})
	return s, nil
}

func ok(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") }

func (s *Server) Mux() *http.ServeMux { return s.mux }

func (s *Server) SetReady() { s.ready.Store(true) }

// Serve runs until ctx ends or a listener fails.
func (s *Server) Serve(ctx context.Context) error {
	srv := &http.Server{
		Handler: s.mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute,
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
	g, ctx := errgroup.WithContext(ctx)
	for _, l := range s.listeners {
		g.Go(func() error {
			if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		})
	}
	for _, p := range s.packets {
		g.Go(func() error { return echo.Serve(ctx, p) })
	}
	g.Go(func() error {
		<-ctx.Done()
		return srv.Close()
	})
	return g.Wait()
}

func (s *Server) close() {
	for _, l := range s.listeners {
		l.Close()
	}
	for _, p := range s.packets {
		p.Close()
	}
}
