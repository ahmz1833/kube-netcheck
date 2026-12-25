package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	mdns "github.com/miekg/dns"
)

const resolvConf = "/etc/resolv.conf"

// Servers returns address, or the nameservers of resolv.conf if it is empty.
func Servers(address string) ([]string, error) {
	return serversFrom(address, resolvConf)
}

func serversFrom(address, path string) ([]string, error) {
	if address != "" {
		return []string{address}, nil
	}
	conf, err := mdns.ClientConfigFromFile(path)
	if err != nil {
		return nil, err
	}
	if len(conf.Servers) == 0 {
		return nil, fmt.Errorf("%s lists no nameservers", path)
	}
	servers := make([]string, len(conf.Servers))
	for i, s := range conf.Servers {
		servers[i] = net.JoinHostPort(s, conf.Port)
	}
	return servers, nil
}

// Exchange asks each server in turn until one responds, sharing timeout between them.
// Truncated UDP responses are retried over TCP.
func Exchange(ctx context.Context, protocol string, servers []string, name string, qtype uint16, timeout time.Duration) (*mdns.Msg, time.Duration, error) {
	msg := new(mdns.Msg)
	msg.SetQuestion(mdns.Fqdn(name), qtype)
	msg.SetEdns0(1232, false)

	var errs error
	for _, server := range servers {
		client := &mdns.Client{Net: protocol, Timeout: timeout / time.Duration(len(servers))}
		resp, rtt, err := client.ExchangeContext(ctx, msg, server)
		if err == nil && resp.Truncated && protocol == "udp" {
			client.Net = "tcp"
			resp, rtt, err = client.ExchangeContext(ctx, msg, server)
		}
		if err == nil {
			return resp, rtt, nil
		}
		errs = errors.Join(errs, err)
	}
	return nil, 0, errs
}
