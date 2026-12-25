package reputation

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/ahmz1833/kube-netcheck/internal/config"
)

const maxResponse = 1 << 20

type httpAPI struct {
	cfg    config.HTTPProvider
	client *http.Client
}

func (httpAPI) supports(config.Family) bool { return true }

func (h httpAPI) check(ctx context.Context, ip netip.Addr) (outcome, error) {
	target := strings.ReplaceAll(h.cfg.URL, "{ip}", url.QueryEscape(ip.String()))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return outcome{}, err
	}
	for name, value := range h.cfg.Headers {
		req.Header.Set(name, value)
	}
	for name, env := range h.cfg.HeadersFromEnv {
		req.Header.Set(name, os.Getenv(env))
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return outcome{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return outcome{}, fmt.Errorf("unexpected status %s", resp.Status)
	}
	var body any
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(&body); err != nil {
		return outcome{}, err
	}
	score, err := number(body, h.cfg.ScorePath)
	if err != nil {
		return outcome{}, err
	}
	return outcome{score: &score, listed: map[string]bool{defaultCategory: score > h.cfg.ListedAbove}}, nil
}

// number follows a dotted path through JSON objects and arrays. Booleans count as 0 or 1.
func number(v any, path string) (float64, error) {
	for key := range strings.SplitSeq(path, ".") {
		switch node := v.(type) {
		case map[string]any:
			v = node[key]
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i >= len(node) {
				return 0, fmt.Errorf("no element %q in scorePath %s", key, path)
			}
			v = node[i]
		default:
			v = nil
		}
	}
	switch v := v.(type) {
	case float64:
		return v, nil
	case bool:
		if v {
			return 1, nil
		}
		return 0, nil
	case string:
		return strconv.ParseFloat(v, 64)
	}
	return 0, fmt.Errorf("scorePath %s is not a number", path)
}
