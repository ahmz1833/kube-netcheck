package bandwidth

import "sync"

// Gate allows one test at a time on this node, whether it sends or receives. A test holds the
// gates of both nodes, so no two tests share a node.
type Gate struct {
	mu   sync.Mutex
	held bool
}

func (g *Gate) TryAcquire() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.held {
		return false
	}
	g.held = true
	return true
}

func (g *Gate) Release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held = false
}
