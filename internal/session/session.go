package session

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/auth"
	"github.com/prataE/edge-sso-gateway/internal/vault"
)

type Manager struct {
	client *auth.Client
	store  *vault.Store

	mu             sync.Mutex
	current        *Generation
	flight         *flight
	epoch          uint64
	failures       int
	retryAt        time.Time
	failedRevision [32]byte
}

// Each successful refresh publishes a new generation, even if it reused the
// old jar. A late 401 from the old generation then uses the current session.
type Generation struct {
	*auth.State
	revision [32]byte
}

type flight struct {
	done     chan struct{}
	cancel   context.CancelFunc
	epoch    uint64
	revision [32]byte
	state    *Generation
}

func New(client *auth.Client, store *vault.Store) *Manager {
	return &Manager{client: client, store: store}
}

func (m *Manager) Ensure(ctx context.Context, rejected *Generation) (*Generation, int) {
	for {
		m.mu.Lock()
		data, revision, err := m.store.Get(m.client.App.Auth.CredentialRef)
		if err != nil {
			m.current = nil
			m.mu.Unlock()
			return nil, http.StatusBadGateway
		}
		if current := m.current; current != nil && current != rejected &&
			current.revision == revision && m.client.HasAccess(current.State) {
			clear(data)
			m.mu.Unlock()
			return current, 0
		}
		f := m.flight
		epoch := m.epoch
		if f == nil {
			if m.failedRevision != revision {
				m.failures, m.retryAt = 0, time.Time{}
			}
			if time.Now().Before(m.retryAt) {
				clear(data)
				m.mu.Unlock()
				return nil, http.StatusBadGateway
			}
			old := m.current
			m.current = nil
			if old != nil {
				m.client.Logger.Info("session invalidated")
			}
			job, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			f = &flight{done: make(chan struct{}), cancel: cancel, epoch: epoch, revision: revision}
			m.flight = f
			// The shared login outlives a disconnected waiter, up to its own deadline.
			go m.establish(job, f, old, data)
		} else {
			clear(data)
		}
		m.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, http.StatusBadGateway
		case <-f.done:
			m.mu.Lock()
			cleared := m.epoch != epoch
			m.mu.Unlock()
			if cleared {
				return nil, http.StatusBadGateway
			}
			if f.revision != revision || f.epoch != epoch {
				continue
			}
			if f.state == nil {
				return nil, http.StatusBadGateway
			}
			return f.state, 0
		}
	}
}

func (m *Manager) establish(ctx context.Context, f *flight, old *Generation, credential []byte) {
	defer f.cancel()
	defer clear(credential)
	var state *auth.State
	// At most one refresh and one login per flight. Failed flights have capped
	// exponential backoff before another request can start recovery.
	if old != nil && old.revision == f.revision && m.client.Refresh(ctx, old.State) {
		state = old.State
	} else if ctx.Err() == nil {
		state, _ = m.client.Login(ctx, credential)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.epoch == f.epoch {
		if state != nil {
			f.state = &Generation{State: state, revision: f.revision}
			m.current = f.state
			m.failures, m.retryAt = 0, time.Time{}
			if old != nil {
				m.client.Logger.Info("session recovered")
			}
		} else {
			m.failedRevision = f.revision
			m.failures = min(m.failures+1, 6)
			m.retryAt = time.Now().Add(time.Second << (m.failures - 1))
		}
	}
	m.flight = nil
	close(f.done)
}

func (m *Manager) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.epoch++
	m.current = nil
	m.failures, m.retryAt = 0, time.Time{}
	if m.flight != nil {
		m.flight.cancel()
	}
	m.client.Logger.Info("session cleared")
}

func (m *Manager) Inspect() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.flight != nil {
		return "logging-in"
	}
	if m.current != nil && m.client.HasAccess(m.current.State) {
		data, revision, err := m.store.Get(m.client.App.Auth.CredentialRef)
		defer clear(data)
		if err == nil && m.current.revision == revision {
			return "valid"
		}
	}
	return "invalid"
}
