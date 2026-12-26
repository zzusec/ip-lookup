package sources

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/zzusec/ip-lookup/internal/model"
)

// Set is the configured list of providers plus their shared cache.
type Set struct {
	Providers []*Provider
	Client    *Client
	cache     *cache
	mu        sync.Mutex // guards calls
	calls     map[string]*call
}

var errTimeout = errors.New("timed out")

func NewSet(c *Client, providers []*Provider) *Set {
	return &Set{Providers: providers, Client: c, cache: newCache(4000), calls: map[string]*call{}}
}

// Run queries every applicable provider of one phase concurrently and waits
// for all of them, each bounded by its own timeout and by ctx.
func (s *Set) Run(ctx context.Context, q Query, o *Out, after bool) []model.Source {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var out []model.Source
	for _, p := range s.Providers {
		if p.After != after || (p.V4Only && !q.Addr.Unmap().Is4()) || (p.NeedASN && q.ASN == 0) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			st := s.one(ctx, p, q, o)
			mu.Lock()
			out = append(out, st)
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Set) one(ctx context.Context, p *Provider, q Query, o *Out) (st model.Source) {
	start := time.Now()
	st = model.Source{Name: p.Name, Kind: p.Kind, Status: "ok", ReputationSource: reputationSource(p.Name) && !p.Optional}
	defer func() {
		if r := recover(); r != nil { // a malformed answer must not take the request down
			st.Status, st.Error = "error", "internal error while parsing"
		}
		st.Ms = time.Since(start).Milliseconds()
	}()
	key := p.Name + "|" + q.Addr.String()
	if p.Key != nil {
		key = p.Name + "|" + p.Key(q)
	}
	raw, hit := s.cache.get(key)
	if hit {
		st.Cached = true
	} else {
		var err error
		if p.Merge {
			raw, err = s.merged(ctx, p, q, key)
		} else {
			raw, err = s.fetch(ctx, p, q, key)
		}
		switch {
		case errors.Is(err, ErrNotFound):
			st.Status = "empty"
			return st
		case errors.Is(err, ErrQuota):
			st.Status = "quota"
			return st
		case errors.Is(err, errTimeout):
			st.Status, st.Error = "timeout", "timed out after "+time.Since(start).Round(100*time.Millisecond).String()
			return st
		case err != nil:
			st.Status, st.Error = "error", err.Error()
			return st
		}
	}
	if raw == nil {
		st.Status = "empty"
		return st
	}
	if err := p.Apply(o, q, raw); err != nil {
		if errors.Is(err, ErrNotFound) {
			st.Status = "empty"
		} else {
			st.Status, st.Error = "error", err.Error()
		}
	} else {
		st.Note = o.Hints()["source_note:"+p.Name]
		if reputationSource(p.Name) {
			st.Reputation = reputationData(p.Name, raw, q.Addr)
			st.ReputationSource = st.ReputationSource || st.Reputation
		}
	}
	return st
}

// fetch spends one request of p's budget and caches the answer under key.
func (s *Set) fetch(ctx context.Context, p *Provider, q Query, key string) ([]byte, error) {
	if !p.Limit.Take() {
		return nil, ErrQuota
	}
	tmo := p.Timeout
	if tmo == 0 {
		tmo = 6 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, tmo)
	defer cancel()
	raw, err := p.Fetch(ctx, s.Client, q)
	switch {
	case err == nil:
		s.cache.put(key, raw, ttl(p))
	case errors.Is(err, ErrNotFound):
		s.cache.put(key, nil, ttl(p)/4)
	case errors.Is(err, ErrQuota):
		p.Limit.Block(0)
	case ctx.Err() != nil:
		return nil, errTimeout
	}
	return raw, err
}

type call struct {
	done chan struct{}
	raw  []byte
	err  error
}

// merged lets concurrent lookups of one key share a single upstream request.
// The request outlives a visitor who leaves, so its answer is still cached.
func (s *Set) merged(ctx context.Context, p *Provider, q Query, key string) ([]byte, error) {
	s.mu.Lock()
	c := s.calls[key]
	if c == nil {
		if raw, ok := s.cache.get(key); ok { // answered since the caller looked
			s.mu.Unlock()
			return raw, nil
		}
		c = &call{done: make(chan struct{}), err: errors.New("internal error while fetching")}
		s.calls[key] = c
		go func() {
			defer func() {
				recover() // keeps c.err
				s.mu.Lock()
				delete(s.calls, key)
				s.mu.Unlock()
				close(c.done)
			}()
			c.raw, c.err = s.fetch(context.WithoutCancel(ctx), p, q, key)
		}()
	}
	s.mu.Unlock()
	select {
	case <-c.done:
		return c.raw, c.err
	case <-ctx.Done():
		return nil, errTimeout
	}
}

func ttl(p *Provider) time.Duration {
	if p.TTL == 0 {
		return 6 * time.Hour
	}
	return p.TTL
}

// Report lists providers with their budgets for /api/sources.
func (s *Set) Report() []model.OnlineSource {
	out := make([]model.OnlineSource, 0, len(s.Providers))
	for _, p := range s.Providers {
		os := model.OnlineSource{Name: p.Name, Homepage: p.Homepage, Keyed: p.Keyed}
		if p.Limit != nil {
			os.Quota = p.Limit.Label
			used, until := p.Limit.State()
			os.Used = used
			if !until.IsZero() {
				os.Blocked = until.UTC().Format(time.RFC3339)
			}
		}
		out = append(out, os)
	}
	return out
}
