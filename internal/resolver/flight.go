package resolver

import (
	"context"
	"sync"
	"time"
)

const defaultFlightTimeout = 6 * time.Second

type flightCall[T any] struct {
	done chan struct{}
	val  T
	err  error
}

// flightGroup coalesces concurrent calls for the same key so a cache miss storm triggers
// only one upstream lookup. A single caller canceling its context does not abort the shared
// lookup for other waiting callers.
type flightGroup[T any] struct {
	mu    sync.Mutex
	calls map[string]*flightCall[T]
}

func (g *flightGroup[T]) Do(ctx context.Context, key string, fn func(context.Context) (T, error)) (val T, coalesced bool, err error) {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = map[string]*flightCall[T]{}
	}
	if c, ok := g.calls[key]; ok {
		g.mu.Unlock()
		select {
		case <-c.done:
			return c.val, true, c.err
		case <-ctx.Done():
			var zero T
			return zero, true, ctx.Err()
		}
	}
	c := &flightCall[T]{done: make(chan struct{})}
	g.calls[key] = c
	g.mu.Unlock()

	go func() {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultFlightTimeout)
		defer cancel()
		c.val, c.err = fn(fctx)
		g.mu.Lock()
		delete(g.calls, key)
		g.mu.Unlock()
		close(c.done)
	}()

	select {
	case <-c.done:
		return c.val, false, c.err
	case <-ctx.Done():
		var zero T
		return zero, false, ctx.Err()
	}
}
