package controller

import (
	"context"
	"sync"
)

// warningSink collects the API warnings of the requests made with one context.
type warningSink struct {
	mu       sync.Mutex
	messages []string
}

func (s *warningSink) add(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.messages = append(s.messages, text)
}

// Messages returns the collected warnings.
func (s *warningSink) Messages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.messages...)
}

type warningSinkKey struct{}

// withWarningSink returns a context whose requests record their API warnings
// in the returned sink. client-go passes each request's context to the
// warning handler, so a sink ties warnings to one dry-run.
func withWarningSink(ctx context.Context) (context.Context, *warningSink) {
	s := &warningSink{}
	return context.WithValue(ctx, warningSinkKey{}, s), s
}

// contextWarningHandler implements rest.WarningHandlerWithContext. It sends
// each RFC 7234 code-299 warning to the sink in the request context and drops
// warnings sent without one.
type contextWarningHandler struct{}

func (contextWarningHandler) HandleWarningHeaderWithContext(ctx context.Context, code int, _ string, text string) {
	if code != 299 || text == "" {
		return
	}
	if s, ok := ctx.Value(warningSinkKey{}).(*warningSink); ok {
		s.add(text)
	}
}
