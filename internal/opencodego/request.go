package opencodego

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/httptransport"
)

// WithSession makes every upstream request sent with ctx carry sessionID in
// x-opencode-session, or no such header when sessionID is empty. The header
// is set on the wire, after the request's configured headers, so it replaces
// a value the entry's headers would copy from the client. A transport
// decorator already on ctx keeps wrapping the connection.
func WithSession(ctx context.Context, sessionID string) context.Context {
	parent := ctx
	return httptransport.WithDecorator(ctx, func(next http.RoundTripper) http.RoundTripper {
		next = httptransport.Decorate(parent, &http.Client{Transport: next}).Transport
		return sessionTransport{next: next, sessionID: sessionID}
	})
}

type sessionTransport struct {
	next      http.RoundTripper
	sessionID string
}

func (t sessionTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	if t.sessionID != "" {
		out.Header.Set(SessionHeader, t.sessionID)
	} else {
		out.Header.Del(SessionHeader)
	}
	return t.next.RoundTrip(out)
}

// IsUsageLimitRefusal reports whether an upstream error is Go's refusal for
// an exhausted usage window, {"type":"error","error":{"type":"GoUsageLimitError",…}},
// rather than another 429 such as a throttle.
func IsUsageLimitRefusal(err error) bool {
	return err != nil && ojson.Get(err.Error(), "error.type").String() == "GoUsageLimitError"
}

// LimitError refuses a paid model on a credential whose usage window is
// exhausted. It is a 429 whose cooldown lasts until the window resets, so the
// credential sits out until then and others take its requests.
type LimitError struct {
	// Until is when the exhausted window resets.
	Until time.Time
	// RetryIn is the cooldown, Until less the time of the refusal.
	RetryIn time.Duration
	// Cause is Go's own refusal, when there was one.
	Cause error
}

// NewLimitError returns the refusal for a credential limited until until.
func NewLimitError(until, now time.Time, cause error) *LimitError {
	return &LimitError{Until: until, RetryIn: max(until.Sub(now), 0), Cause: cause}
}

func (e *LimitError) Error() string {
	if e.Cause != nil {
		return e.Cause.Error()
	}
	return fmt.Sprintf(`{"type":"error","error":{"type":"GoUsageLimitError","message":"OpenCode Go usage limit reached until %s"}}`,
		e.Until.UTC().Format(time.RFC3339))
}

// StatusCode reports 429 Too Many Requests.
func (e *LimitError) StatusCode() int { return http.StatusTooManyRequests }

// RetryAfter is the cooldown until the window resets.
func (e *LimitError) RetryAfter() *time.Duration {
	retryIn := e.RetryIn
	return &retryIn
}

func (e *LimitError) Unwrap() error { return e.Cause }
