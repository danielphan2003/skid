package opencodego

import (
	"errors"
	"testing"
)

func TestIsUsageLimitRefusal(t *testing.T) {
	for body, want := range map[string]bool{
		`{"type":"error","error":{"type":"GoUsageLimitError","message":"Go usage limit exceeded"}}`:          true,
		`{"type":"error","error":{"type":"FreeUsageLimitError","message":"Rate limit exceeded."}}`:           false,
		`{"type":"error","error":{"type":"rate_limit","message":"not a GoUsageLimitError, just throttled"}}`: false,
		`GoUsageLimitError`: false,
		``:                  false,
	} {
		if got := IsUsageLimitRefusal(errors.New(body)); got != want {
			t.Errorf("IsUsageLimitRefusal(%s) = %v, want %v", body, got, want)
		}
	}
	if IsUsageLimitRefusal(nil) {
		t.Error("IsUsageLimitRefusal(nil) = true")
	}
}
