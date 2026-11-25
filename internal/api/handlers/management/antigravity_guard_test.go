package management

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestAntigravityInternalAPICallRefused(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	h := &Handler{}
	router.POST("/v0/management/api-call", h.APICall)
	targets := []string{
		"https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary",
		"https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:loadCodeAssist",
		"https://cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels",
	}
	for _, target := range targets {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v0/management/api-call",
			strings.NewReader(`{"method":"GET","url":"`+target+`"}`))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: api-call = %d %s, want 403", target, rec.Code, rec.Body.String())
		}
	}
}

func TestAntigravityInternalURL(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary", true},
		{"https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", true},
		{"https://daily-cloudcode-pa.googleapis.com/v1internal", false},
		{"https://www.googleapis.com/oauth2/v2/userinfo", false},
		{"https://example.com/v1internal:retrieveUserQuotaSummary", false},
	}
	for _, tc := range cases {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := isAntigravityInternalURL(u); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.raw, got, tc.want)
		}
	}
}
