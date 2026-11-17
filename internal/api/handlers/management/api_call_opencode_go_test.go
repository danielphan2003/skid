package management

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
)

const grokUsageURL = "https://cli-chat-proxy.grok.com/v1/billing?format=credits"

func postAPICall(t *testing.T, router *gin.Engine, index, target string) (int, apiCallResponse, string) {
	t.Helper()
	body := `{"auth_index":"` + index + `","method":"GET","url":"` + target + `","header":{"Authorization":"Bearer $TOKEN$"}}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v0/management/api-call", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	var response apiCallResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &response)
	return rec.Code, response, rec.Body.String()
}

func goIndex(t *testing.T, files []map[string]any, provider string) string {
	t.Helper()
	for _, file := range files {
		if file["provider"] == provider && file["disabled"] == false {
			return file["auth_index"].(string)
		}
	}
	t.Fatalf("no enabled %s account in %v", provider, files)
	return ""
}

func TestOpenCodeGoAsXAIListing(t *testing.T) {
	router, _ := goTestHandler(t)
	if _, files := listFiles(t, router, "/v0/management/auth-files"); len(files) != 2 {
		t.Fatalf("without %s: %d files, want the two Go keys", openCodeGoAsXAIEnv, len(files))
	}

	t.Setenv(openCodeGoAsXAIEnv, "1")
	body, files := listFiles(t, router, "/v0/management/auth-files")
	if len(files) != 8 {
		t.Fatalf("files = %d, want each Go key and its three windows: %s", len(files), body)
	}
	emails := map[string]string{}
	for _, file := range files {
		if file["provider"] != "xai" {
			continue
		}
		id, _ := file["id"].(string)
		index, _ := file["auth_index"].(string)
		if !strings.Contains(id, ":xai:") || !strings.Contains(index, openCodeGoXAIIndexSeparator) {
			t.Fatalf("xai entry %v", file)
		}
		emails[file["email"].(string)] = index
	}
	for _, want := range []string{"OpenCode Go 5h", "OpenCode Go weekly", "OpenCode Go monthly", "OpenCode Go 2 5h", "OpenCode Go 2 monthly"} {
		if _, ok := emails[want]; !ok {
			t.Fatalf("no %q in xai emails %v", want, emails)
		}
	}
	if len(emails) != 6 {
		t.Fatalf("xai emails = %v, want six distinct", emails)
	}
	if strings.Contains(body, testGoKey) {
		t.Fatalf("auth-files leaked a key: %s", body)
	}
	if _, v8 := listFiles(t, router, "/v8/management/credentials"); len(v8) != 0 {
		t.Fatalf("v8 credentials listed %v", v8)
	}
}

func xaiIndex(t *testing.T, files []map[string]any, email string) string {
	t.Helper()
	for _, file := range files {
		if file["provider"] == "xai" && file["email"] == email {
			return file["auth_index"].(string)
		}
	}
	t.Fatalf("no xai account %q in %v", email, files)
	return ""
}

// T3 reads an xai account's usage from Grok's billing URL. For a Go window's
// account skid answers it from Go's usage endpoint, in Grok's shape, and never
// sends the key to Grok.
func TestOpenCodeGoAsXAIGrokUsage(t *testing.T) {
	var gotAuth, gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.Path
		_, _ = w.Write([]byte(`{"usage":{"rolling":{"status":"ok","percent":2,"resetsAt":"2099-01-01T05:00:00Z"},` +
			`"weekly":{"status":"ok","percent":48,"resetsAt":"2099-01-05T00:00:00Z"},` +
			`"monthly":{"status":"ok","percent":45,"resetsAt":"2099-01-20T00:00:00Z"}}}`))
	}))
	defer upstream.Close()
	t.Setenv(openCodeGoAsXAIEnv, "1")
	router, _ := goTestHandler(t, upstream.URL+"/inference/go/openai/v1")
	_, files := listFiles(t, router, "/v0/management/auth-files")

	cases := []struct {
		email, periodType, start, end string
		percent                       float64
	}{
		{"OpenCode Go 5h", "USAGE_PERIOD_TYPE_ROLLING", "2099-01-01T00:00:00Z", "2099-01-01T05:00:00Z", 2},
		{"OpenCode Go weekly", "USAGE_PERIOD_TYPE_WEEKLY", "2098-12-29T00:00:00Z", "2099-01-05T00:00:00Z", 48},
		{"OpenCode Go monthly", "USAGE_PERIOD_TYPE_MONTHLY", "2098-12-20T00:00:00Z", "2099-01-20T00:00:00Z", 45},
	}
	for _, tc := range cases {
		gotAuth, gotPath = "", ""
		code, response, raw := postAPICall(t, router, xaiIndex(t, files, tc.email), grokUsageURL)
		if code != http.StatusOK || response.StatusCode != http.StatusOK {
			t.Fatalf("%s: api-call = %d %s", tc.email, code, raw)
		}
		if gotAuth != "Bearer "+testGoKey || gotPath != "/zen/go/v1/usage" {
			t.Fatalf("%s: Go usage request: %q %q", tc.email, gotAuth, gotPath)
		}
		var grok struct {
			Config struct {
				CreditUsagePercent float64 `json:"creditUsagePercent"`
				CurrentPeriod      struct {
					Type, Start, End string
				} `json:"currentPeriod"`
			} `json:"config"`
		}
		if errDecode := json.Unmarshal([]byte(response.Body), &grok); errDecode != nil {
			t.Fatalf("decode %s: %v", response.Body, errDecode)
		}
		period := grok.Config.CurrentPeriod
		if grok.Config.CreditUsagePercent != tc.percent || period.Type != tc.periodType || period.Start != tc.start || period.End != tc.end {
			t.Fatalf("%s: grok usage = %s", tc.email, response.Body)
		}
	}
}

// A window's xai account answers only Grok's usage request; the key behind it
// is never sent anywhere else, and without the switch the account is unknown.
func TestOpenCodeGoXAIAccountOnlyAnswersGrokUsage(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	t.Setenv(openCodeGoAsXAIEnv, "1")
	router, _ := goTestHandler(t)
	_, files := listFiles(t, router, "/v0/management/auth-files")
	index := xaiIndex(t, files, "OpenCode Go weekly")

	if code, _, raw := postAPICall(t, router, index, other.URL+"/steal"); code != http.StatusBadRequest {
		t.Fatalf("api-call = %d %s, want 400", code, raw)
	}
	// The key's own index on Grok's URL is just another host.
	if code, _, raw := postAPICall(t, router, goIndex(t, files, OpenCodeGoAuthFileProvider), grokUsageURL); code != http.StatusBadRequest {
		t.Fatalf("Go key on Grok's URL = %d %s, want 400", code, raw)
	}
	t.Setenv(openCodeGoAsXAIEnv, "")
	if code, _, raw := postAPICall(t, router, index, other.URL+"/steal"); code != http.StatusBadRequest {
		t.Fatalf("without the switch: api-call = %d %s, want 400", code, raw)
	}
	if hit {
		t.Fatal("a Go key was sent to another host")
	}
}

func TestOpenCodeGoKeyReachesOnlyItsHost(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	router, _ := goTestHandler(t) // Go's host is opencode.ai
	_, files := listFiles(t, router, "/v0/management/auth-files")
	index := goIndex(t, files, OpenCodeGoAuthFileProvider)

	// Without the switch, Grok's URL is just another host.
	for _, target := range []string{other.URL + "/steal", grokUsageURL} {
		if code, _, raw := postAPICall(t, router, index, target); code != http.StatusBadRequest {
			t.Fatalf("%s: api-call = %d %s, want 400", target, code, raw)
		}
	}
	if hit {
		t.Fatal("a Go key was sent to another host")
	}
}
