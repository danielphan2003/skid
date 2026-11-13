package management

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
	if len(files) != 4 {
		t.Fatalf("files = %d, want each Go key twice: %s", len(files), body)
	}
	emails := map[string]bool{}
	for _, file := range files {
		if file["provider"] != "xai" {
			continue
		}
		id, _ := file["id"].(string)
		if !strings.HasSuffix(id, ":xai") || file["auth_index"] == "" {
			t.Fatalf("xai entry %v", file)
		}
		emails[file["email"].(string)] = true
	}
	if !emails["OpenCode Go"] || !emails["OpenCode Go 2"] {
		t.Fatalf("xai emails = %v", emails)
	}
	if strings.Contains(body, testGoKey) {
		t.Fatalf("auth-files leaked a key: %s", body)
	}
	if _, v8 := listFiles(t, router, "/v8/management/credentials"); len(v8) != 0 {
		t.Fatalf("v8 credentials listed %v", v8)
	}
}

// T3 reads an xai account's usage from Grok's billing URL. For a Go key skid
// answers it from Go's usage endpoint, in Grok's shape, and never sends the key
// to Grok.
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

	code, response, raw := postAPICall(t, router, goIndex(t, files, "xai"), grokUsageURL)
	if code != http.StatusOK || response.StatusCode != http.StatusOK {
		t.Fatalf("api-call = %d %s", code, raw)
	}
	if gotAuth != "Bearer "+testGoKey || gotPath != "/zen/go/v1/usage" {
		t.Fatalf("Go usage request: %q %q", gotAuth, gotPath)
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
	if grok.Config.CreditUsagePercent != 48 || period.Type != "USAGE_PERIOD_TYPE_WEEKLY" ||
		period.Start != "2098-12-29T00:00:00Z" || period.End != "2099-01-05T00:00:00Z" {
		t.Fatalf("grok usage = %s", response.Body)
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
