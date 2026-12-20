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

func TestOpenCodeGoManagementList(t *testing.T) {
	router, _ := goTestHandler(t)
	body, files := listFiles(t, router, "/v0/management/auth-files")
	if len(files) != 2 {
		t.Fatalf("files = %d, want only the two Go keys: %s", len(files), body)
	}
	for _, file := range files {
		if file["provider"] != OpenCodeGoAuthFileProvider {
			t.Fatalf("management list carried %v, want only Go keys", file)
		}
	}
	if strings.Contains(body, testGoKey) {
		t.Fatalf("auth-files leaked a key: %s", body)
	}
	if _, v8 := listFiles(t, router, "/v8/management/credentials"); len(v8) != 0 {
		t.Fatalf("v8 credentials listed %v", v8)
	}
}

func TestOpenCodeGoKeyReachesOnlyItsHost(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	router, _ := goTestHandler(t) // Go's host is opencode.ai
	_, files := listFiles(t, router, "/v0/management/auth-files")
	index := goIndex(t, files, OpenCodeGoAuthFileProvider)

	for _, target := range []string{other.URL + "/steal", grokUsageURL} {
		if code, _, raw := postAPICall(t, router, index, target); code != http.StatusBadRequest {
			t.Fatalf("%s: api-call = %d %s, want 400", target, code, raw)
		}
	}
	if hit {
		t.Fatal("a Go key was sent to another host")
	}
}
