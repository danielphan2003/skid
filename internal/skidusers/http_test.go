package skidusers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
)

// fakeConfigKeys stands in for the management handler's config.yaml api-keys.
type fakeConfigKeys struct {
	mu        sync.Mutex
	keys      map[string]bool
	removeErr error
}

func (f *fakeConfigKeys) HasClientAPIKey(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keys[key]
}

func (f *fakeConfigKeys) RemoveClientAPIKey(_ context.Context, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.removeErr != nil {
		return f.removeErr
	}
	delete(f.keys, key)
	return nil
}

func httpTestEngine(t *testing.T, keys ConfigKeys) (*gin.Engine, *Store) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	s := newStore(t)
	t.Cleanup(UseForTest(s))
	engine := gin.New()
	RegisterRoutes(engine)
	RegisterAdminRoutes(engine.Group("/v8/management"), keys)
	return engine, s
}

func do(t *testing.T, engine *gin.Engine, method, path, bearer, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestAdminImportMovesAKeyOutOfConfig(t *testing.T) {
	const legacy = "sk-legacy-friend-key-0123456789"
	keys := &fakeConfigKeys{keys: map[string]bool{legacy: true}}
	engine, s := httpTestEngine(t, keys)
	code, out := do(t, engine, http.MethodPost, "/v8/management/skid/users", "", `{"email":"friend@example.com"}`)
	if code != http.StatusCreated {
		t.Fatalf("create user: %d %v", code, out)
	}
	userID := out["user"].(map[string]any)["id"].(string)

	if code, out = do(t, engine, http.MethodPost, "/v8/management/skid/users/"+userID+"/keys", "", `{"import":"not-in-config-0000000"}`); code != http.StatusBadRequest {
		t.Fatalf("import of a key config.yaml does not have: %d %v", code, out)
	}
	code, out = do(t, engine, http.MethodPost, "/v8/management/skid/users/"+userID+"/keys", "", `{"import":"`+legacy+`","name":"laptop"}`)
	if code != http.StatusCreated || out["secret"] != nil {
		t.Fatalf("import: %d %v", code, out)
	}
	if keys.HasClientAPIKey(legacy) {
		t.Fatal("the imported key is still in config.yaml")
	}
	if _, ok, _ := s.Lookup(legacy); !ok {
		t.Fatal("the imported key does not work as the user's")
	}

	// Removing it from config.yaml fails: the key is the user's anyway, and
	// the admin is told to remove it by hand.
	const second = "sk-legacy-second-key-0123456789"
	keys.keys[second] = true
	keys.removeErr = errors.New("disk full")
	code, out = do(t, engine, http.MethodPost, "/v8/management/skid/users/"+userID+"/keys", "", `{"import":"`+second+`"}`)
	if code != http.StatusInternalServerError || out["key"] == nil || !strings.Contains(out["error"].(string), "by hand") {
		t.Fatalf("import with a failing config write: %d %v", code, out)
	}
	if _, ok, _ := s.Lookup(second); !ok {
		t.Fatal("the key is not the user's after a failed config write")
	}

	// Disabled by the admin, it stays off whatever the user does.
	keyID := s.Users()[0].Keys[0].ID
	if code, _ = do(t, engine, http.MethodPatch, "/v8/management/skid/users/"+userID+"/keys/"+keyID, "", `{"disabled":true}`); code != http.StatusOK {
		t.Fatalf("admin disable: %d", code)
	}
	if _, ok, refused := s.Lookup(legacy); ok || !refused {
		t.Fatal("the admin's switch did not turn the key off")
	}
}

func TestSignInAndManageOwnKeys(t *testing.T) {
	t.Setenv(PanelURLEnv, "https://skid.example.ts.net:8317")
	mails := make(chan string, 4)
	realSend := sendMail
	sendMail = func(to, link string) error {
		mails <- to + " " + link
		return nil
	}
	t.Cleanup(func() { sendMail = realSend })
	for _, l := range []*limiter{perEmailMinute, perEmailDay, perIPHour} {
		l.mu.Lock()
		l.events = map[string][]time.Time{}
		l.mu.Unlock()
	}

	engine, s := httpTestEngine(t, &fakeConfigKeys{keys: map[string]bool{}})
	mustUser(t, s, "friend@example.com")

	// Known and unknown addresses get the same answer; only the user gets mail.
	for _, email := range []string{"nobody@example.com", "Friend@Example.com"} {
		if code, out := do(t, engine, http.MethodPost, "/v1/skid/auth/email", "", `{"email":"`+email+`"}`); code != http.StatusAccepted {
			t.Fatalf("sign-in request for %s: %d %v", email, code, out)
		}
	}
	var link string
	select {
	case link = <-mails:
	case <-time.After(10 * time.Second):
		t.Fatal("no sign-in mail")
	}
	if !strings.HasPrefix(link, "friend@example.com https://skid.example.ts.net:8317/management.html#/account?token=") {
		t.Fatalf("mail = %q", link)
	}
	token, _ := url.QueryUnescape(link[strings.Index(link, "token=")+len("token="):])

	code, out := do(t, engine, http.MethodPost, "/v1/skid/auth/verify", "", `{"token":"`+token+`"}`)
	session, _ := out["session"].(string)
	if code != http.StatusOK || !strings.HasPrefix(session, SessionPrefix) {
		t.Fatalf("verify: %d %v", code, out)
	}
	if code, _ = do(t, engine, http.MethodPost, "/v1/skid/auth/verify", "", `{"token":"`+token+`"}`); code != http.StatusUnauthorized {
		t.Fatalf("a used link verified again: %d", code)
	}

	code, out = do(t, engine, http.MethodPost, "/v1/skid/keys", session, `{"name":"laptop","limits":{"daily":1000}}`)
	secret, _ := out["secret"].(string)
	if code != http.StatusCreated || !strings.HasPrefix(secret, KeyPrefix) {
		t.Fatalf("create key: %d %v", code, out)
	}
	keyID := out["key"].(map[string]any)["id"].(string)
	if code, _ = do(t, engine, http.MethodPut, "/v1/skid/key/machine", secret, `{"label":"Jane's laptop","kind":"laptop"}`); code != http.StatusNoContent {
		t.Fatalf("machine report: %d", code)
	}
	if code, _ = do(t, engine, http.MethodPut, "/v1/skid/key/machine", session, `{"label":"x"}`); code != http.StatusUnauthorized {
		t.Fatalf("a session labelled a machine: %d", code)
	}
	code, out = do(t, engine, http.MethodGet, "/v1/skid/me", session, "")
	keysOut := out["user"].(map[string]any)["keys"].([]any)
	if code != http.StatusOK || len(keysOut) != 1 || keysOut[0].(map[string]any)["machine"].(map[string]any)["label"] != "Jane's laptop" {
		t.Fatalf("me: %d %v", code, out)
	}
	if strings.Contains(mustJSON(out), "sha256") {
		t.Fatal("me shows a key hash")
	}
	if code, out = do(t, engine, http.MethodPatch, "/v1/skid/keys/"+keyID, session, `{"disabled":true}`); code != http.StatusOK {
		t.Fatalf("disable own key: %d %v", code, out)
	}
	if code, _ = do(t, engine, http.MethodGet, "/v1/skid/usage?range=7d", session, ""); code != http.StatusOK {
		t.Fatalf("usage: %d", code)
	}
	if code, _ = do(t, engine, http.MethodGet, "/v1/skid/usage?range=1y", session, ""); code != http.StatusBadRequest {
		t.Fatalf("bad range: %d", code)
	}
	// Someone else's key, and a key instead of a session, get nothing.
	other := mustUser(t, s, "other@example.com")
	otherKey, _, _ := s.CreateKey(other.ID, KeyPatch{})
	if code, _ = do(t, engine, http.MethodDelete, "/v1/skid/keys/"+otherKey.ID, session, ""); code != http.StatusNotFound {
		t.Fatalf("deleted another user's key: %d", code)
	}
	if code, _ = do(t, engine, http.MethodGet, "/v1/skid/me", secret, ""); code != http.StatusUnauthorized {
		t.Fatalf("a key worked as a session: %d", code)
	}
	if code, _ = do(t, engine, http.MethodDelete, "/v1/skid/keys/"+keyID, session, ""); code != http.StatusNoContent {
		t.Fatalf("delete own key: %d", code)
	}
	if code, _ = do(t, engine, http.MethodPost, "/v1/skid/auth/logout", session, ""); code != http.StatusNoContent {
		t.Fatalf("logout: %d", code)
	}
	if code, _ = do(t, engine, http.MethodGet, "/v1/skid/me", session, ""); code != http.StatusUnauthorized {
		t.Fatalf("session works after logout: %d", code)
	}
}

func mustJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
