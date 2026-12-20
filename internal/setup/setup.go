// Package setup serves skid's one-time client setup scripts (skid; see
// FORK.md): GET /setup for bash and GET /setup.ps1 for PowerShell. A script
// points the machine's Claude Code, Codex and OpenCode at skid with one client
// key, and installs the vendored opencode-cliproxy plugin so OpenCode lists
// skid's models itself.
package setup

import (
	"bytes"
	_ "embed"
	"net/http"
	"os"
	"strings"
	"text/template"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
)

// URLsEnv lists the base URLs a script may configure, comma-separated and in
// order of preference, such as a tailnet URL before a public one. The script
// uses the first that accepts the client key. When unset, the URL the script
// was fetched from is the only one.
const URLsEnv = "SKID_SETUP_URLS"

// The plugin is danielphan2003/opencode-cliproxy's src/cliproxy.ts, vendored
// unchanged so the scripts never fetch code from elsewhere.
const (
	PluginCommit = "c3b42c9dc58e4de8515071dc994da40198d4f9e2"
	PluginSHA256 = "1dab673f818a8568ba4000a6650ac867d791b147595971e1dff6d6d3b81b565f"
)

//go:embed opencode-cliproxy.ts
var plugin string

//go:embed skid-oidc-proxy.py
var oidcProxy string

//go:embed skid-auth.ps1
var oidcAuthPS1 string

//go:embed skid-oidc.ts
var oidcPluginTS string

//go:embed setup.sh.tmpl
var bashTemplate string

//go:embed setup.ps1.tmpl
var powershellTemplate string

var (
	bashScript       = template.Must(template.New("setup.sh").Delims("<%", "%>").Parse(bashTemplate))
	powershellScript = template.Must(template.New("setup.ps1").Delims("<%", "%>").Parse(powershellTemplate))
)

type scriptData struct {
	URLs         []string
	Plugin       string
	PluginCommit string
	OIDCProxy    string
	OIDCAuthPS1  string
	OIDCPluginTS string
}

// Register adds the two script routes. They need no client key: the scripts
// hold no secret, and they ask for the key on the machine.
func Register(engine *gin.Engine) {
	engine.GET("/setup", func(c *gin.Context) { serve(c, bashScript) })
	engine.GET("/setup.ps1", func(c *gin.Context) { serve(c, powershellScript) })
	engine.GET("/setup/oidc-proxy.py", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Data(http.StatusOK, "text/x-python; charset=utf-8", []byte(oidcProxy))
	})
}

func serve(c *gin.Context, script *template.Template) {
	var out bytes.Buffer
	data := scriptData{
		URLs:         urls(c.Request),
		Plugin:       plugin,
		PluginCommit: PluginCommit,
		OIDCProxy:    oidcProxy,
		OIDCAuthPS1:  oidcAuthPS1,
		OIDCPluginTS: oidcPluginTS,
	}
	if errRender := script.Execute(&out, data); errRender != nil {
		log.WithError(errRender).Error("setup: render script")
		c.String(http.StatusInternalServerError, "setup script unavailable\n")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/plain; charset=utf-8", out.Bytes())
}

// urls returns the configured base URLs, or the origin the request came to.
func urls(r *http.Request) []string {
	var out []string
	for _, u := range strings.Split(os.Getenv(URLsEnv), ",") {
		if u = strings.TrimRight(strings.TrimSpace(u), "/"); safeURL(u) {
			out = append(out, u)
		}
	}
	if len(out) > 0 {
		return out
	}
	scheme := "https"
	if proto := r.Header.Get("X-Forwarded-Proto"); proto == "http" || proto == "https" {
		scheme = proto
	} else if r.TLS == nil {
		scheme = "http"
	}
	if origin := scheme + "://" + r.Host; safeURL(origin) {
		return []string{origin}
	}
	return nil
}

// safeURL keeps a URL that is pasted into the scripts to characters that need
// no quoting in bash or PowerShell.
func safeURL(u string) bool {
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		return false
	}
	for _, r := range u {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(":/.-_[]", r)
		if !ok {
			return false
		}
	}
	return true
}
