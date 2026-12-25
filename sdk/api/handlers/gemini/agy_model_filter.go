package gemini

import (
	"strings"

	"github.com/gin-gonic/gin"
)

var agyEffortSuffixes = []string{
	"-minimal",
	"-low",
	"-medium",
	"-high",
	"-xhigh",
	"-max",
}

func isAgyUserAgent(userAgent string) bool {
	ua := strings.ToLower(userAgent)
	return strings.Contains(ua, "agy_acp") || strings.Contains(ua, "antigravity/cli")
}

func geminiModelID(model map[string]any) string {
	name, _ := model["name"].(string)
	return strings.TrimPrefix(strings.TrimSpace(name), "models/")
}

// filterAgyBareEffortModels hides bare gemini-* family IDs from GET /v1beta/models
// for agy clients when at least one allowed effort-suffixed sibling is present.
// agy 1.6.4 drops the native thought_level picker globally when a bare family ID
// appears alongside its effort variants; POST routing remains untouched.
func filterAgyBareEffortModels(
	c *gin.Context,
	models []map[string]any,
	allowed func(*gin.Context, string) bool,
) []map[string]any {
	if c == nil || c.Request == nil || !isAgyUserAgent(c.GetHeader("User-Agent")) {
		return models
	}

	effortBases := make(map[string]struct{})
	for _, model := range models {
		id := geminiModelID(model)
		lower := strings.ToLower(id)
		if !strings.HasPrefix(lower, "gemini-") {
			continue
		}
		for _, suffix := range agyEffortSuffixes {
			if strings.HasSuffix(lower, suffix) && len(lower) > len(suffix) {
				if allowed == nil || allowed(c, id) {
					effortBases[lower[:len(lower)-len(suffix)]] = struct{}{}
				}
				break
			}
		}
	}
	if len(effortBases) == 0 {
		return models
	}

	filtered := make([]map[string]any, 0, len(models))
	for _, model := range models {
		lower := strings.ToLower(geminiModelID(model))
		if _, hide := effortBases[lower]; hide {
			continue
		}
		filtered = append(filtered, model)
	}
	return filtered
}
