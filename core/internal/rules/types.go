package rules

// MitMConfig controls HTTPS decryption behavior.
type MitMConfig struct {
	Enabled   bool     `json:"enabled"`
	Hostnames []string `json:"hostnames"`
}

// URLRewriteRule implements [URL Rewrite] redirects, rejects, and transparent URL rewrites.
type URLRewriteRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
	// Action: "302", "307", "header", "reject", "reject-200", "reject-img", "reject-dict", "reject-array"
	Action string `json:"action"`
}

// HeaderRewriteRule implements [Header Rewrite] for requests and responses.
type HeaderRewriteRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Scope: "request" or "response"
	Scope      string `json:"scope"`
	URLPattern string `json:"urlPattern"`
	// Action: "add", "replace", "replace-regex", "delete"
	Action       string `json:"action"`
	HeaderName   string `json:"headerName"`
	MatchPattern string `json:"matchPattern,omitempty"`
	Value        string `json:"value,omitempty"`
}

// BodyRewriteRule implements [Body Rewrite] for responses and requests.
type BodyRewriteRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Scope: "response" or "request"
	Scope      string `json:"scope"`
	URLPattern string `json:"urlPattern"`
	// Mode: "regex", "plain", "json-merge"
	Mode         string `json:"mode"`
	MatchPattern string `json:"matchPattern"`
	Replacement  string `json:"replacement"`
}

// ScriptRule implements Shadowrocket/Surge style JS rewrite scripts ($request, $response, $done).
type ScriptRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Type: "http-response" or "http-request"
	Type         string `json:"type"`
	URLPattern   string `json:"urlPattern"`
	RequiresBody bool   `json:"requiresBody"`
	MaxSize      int64  `json:"maxSize,omitempty"`
	TimeoutMs    int    `json:"timeoutMs,omitempty"`
	Code         string `json:"code"`
}

// RuleSet is the complete editable configuration of RocketProxy.
type RuleSet struct {
	MitM           MitMConfig          `json:"mitm"`
	URLRewrites    []URLRewriteRule    `json:"urlRewrites"`
	HeaderRewrites []HeaderRewriteRule `json:"headerRewrites"`
	BodyRewrites   []BodyRewriteRule   `json:"bodyRewrites"`
	Scripts        []ScriptRule        `json:"scripts"`
}

// DefaultRuleSet returns a helpful starter configuration with safe example rules.
func DefaultRuleSet() *RuleSet {
	return &RuleSet{
		MitM: MitMConfig{
			Enabled: true,
			Hostnames: []string{
				"httpbin.org",
				"*.httpbin.org",
				"example.com",
				"*.example.com",
				"-*.apple.com",
				"-*.icloud.com",
			},
		},
		URLRewrites: []URLRewriteRule{
			{
				ID:          "url-demo-1",
				Name:        "示例：重定向 /redirect-demo 到 /get",
				Enabled:     false,
				Pattern:     `^https?://httpbin\.org/redirect-demo$`,
				Replacement: "https://httpbin.org/get?from=rocket-proxy",
				Action:      "302",
			},
		},
		HeaderRewrites: []HeaderRewriteRule{
			{
				ID:         "hdr-demo-1",
				Name:       "示例：给 httpbin 响应添加标记头",
				Enabled:    true,
				Scope:      "response",
				URLPattern: `^https?://httpbin\.org/`,
				Action:     "add",
				HeaderName: "X-RocketProxy",
				Value:      "MitM-Active",
			},
		},
		BodyRewrites: []BodyRewriteRule{
			{
				ID:           "body-demo-1",
				Name:         "示例：正则重写 httpbin /json 标题",
				Enabled:      true,
				Scope:        "response",
				URLPattern:   `^https?://httpbin\.org/json`,
				Mode:         "regex",
				MatchPattern: `"Sample Slide Show"`,
				Replacement:  `"Rewritten by RocketProxy"`,
			},
		},
		Scripts: []ScriptRule{
			{
				ID:           "js-demo-1",
				Name:         "示例脚本：动态向 httpbin /get 注入字段",
				Enabled:      true,
				Type:         "http-response",
				URLPattern:   `^https?://httpbin\.org/get`,
				RequiresBody: true,
				TimeoutMs:    3000,
				Code: `// 兼容小火箭 / Surge 脚本写法
try {
  let obj = JSON.parse($response.body);
  obj.rocket_proxy = {
    rewritten: true,
    url: $request.url,
    timestamp: new Date().toISOString()
  };
  console.log("已重写 httpbin /get JSON 响应");
  $done({ body: JSON.stringify(obj, null, 2) });
} catch (e) {
  console.error("JSON 解析失败:", e.message);
  $done({});
}`,
			},
		},
	}
}
