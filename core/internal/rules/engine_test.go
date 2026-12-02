package rules

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestMatchHostname(t *testing.T) {
	patterns := []string{"*.example.com", "api.demo.io", "-skip.example.com", "%APPEND%"}

	cases := []struct {
		host string
		want bool
	}{
		{"a.example.com:443", true},
		{"sub.a.example.com", true},
		{"skip.example.com", false},
		{"SKIP.EXAMPLE.COM:443", false},
		{"api.demo.io", true},
		{"other.io", false},
	}

	for _, tc := range cases {
		if got := MatchHostname(tc.host, patterns); got != tc.want {
			t.Errorf("MatchHostname(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestEngineBodyAndScriptRewrite(t *testing.T) {
	rs := &RuleSet{
		MitM: MitMConfig{Enabled: true, Hostnames: []string{"*"}},
		URLRewrites: []URLRewriteRule{
			{
				ID:          "u1",
				Name:        "Redirect old",
				Enabled:     true,
				Pattern:     `^https://example\.com/old/(.*)$`,
				Replacement: "https://example.com/new/$1",
				Action:      "302",
			},
			{
				ID:      "u2",
				Name:    "Reject dict",
				Enabled: true,
				Pattern: `^https://ads\.example\.com/`,
				Action:  "reject-dict",
			},
		},
		HeaderRewrites: []HeaderRewriteRule{
			{
				ID:         "h1",
				Name:       "Add header",
				Enabled:    true,
				Scope:      "response",
				URLPattern: `^https://api\.example\.com/`,
				Action:     "add",
				HeaderName: "X-Custom",
				Value:      "yes",
			},
		},
		BodyRewrites: []BodyRewriteRule{
			{
				ID:           "b1",
				Name:         "Regex body",
				Enabled:      true,
				Scope:        "response",
				URLPattern:   `^https://api\.example\.com/profile`,
				Mode:         "regex",
				MatchPattern: `"tier":\s*"basic"`,
				Replacement:  `"tier":"enhanced"`,
			},
			{
				ID:          "b2",
				Name:        "JSON merge",
				Enabled:     true,
				Scope:       "response",
				URLPattern:  `^https://api\.example\.com/profile`,
				Mode:        "json-merge",
				Replacement: `{"flags":{"debug":true}}`,
			},
		},
		Scripts: []ScriptRule{
			{
				ID:           "s1",
				Name:         "JS modifier",
				Enabled:      true,
				Type:         "http-response",
				URLPattern:   `^https://api\.example\.com/profile`,
				RequiresBody: true,
				TimeoutMs:    2000,
				Code: `
					let d = JSON.parse($response.body);
					d.scripted = true;
					console.log("modified by js");
					$done({ body: JSON.stringify(d) });
				`,
			},
		},
	}

	eng := NewEngine(rs)

	// Test 302 redirect
	req1 := &RequestData{Method: "GET", URL: "https://example.com/old/item?x=1", Headers: http.Header{}}
	res1 := eng.EvalRequest(req1)
	if res1.ShortCircuit == nil || res1.ShortCircuit.StatusCode != 302 {
		t.Fatalf("expected 302 redirect, got %+v", res1)
	}
	if loc := res1.ShortCircuit.Headers.Get("Location"); loc != "https://example.com/new/item?x=1" {
		t.Fatalf("unexpected Location: %s", loc)
	}

	// Test reject-dict
	req2 := &RequestData{Method: "GET", URL: "https://ads.example.com/banner", Headers: http.Header{}}
	res2 := eng.EvalRequest(req2)
	if res2.ShortCircuit == nil || string(res2.ShortCircuit.Body) != "{}" {
		t.Fatalf("expected reject-dict {}, got %+v", res2)
	}

	// Test response header + regex body + json-merge + JS script
	req3 := &RequestData{Method: "GET", URL: "https://api.example.com/profile", Headers: http.Header{}}
	resp3 := &ResponseData{
		StatusCode: 200,
		Headers:    http.Header{"Content-Type": []string{"application/json"}},
		Body:       []byte(`{"tier": "basic", "flags": {"beta": false}}`),
	}
	eval := eng.EvalResponse(req3, resp3)
	if !eval.Modified {
		t.Fatalf("expected response to be modified")
	}
	if resp3.Headers.Get("X-Custom") != "yes" {
		t.Fatalf("expected X-Custom header")
	}

	var parsed map[string]any
	if err := json.Unmarshal(resp3.Body, &parsed); err != nil {
		t.Fatalf("unmarshal modified body: %v", err)
	}
	if parsed["tier"] != "enhanced" || parsed["scripted"] != true {
		t.Fatalf("unexpected rewritten json: %s", string(resp3.Body))
	}
	flags := parsed["flags"].(map[string]any)
	if flags["debug"] != true || flags["beta"] != false {
		t.Fatalf("deep merge failed: %s", string(resp3.Body))
	}
	if len(eval.ScriptLogs) == 0 || !strings.Contains(eval.ScriptLogs[0], "modified by js") {
		t.Fatalf("expected script logs, got %v", eval.ScriptLogs)
	}
}

func TestParseAndExportConf(t *testing.T) {
	conf := `
[MITM]
enable = true
hostname = %APPEND% *.example.com, api.test.com, -skip.example.com

[URL Rewrite]
^https://old\.example\.com/(.*) https://new.example.com/$1 302

[Header Rewrite]
http-response ^https://api\.test\.com/ header-add X-Debug true

[Body Rewrite]
http-response ^https://api\.test\.com/data "hello" "world"

[Script]
demo = type=http-response, pattern=^https://api\.test\.com/script, requires-body=1
`
	rs, err := ParseConf(conf)
	if err != nil {
		t.Fatalf("ParseConf error: %v", err)
	}
	if len(rs.MitM.Hostnames) != 3 {
		t.Fatalf("expected 3 hostnames, got %v", rs.MitM.Hostnames)
	}
	if len(rs.URLRewrites) != 1 || rs.URLRewrites[0].Action != "302" {
		t.Fatalf("unexpected URLRewrites: %+v", rs.URLRewrites)
	}
	if len(rs.HeaderRewrites) != 1 || rs.HeaderRewrites[0].Action != "add" {
		t.Fatalf("unexpected HeaderRewrites: %+v", rs.HeaderRewrites)
	}
	if len(rs.BodyRewrites) != 1 || rs.BodyRewrites[0].Replacement != "world" {
		t.Fatalf("unexpected BodyRewrites: %+v", rs.BodyRewrites)
	}
	if len(rs.Scripts) != 1 || rs.Scripts[0].Name != "demo" {
		t.Fatalf("unexpected Scripts: %+v", rs.Scripts)
	}

	exported := ExportConf(rs)
	if !strings.Contains(exported, "[Body Rewrite]") || !strings.Contains(exported, "[MITM]") {
		t.Fatalf("unexpected export:\n%s", exported)
	}
}
