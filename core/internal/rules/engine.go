package rules

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

var transparentGIF, _ = base64.StdEncoding.DecodeString("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

// RequestData is the mutable representation of an HTTP request passed through the engine.
type RequestData struct {
	Method  string
	URL     string
	Headers http.Header
	Body    []byte
}

// ResponseData is the mutable representation of an HTTP response passed through the engine.
type ResponseData struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

// EvalResult captures modifications and matched rule names/logs.
type EvalResult struct {
	Modified     bool
	MatchedRules []string
	ScriptLogs   []string
	ShortCircuit *SyntheticResponse
}

type compiledURLRule struct {
	rule URLRewriteRule
	re   *regexp.Regexp
}

type compiledHeaderRule struct {
	rule    HeaderRewriteRule
	urlRe   *regexp.Regexp
	matchRe *regexp.Regexp
}

type compiledBodyRule struct {
	rule    BodyRewriteRule
	urlRe   *regexp.Regexp
	matchRe *regexp.Regexp
}

type compiledScriptRule struct {
	rule  ScriptRule
	urlRe *regexp.Regexp
}

// Engine holds the active compiled ruleset and evaluates HTTP requests/responses.
type Engine struct {
	mu      sync.RWMutex
	ruleSet *RuleSet
	kv      *KVStore

	urlRules    []compiledURLRule
	headerRules []compiledHeaderRule
	bodyRules   []compiledBodyRule
	scriptRules []compiledScriptRule
}

// NewEngine initializes a rule engine with the given ruleset.
func NewEngine(rs *RuleSet) *Engine {
	e := &Engine{kv: NewKVStore()}
	if rs == nil {
		rs = DefaultRuleSet()
	}
	e.SetRuleSet(rs)
	return e
}

// GetRuleSet returns a deep copy of the current RuleSet.
func (e *Engine) GetRuleSet() *RuleSet {
	e.mu.RLock()
	defer e.mu.RUnlock()
	b, _ := json.Marshal(e.ruleSet)
	var cp RuleSet
	_ = json.Unmarshal(b, &cp)
	return &cp
}

// SetRuleSet atomically replaces and compiles all rules.
func (e *Engine) SetRuleSet(rs *RuleSet) {
	if rs == nil {
		rs = DefaultRuleSet()
	}
	// Deep copy to avoid external mutation
	b, _ := json.Marshal(rs)
	var cp RuleSet
	_ = json.Unmarshal(b, &cp)
	if cp.MitM.Hostnames == nil {
		cp.MitM.Hostnames = []string{}
	}
	if cp.URLRewrites == nil {
		cp.URLRewrites = []URLRewriteRule{}
	}
	if cp.HeaderRewrites == nil {
		cp.HeaderRewrites = []HeaderRewriteRule{}
	}
	if cp.BodyRewrites == nil {
		cp.BodyRewrites = []BodyRewriteRule{}
	}
	if cp.Scripts == nil {
		cp.Scripts = []ScriptRule{}
	}

	var urls []compiledURLRule
	for _, r := range cp.URLRewrites {
		if !r.Enabled || r.Pattern == "" {
			continue
		}
		if re, err := regexp.Compile(r.Pattern); err == nil {
			urls = append(urls, compiledURLRule{rule: r, re: re})
		}
	}

	var hdrs []compiledHeaderRule
	for _, r := range cp.HeaderRewrites {
		if !r.Enabled || r.URLPattern == "" || r.HeaderName == "" {
			continue
		}
		urlRe, err := regexp.Compile(r.URLPattern)
		if err != nil {
			continue
		}
		var matchRe *regexp.Regexp
		if r.Action == "replace-regex" && r.MatchPattern != "" {
			matchRe, err = regexp.Compile(r.MatchPattern)
			if err != nil {
				continue
			}
		}
		hdrs = append(hdrs, compiledHeaderRule{rule: r, urlRe: urlRe, matchRe: matchRe})
	}

	var bodies []compiledBodyRule
	for _, r := range cp.BodyRewrites {
		if !r.Enabled || r.URLPattern == "" {
			continue
		}
		urlRe, err := regexp.Compile(r.URLPattern)
		if err != nil {
			continue
		}
		var matchRe *regexp.Regexp
		mode := strings.ToLower(r.Mode)
		if mode == "" || mode == "regex" {
			if r.MatchPattern == "" {
				continue
			}
			matchRe, err = regexp.Compile(r.MatchPattern)
			if err != nil {
				continue
			}
		}
		bodies = append(bodies, compiledBodyRule{rule: r, urlRe: urlRe, matchRe: matchRe})
	}

	var scripts []compiledScriptRule
	for _, r := range cp.Scripts {
		if !r.Enabled || r.URLPattern == "" || strings.TrimSpace(r.Code) == "" {
			continue
		}
		if re, err := regexp.Compile(r.URLPattern); err == nil {
			scripts = append(scripts, compiledScriptRule{rule: r, urlRe: re})
		}
	}

	e.mu.Lock()
	e.ruleSet = &cp
	e.urlRules = urls
	e.headerRules = hdrs
	e.bodyRules = bodies
	e.scriptRules = scripts
	e.mu.Unlock()
}

// ShouldMitM reports whether HTTPS decryption should be performed for host.
func (e *Engine) ShouldMitM(host string) bool {
	e.mu.RLock()
	enabled := e.ruleSet.MitM.Enabled
	patterns := e.ruleSet.MitM.Hostnames
	e.mu.RUnlock()

	if !enabled {
		return false
	}
	return MatchHostname(host, patterns)
}

// EvalRequest runs URL rewrites, request header/body rewrites, and http-request scripts.
func (e *Engine) EvalRequest(req *RequestData) *EvalResult {
	res := &EvalResult{}

	e.mu.RLock()
	urls := e.urlRules
	hdrs := e.headerRules
	bodies := e.bodyRules
	scripts := e.scriptRules
	e.mu.RUnlock()

	// 1. URL Rewrites (first match wins for redirect/reject)
	for _, cr := range urls {
		if !cr.re.MatchString(req.URL) {
			continue
		}
		ruleName := cr.rule.Name
		if ruleName == "" {
			ruleName = cr.rule.Pattern
		}
		action := strings.ToLower(cr.rule.Action)
		switch action {
		case "302", "307":
			loc := cr.re.ReplaceAllString(req.URL, cr.rule.Replacement)
			code := http.StatusFound
			if action == "307" {
				code = http.StatusTemporaryRedirect
			}
			h := make(http.Header)
			h.Set("Location", loc)
			h.Set("X-RocketProxy-Rewrite", ruleName)
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[URL "+action+"] "+ruleName)
			res.ShortCircuit = &SyntheticResponse{
				StatusCode: code,
				Headers:    h,
				Body:       nil,
			}
			return res

		case "reject":
			h := make(http.Header)
			h.Set("Content-Type", "text/plain; charset=utf-8")
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[URL reject] "+ruleName)
			res.ShortCircuit = &SyntheticResponse{
				StatusCode: http.StatusForbidden,
				Headers:    h,
				Body:       []byte("Blocked by RocketProxy"),
			}
			return res

		case "reject-200":
			h := make(http.Header)
			h.Set("Content-Type", "text/plain; charset=utf-8")
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[URL reject-200] "+ruleName)
			res.ShortCircuit = &SyntheticResponse{
				StatusCode: http.StatusOK,
				Headers:    h,
				Body:       []byte{},
			}
			return res

		case "reject-dict":
			h := make(http.Header)
			h.Set("Content-Type", "application/json; charset=utf-8")
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[URL reject-dict] "+ruleName)
			res.ShortCircuit = &SyntheticResponse{
				StatusCode: http.StatusOK,
				Headers:    h,
				Body:       []byte("{}"),
			}
			return res

		case "reject-array":
			h := make(http.Header)
			h.Set("Content-Type", "application/json; charset=utf-8")
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[URL reject-array] "+ruleName)
			res.ShortCircuit = &SyntheticResponse{
				StatusCode: http.StatusOK,
				Headers:    h,
				Body:       []byte("[]"),
			}
			return res

		case "reject-img":
			h := make(http.Header)
			h.Set("Content-Type", "image/gif")
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[URL reject-img] "+ruleName)
			res.ShortCircuit = &SyntheticResponse{
				StatusCode: http.StatusOK,
				Headers:    h,
				Body:       transparentGIF,
			}
			return res

		case "header":
			newURL := cr.re.ReplaceAllString(req.URL, cr.rule.Replacement)
			if newURL != req.URL {
				req.URL = newURL
				res.Modified = true
				res.MatchedRules = append(res.MatchedRules, "[URL rewrite] "+ruleName)
			}
		}
	}

	// 2. Request Header Rewrites
	for _, cr := range hdrs {
		if cr.rule.Scope != "request" || !cr.urlRe.MatchString(req.URL) {
			continue
		}
		if applyHeaderRewrite(req.Headers, cr) {
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[Req Header] "+nonEmpty(cr.rule.Name, cr.rule.HeaderName))
		}
	}

	// 3. Request Body Rewrites
	for _, cr := range bodies {
		if cr.rule.Scope != "request" || !cr.urlRe.MatchString(req.URL) {
			continue
		}
		if newBody, changed := applyBodyRewrite(req.Body, cr); changed {
			req.Body = newBody
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[Req Body] "+nonEmpty(cr.rule.Name, cr.rule.MatchPattern))
		}
	}

	// 4. http-request JS Scripts
	for _, cs := range scripts {
		if cs.rule.Type != "http-request" || !cs.urlRe.MatchString(req.URL) {
			continue
		}
		out := runJSScript(cs.rule.Code, cs.rule.TimeoutMs, e.kv, req, nil)
		res.ScriptLogs = append(res.ScriptLogs, out.Logs...)
		if out.ShortCircuit != nil {
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[Req Script] "+nonEmpty(cs.rule.Name, cs.rule.ID))
			res.ShortCircuit = out.ShortCircuit
			return res
		}
		if out.Modified {
			if out.HasURL {
				req.URL = out.URL
			}
			if out.HasHeaders {
				applyFlatHeaders(req.Headers, out.Headers)
			}
			if out.HasBody {
				req.Body = out.Body
			}
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[Req Script] "+nonEmpty(cs.rule.Name, cs.rule.ID))
		}
	}

	return res
}

// EvalResponse runs response header rewrites, response body rewrites, and http-response JS scripts.
func (e *Engine) EvalResponse(req *RequestData, resp *ResponseData) *EvalResult {
	res := &EvalResult{}

	e.mu.RLock()
	hdrs := e.headerRules
	bodies := e.bodyRules
	scripts := e.scriptRules
	e.mu.RUnlock()

	// 1. Response Header Rewrites
	for _, cr := range hdrs {
		if cr.rule.Scope != "response" || !cr.urlRe.MatchString(req.URL) {
			continue
		}
		if applyHeaderRewrite(resp.Headers, cr) {
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[Res Header] "+nonEmpty(cr.rule.Name, cr.rule.HeaderName))
		}
	}

	// 2. Response Body Rewrites
	for _, cr := range bodies {
		if cr.rule.Scope != "response" || !cr.urlRe.MatchString(req.URL) {
			continue
		}
		if newBody, changed := applyBodyRewrite(resp.Body, cr); changed {
			resp.Body = newBody
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[Res Body] "+nonEmpty(cr.rule.Name, cr.rule.MatchPattern))
		}
	}

	// 3. http-response JS Scripts
	for _, cs := range scripts {
		if cs.rule.Type != "http-response" || !cs.urlRe.MatchString(req.URL) {
			continue
		}
		if cs.rule.MaxSize > 0 && int64(len(resp.Body)) > cs.rule.MaxSize {
			continue
		}
		out := runJSScript(cs.rule.Code, cs.rule.TimeoutMs, e.kv, req, resp)
		res.ScriptLogs = append(res.ScriptLogs, out.Logs...)
		if out.Modified {
			if out.HasStatus {
				resp.StatusCode = out.Status
			}
			if out.HasHeaders {
				applyFlatHeaders(resp.Headers, out.Headers)
			}
			if out.HasBody {
				resp.Body = out.Body
			}
			res.Modified = true
			res.MatchedRules = append(res.MatchedRules, "[Res Script] "+nonEmpty(cs.rule.Name, cs.rule.ID))
		}
	}

	return res
}

func applyHeaderRewrite(h http.Header, cr compiledHeaderRule) bool {
	name := cr.rule.HeaderName
	switch cr.rule.Action {
	case "add":
		h.Add(name, cr.rule.Value)
		return true
	case "replace":
		h.Set(name, cr.rule.Value)
		return true
	case "delete":
		if _, exists := h[http.CanonicalHeaderKey(name)]; exists {
			h.Del(name)
			return true
		}
		return false
	case "replace-regex":
		if cr.matchRe == nil {
			return false
		}
		vals := h.Values(name)
		if len(vals) == 0 {
			return false
		}
		changed := false
		newVals := make([]string, len(vals))
		for i, v := range vals {
			nv := cr.matchRe.ReplaceAllString(v, cr.rule.Value)
			if nv != v {
				changed = true
			}
			newVals[i] = nv
		}
		if changed {
			h.Del(name)
			for _, v := range newVals {
				h.Add(name, v)
			}
		}
		return changed
	}
	return false
}

func applyBodyRewrite(body []byte, cr compiledBodyRule) ([]byte, bool) {
	mode := strings.ToLower(cr.rule.Mode)
	switch mode {
	case "", "regex":
		if cr.matchRe == nil {
			return body, false
		}
		replaced := cr.matchRe.ReplaceAll(body, []byte(cr.rule.Replacement))
		if string(replaced) == string(body) {
			return body, false
		}
		return replaced, true

	case "plain":
		if cr.rule.MatchPattern == "" {
			return body, false
		}
		orig := string(body)
		replaced := strings.ReplaceAll(orig, cr.rule.MatchPattern, cr.rule.Replacement)
		if replaced == orig {
			return body, false
		}
		return []byte(replaced), true

	case "json-merge":
		var base map[string]any
		var patch map[string]any
		if err := json.Unmarshal(body, &base); err != nil {
			return body, false
		}
		if err := json.Unmarshal([]byte(cr.rule.Replacement), &patch); err != nil {
			return body, false
		}
		deepMerge(base, patch)
		merged, err := json.Marshal(base)
		if err != nil {
			return body, false
		}
		return merged, true
	}
	return body, false
}

func deepMerge(dst, src map[string]any) {
	for k, v := range src {
		if srcMap, ok := v.(map[string]any); ok {
			if dstMap, ok := dst[k].(map[string]any); ok {
				deepMerge(dstMap, srcMap)
				continue
			}
		}
		dst[k] = v
	}
}

func applyFlatHeaders(target http.Header, updates map[string]string) {
	// Replace keys provided by JS script (case-insensitive canonicalization via http.Header.Set)
	for k, v := range updates {
		target.Set(k, v)
	}
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
