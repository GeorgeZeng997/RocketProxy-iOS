package rules

import (
	"fmt"
	"strings"
)

// ParseConf parses a Shadowrocket / Surge style .conf or .sgmodule snippet into a RuleSet.
func ParseConf(content string) (*RuleSet, error) {
	rs := &RuleSet{
		MitM:           MitMConfig{Enabled: true, Hostnames: []string{}},
		URLRewrites:    []URLRewriteRule{},
		HeaderRewrites: []HeaderRewriteRule{},
		BodyRewrites:   []BodyRewriteRule{},
		Scripts:        []ScriptRule{},
	}

	section := ""
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	urlIdx, hdrIdx, bodyIdx, scriptIdx := 0, 0, 0, 0

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}

		switch section {
		case "mitm":
			parseMitMLine(line, &rs.MitM)
		case "url rewrite":
			if rule, ok := parseURLRewriteLine(line, &urlIdx); ok {
				rs.URLRewrites = append(rs.URLRewrites, rule)
			}
		case "header rewrite":
			if rule, ok := parseHeaderRewriteLine(line, &hdrIdx); ok {
				rs.HeaderRewrites = append(rs.HeaderRewrites, rule)
			}
		case "body rewrite":
			if rule, ok := parseBodyRewriteLine(line, &bodyIdx); ok {
				rs.BodyRewrites = append(rs.BodyRewrites, rule)
			}
		case "script":
			if rule, ok := parseScriptLine(line, &scriptIdx); ok {
				rs.Scripts = append(rs.Scripts, rule)
			}
		}
	}

	return rs, nil
}

func parseMitMLine(line string, cfg *MitMConfig) {
	k, v, ok := strings.Cut(line, "=")
	if !ok {
		return
	}
	key := strings.ToLower(strings.TrimSpace(k))
	val := strings.TrimSpace(v)

	switch key {
	case "enable":
		cfg.Enabled = strings.EqualFold(val, "true") || val == "1"
	case "hostname":
		val = strings.ReplaceAll(val, "%APPEND%", "")
		val = strings.ReplaceAll(val, "%INSERT%", "")
		for _, item := range strings.Split(val, ",") {
			h := strings.TrimSpace(item)
			if h != "" {
				cfg.Hostnames = append(cfg.Hostnames, h)
			}
		}
	}
}

func parseURLRewriteLine(line string, idx *int) (URLRewriteRule, bool) {
	parts := splitTokens(line)
	if len(parts) < 2 {
		return URLRewriteRule{}, false
	}
	*idx++
	if len(parts) == 2 {
		// e.g. ^https://ads\.example\.com reject
		return URLRewriteRule{
			ID:          fmt.Sprintf("conf-url-%d", *idx),
			Name:        fmt.Sprintf("URL Rule #%d", *idx),
			Enabled:     true,
			Pattern:     parts[0],
			Replacement: "",
			Action:      strings.ToLower(parts[1]),
		}, true
	}
	return URLRewriteRule{
		ID:          fmt.Sprintf("conf-url-%d", *idx),
		Name:        fmt.Sprintf("URL Rule #%d", *idx),
		Enabled:     true,
		Pattern:     parts[0],
		Replacement: parts[1],
		Action:      strings.ToLower(parts[2]),
	}, true
}

func parseHeaderRewriteLine(line string, idx *int) (HeaderRewriteRule, bool) {
	parts := splitTokens(line)
	if len(parts) < 4 {
		return HeaderRewriteRule{}, false
	}
	scopeRaw := strings.ToLower(parts[0])
	scope := "request"
	if strings.Contains(scopeRaw, "response") {
		scope = "response"
	}

	actionRaw := strings.ToLower(parts[2])
	action := ""
	switch actionRaw {
	case "header-add", "add":
		action = "add"
	case "header-replace", "replace":
		action = "replace"
	case "header-replace-regex", "replace-regex":
		action = "replace-regex"
	case "header-del", "delete", "del":
		action = "delete"
	default:
		return HeaderRewriteRule{}, false
	}

	*idx++
	r := HeaderRewriteRule{
		ID:         fmt.Sprintf("conf-hdr-%d", *idx),
		Name:       fmt.Sprintf("Header Rule #%d", *idx),
		Enabled:    true,
		Scope:      scope,
		URLPattern: parts[1],
		Action:     action,
		HeaderName: parts[3],
	}

	if action == "replace-regex" && len(parts) >= 6 {
		r.MatchPattern = parts[4]
		r.Value = parts[5]
	} else if action != "delete" && len(parts) >= 5 {
		r.Value = strings.Join(parts[4:], " ")
	}
	return r, true
}

func parseBodyRewriteLine(line string, idx *int) (BodyRewriteRule, bool) {
	parts := splitTokens(line)
	if len(parts) < 4 {
		return BodyRewriteRule{}, false
	}
	scopeRaw := strings.ToLower(parts[0])
	scope := "response"
	if strings.Contains(scopeRaw, "request") {
		scope = "request"
	}
	*idx++
	return BodyRewriteRule{
		ID:           fmt.Sprintf("conf-body-%d", *idx),
		Name:         fmt.Sprintf("Body Rule #%d", *idx),
		Enabled:      true,
		Scope:        scope,
		URLPattern:   parts[1],
		Mode:         "regex",
		MatchPattern: parts[2],
		Replacement:  parts[3],
	}, true
}

func parseScriptLine(line string, idx *int) (ScriptRule, bool) {
	name, rhs, ok := strings.Cut(line, "=")
	if !ok {
		return ScriptRule{}, false
	}
	*idx++
	rule := ScriptRule{
		ID:           fmt.Sprintf("conf-js-%d", *idx),
		Name:         strings.TrimSpace(name),
		Enabled:      true,
		Type:         "http-response",
		RequiresBody: true,
		TimeoutMs:    3000,
		Code:         "// 请在此编写脚本代码\n$done({});\n",
	}

	for _, kv := range strings.Split(rhs, ",") {
		k, v, hasEq := strings.Cut(strings.TrimSpace(kv), "=")
		if !hasEq {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "type":
			rule.Type = strings.ToLower(val)
		case "pattern":
			rule.URLPattern = val
		case "requires-body":
			rule.RequiresBody = val == "1" || strings.EqualFold(val, "true")
		case "script-path":
			rule.Code = fmt.Sprintf("// 导入自 script-path: %s\n// 请将脚本内容粘贴到此处\n$done({});\n", val)
		}
	}

	if rule.URLPattern == "" {
		return ScriptRule{}, false
	}
	return rule, true
}

// ExportConf serializes a RuleSet into Shadowrocket / Surge compatible .conf format.
func ExportConf(rs *RuleSet) string {
	var b strings.Builder

	b.WriteString("#!name=RocketProxy Rules\n")
	b.WriteString("#!desc=Exported from RocketProxy\n\n")

	b.WriteString("[MITM]\n")
	b.WriteString(fmt.Sprintf("enable = %v\n", rs.MitM.Enabled))
	if len(rs.MitM.Hostnames) > 0 {
		b.WriteString("hostname = %APPEND% " + strings.Join(rs.MitM.Hostnames, ", ") + "\n")
	}

	if len(rs.URLRewrites) > 0 {
		b.WriteString("\n[URL Rewrite]\n")
		for _, r := range rs.URLRewrites {
			prefix := ""
			if !r.Enabled {
				prefix = "# "
			}
			rep := r.Replacement
			if rep == "" {
				rep = "_"
			}
			b.WriteString(fmt.Sprintf("%s%s %s %s\n", prefix, r.Pattern, rep, r.Action))
		}
	}

	if len(rs.HeaderRewrites) > 0 {
		b.WriteString("\n[Header Rewrite]\n")
		for _, r := range rs.HeaderRewrites {
			prefix := ""
			if !r.Enabled {
				prefix = "# "
			}
			scope := "http-request"
			if r.Scope == "response" {
				scope = "http-response"
			}
			act := "header-" + r.Action
			if r.Action == "delete" {
				act = "header-del"
				b.WriteString(fmt.Sprintf("%s%s %s %s %s\n", prefix, scope, r.URLPattern, act, r.HeaderName))
			} else if r.Action == "replace-regex" {
				b.WriteString(fmt.Sprintf("%s%s %s %s %s %s %s\n", prefix, scope, r.URLPattern, act, r.HeaderName, quoteIfSpace(r.MatchPattern), quoteIfSpace(r.Value)))
			} else {
				b.WriteString(fmt.Sprintf("%s%s %s %s %s %s\n", prefix, scope, r.URLPattern, act, r.HeaderName, quoteIfSpace(r.Value)))
			}
		}
	}

	if len(rs.BodyRewrites) > 0 {
		b.WriteString("\n[Body Rewrite]\n")
		for _, r := range rs.BodyRewrites {
			prefix := ""
			if !r.Enabled {
				prefix = "# "
			}
			scope := "http-response"
			if r.Scope == "request" {
				scope = "http-request"
			}
			b.WriteString(fmt.Sprintf("%s%s %s %s %s\n", prefix, scope, r.URLPattern, quoteIfSpace(r.MatchPattern), quoteIfSpace(r.Replacement)))
		}
	}

	if len(rs.Scripts) > 0 {
		b.WriteString("\n[Script]\n")
		for _, r := range rs.Scripts {
			prefix := ""
			if !r.Enabled {
				prefix = "# "
			}
			reqBody := 0
			if r.RequiresBody {
				reqBody = 1
			}
			b.WriteString(fmt.Sprintf("%s%s = type=%s, pattern=%s, requires-body=%d\n", prefix, r.Name, r.Type, r.URLPattern, reqBody))
		}
	}

	return b.String()
}

func quoteIfSpace(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\"") {
		escaped := strings.ReplaceAll(s, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		return `"` + escaped + `"`
	}
	return s
}

// splitTokens splits a rule line by whitespace while preserving quoted strings.
func splitTokens(line string) []string {
	var tokens []string
	var cur strings.Builder
	inQuote := byte(0)
	escaped := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuote != 0 {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}
