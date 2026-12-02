package webui

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"rocket-proxy/internal/ca"
	"rocket-proxy/internal/capture"
	"rocket-proxy/internal/config"
	"rocket-proxy/internal/rules"
)

//go:embed static/*
var staticFS embed.FS

type Server struct {
	caMgr     *ca.Manager
	engine    *rules.Engine
	cfgStore  *config.Store
	capStore  *capture.Store
	proxyPort int
	uiPort    int
	mux       *http.ServeMux
}

func NewServer(
	caMgr *ca.Manager,
	engine *rules.Engine,
	cfgStore *config.Store,
	capStore *capture.Store,
	proxyPort int,
	uiPort int,
) *Server {
	s := &Server{
		caMgr:     caMgr,
		engine:    engine,
		cfgStore:  cfgStore,
		capStore:  capStore,
		proxyPort: proxyPort,
		uiPort:    uiPort,
		mux:       http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	// CA certificate downloads
	s.mux.HandleFunc("GET /ca.crt", s.handleDownloadCRT)
	s.mux.HandleFunc("GET /ca.pem", s.handleDownloadPEM)
	s.mux.HandleFunc("GET /ca.mobileconfig", s.handleDownloadMobileConfig)
	s.mux.HandleFunc("POST /api/ca/regenerate", s.handleRegenerateCA)

	// Status & stats
	s.mux.HandleFunc("GET /api/status", s.handleStatus)

	// Rules management
	s.mux.HandleFunc("GET /api/rules", s.handleGetRules)
	s.mux.HandleFunc("PUT /api/rules", s.handlePutRules)
	s.mux.HandleFunc("GET /api/rules/export-conf", s.handleExportConf)
	s.mux.HandleFunc("POST /api/rules/import-conf", s.handleImportConf)
	s.mux.HandleFunc("POST /api/mitm/hostname", s.handleAddMitMHostname)
	s.mux.HandleFunc("POST /api/test-rule", s.handleTestRule)

	// Traffic capture
	s.mux.HandleFunc("GET /api/traffic", s.handleListTraffic)
	s.mux.HandleFunc("DELETE /api/traffic", s.handleClearTraffic)
	s.mux.HandleFunc("GET /api/traffic/stream", s.handleStreamTraffic)
	s.mux.HandleFunc("GET /api/traffic/{id}", s.handleGetTrafficDetail)

	// Embedded frontend
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	s.mux.Handle("GET /", http.FileServer(http.FS(sub)))
}

func (s *Server) handleDownloadCRT(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="RocketProxyRootCA.crt"`)
	_, _ = w.Write(s.caMgr.RootCertDER())
}

func (s *Server) handleDownloadPEM(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="RocketProxyRootCA.pem"`)
	_, _ = w.Write(s.caMgr.RootCertPEM())
}

func (s *Server) handleDownloadMobileConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="RocketProxy.mobileconfig"`)
	_, _ = w.Write(s.caMgr.MobileConfig())
}

func (s *Server) handleRegenerateCA(w http.ResponseWriter, r *http.Request) {
	if err := s.caMgr.Regenerate(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.caMgr.Info())
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	rs := s.engine.GetRuleSet()
	writeJSON(w, http.StatusOK, map[string]any{
		"proxyPort":   s.proxyPort,
		"uiPort":      s.uiPort,
		"lanIPs":      detectLANIPs(),
		"mitmEnabled": rs.MitM.Enabled,
		"ca":          s.caMgr.Info(),
		"stats":       s.capStore.Stats(),
		"configPath":  s.cfgStore.Path(),
		"caDir":       s.caMgr.CertDir(),
	})
}

func (s *Server) handleGetRules(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.GetRuleSet())
}

func (s *Server) handlePutRules(w http.ResponseWriter, r *http.Request) {
	var rs rules.RuleSet
	if err := json.NewDecoder(r.Body).Decode(&rs); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	s.engine.SetRuleSet(&rs)
	if err := s.cfgStore.Save(s.engine.GetRuleSet()); err != nil {
		writeError(w, http.StatusInternalServerError, "save config failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.engine.GetRuleSet())
}

func (s *Server) handleExportConf(w http.ResponseWriter, r *http.Request) {
	conf := rules.ExportConf(s.engine.GetRuleSet())
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(conf))
}

func (s *Server) handleImportConf(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Conf string `json:"conf"`
		Mode string `json:"mode"` // "merge" or "replace"
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	parsed, err := rules.ParseConf(body.Conf)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if strings.EqualFold(body.Mode, "replace") {
		s.engine.SetRuleSet(parsed)
	} else {
		cur := s.engine.GetRuleSet()
		existingHosts := make(map[string]bool)
		for _, h := range cur.MitM.Hostnames {
			existingHosts[strings.ToLower(h)] = true
		}
		for _, h := range parsed.MitM.Hostnames {
			if !existingHosts[strings.ToLower(h)] {
				cur.MitM.Hostnames = append(cur.MitM.Hostnames, h)
				existingHosts[strings.ToLower(h)] = true
			}
		}
		cur.URLRewrites = append(cur.URLRewrites, parsed.URLRewrites...)
		cur.HeaderRewrites = append(cur.HeaderRewrites, parsed.HeaderRewrites...)
		cur.BodyRewrites = append(cur.BodyRewrites, parsed.BodyRewrites...)
		cur.Scripts = append(cur.Scripts, parsed.Scripts...)
		s.engine.SetRuleSet(cur)
	}

	if err := s.cfgStore.Save(s.engine.GetRuleSet()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.engine.GetRuleSet())
}

func (s *Server) handleAddMitMHostname(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Hostname string `json:"hostname"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	host := strings.TrimSpace(body.Hostname)
	if host == "" {
		writeError(w, http.StatusBadRequest, "hostname required")
		return
	}

	rs := s.engine.GetRuleSet()
	rs.MitM.Enabled = true
	exists := false
	for _, h := range rs.MitM.Hostnames {
		if strings.EqualFold(h, host) {
			exists = true
			break
		}
	}
	if !exists {
		rs.MitM.Hostnames = append(rs.MitM.Hostnames, host)
	}
	s.engine.SetRuleSet(rs)
	_ = s.cfgStore.Save(s.engine.GetRuleSet())
	writeJSON(w, http.StatusOK, s.engine.GetRuleSet())
}

func (s *Server) handleTestRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL         string            `json:"url"`
		Method      string            `json:"method"`
		StatusCode  int               `json:"statusCode"`
		Headers     map[string]string `json:"headers"`
		Body        string            `json:"body"`
		UseCurrent  bool              `json:"useCurrent"`
		ScriptCode  string            `json:"scriptCode"`
		ScriptType  string            `json:"scriptType"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Method == "" {
		body.Method = "GET"
	}
	if body.StatusCode == 0 {
		body.StatusCode = 200
	}
	if body.URL == "" {
		body.URL = "https://httpbin.org/get"
	}

	hdrs := make(http.Header)
	for k, v := range body.Headers {
		hdrs.Set(k, v)
	}
	if hdrs.Get("Content-Type") == "" {
		hdrs.Set("Content-Type", "application/json")
	}

	eng := s.engine
	if !body.UseCurrent && strings.TrimSpace(body.ScriptCode) != "" {
		st := body.ScriptType
		if st == "" {
			st = "http-response"
		}
		eng = rules.NewEngine(&rules.RuleSet{
			Scripts: []rules.ScriptRule{{
				ID:           "sandbox-test",
				Name:         "Sandbox Script",
				Enabled:      true,
				Type:         st,
				URLPattern:   ".*",
				RequiresBody: true,
				TimeoutMs:    3000,
				Code:         body.ScriptCode,
			}},
		})
	}

	reqData := &rules.RequestData{
		Method:  body.Method,
		URL:     body.URL,
		Headers: hdrs.Clone(),
		Body:    []byte(body.Body),
	}

	if body.ScriptType == "http-request" && !body.UseCurrent {
		eval := eng.EvalRequest(reqData)
		resp := map[string]any{
			"modified":     eval.Modified,
			"matchedRules": eval.MatchedRules,
			"logs":         eval.ScriptLogs,
			"resultUrl":    reqData.URL,
			"resultBody":   string(reqData.Body),
			"resultHeaders": reqData.Headers,
		}
		if eval.ShortCircuit != nil {
			resp["shortCircuit"] = map[string]any{
				"statusCode": eval.ShortCircuit.StatusCode,
				"headers":    eval.ShortCircuit.Headers,
				"body":       string(eval.ShortCircuit.Body),
			}
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	respData := &rules.ResponseData{
		StatusCode: body.StatusCode,
		Headers:    hdrs.Clone(),
		Body:       []byte(body.Body),
	}
	eval := eng.EvalResponse(reqData, respData)
	writeJSON(w, http.StatusOK, map[string]any{
		"modified":      eval.Modified,
		"matchedRules":  eval.MatchedRules,
		"logs":          eval.ScriptLogs,
		"resultStatus":  respData.StatusCode,
		"resultHeaders": respData.Headers,
		"resultBody":    string(respData.Body),
	})
}

func (s *Server) handleListTraffic(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.capStore.List())
}

func (s *Server) handleClearTraffic(w http.ResponseWriter, r *http.Request) {
	s.capStore.Clear()
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
}

func (s *Server) handleGetTrafficDetail(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	rec, ok := s.capStore.Get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "record not found")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleStreamTraffic(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch, unsub := s.capStore.Subscribe()
	defer unsub()

	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case summary, ok := <-ch:
			if !ok {
				return
			}
			data, _ := json.Marshal(summary)
			_, _ = fmt.Fprintf(w, "event: traffic\ndata: %s\n\n", data)
			flusher.Flush()
		case <-ticker.C:
			_, _ = fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func detectLANIPs() []string {
	var preferred []string
	var fallback []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{"127.0.0.1"}
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
					// Skip CGNAT/TUN benchmark range 198.18.0.0/15 from primary priority
					if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
						fallback = append(fallback, v4.String())
					} else if v4[0] == 192 && v4[1] == 168 || v4[0] == 10 || (v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) {
						preferred = append(preferred, v4.String())
					} else {
						fallback = append(fallback, v4.String())
					}
				}
			}
		}
	}
	ips := append(preferred, fallback...)
	if len(ips) == 0 {
		ips = append(ips, "127.0.0.1")
	}
	return ips
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
