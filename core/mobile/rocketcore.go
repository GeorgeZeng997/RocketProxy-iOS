// Package rocketcore provides the gomobile-compatible bridge for iOS (RocketCore.xcframework).
package rocketcore

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"rocket-proxy/internal/ca"
	"rocket-proxy/internal/capture"
	"rocket-proxy/internal/config"
	"rocket-proxy/internal/proxy"
	"rocket-proxy/internal/rules"
	"rocket-proxy/internal/webui"
)

// Controller manages the lifecycle of RocketProxy inside an iOS App or NEPacketTunnelProvider.
type Controller struct {
	mu          sync.Mutex
	dataDir     string
	caMgr       *ca.Manager
	cfgStore    *config.Store
	engine      *rules.Engine
	capStore    *capture.Store
	proxySrv    *http.Server
	uiSrv       *http.Server
	proxyPort   int
	uiPort      int
	running     bool
	insecureTLS bool
}

// TuneMemoryForExtension lowers Go's memory ceiling so NEPacketTunnelProvider stays well under iOS Jetsam limits.
func TuneMemoryForExtension(limitMB int) {
	if limitMB <= 0 {
		limitMB = 24
	}
	debug.SetGCPercent(20)
	debug.SetMemoryLimit(int64(limitMB) * 1024 * 1024)
}

// NewController initializes CA storage, rule persistence, and the rewrite engine in dataDir.
func NewController(dataDir string) (*Controller, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("dataDir is required")
	}

	caMgr, err := ca.NewManager(filepath.Join(dataDir, "ca"))
	if err != nil {
		return nil, fmt.Errorf("init CA: %w", err)
	}

	cfgStore := config.NewStore(filepath.Join(dataDir, "rules.json"))
	rs, err := cfgStore.Load()
	if err != nil {
		return nil, fmt.Errorf("load rules: %w", err)
	}

	return &Controller{
		dataDir:  dataDir,
		caMgr:    caMgr,
		cfgStore: cfgStore,
		engine:   rules.NewEngine(rs),
		capStore: capture.NewStore(200),
	}, nil
}

// SetInsecureUpstream toggles skipping upstream TLS verification (useful in unit tests).
func (c *Controller) SetInsecureUpstream(insecure bool) {
	c.mu.Lock()
	c.insecureTLS = insecure
	c.mu.Unlock()
}

// Start launches the local HTTP/HTTPS MitM proxy and local management/CA HTTP server on 127.0.0.1.
func (c *Controller) Start(proxyPort int, uiPort int) error {
	if proxyPort <= 0 {
		proxyPort = 8888
	}
	if uiPort <= 0 {
		uiPort = 8889
	}
	return c.StartWithHost("127.0.0.1", proxyPort, uiPort)
}

// StartWithHost launches the proxy and UI HTTP server on the specified bind address.
// Passing port 0 asks the OS to assign an ephemeral port (useful for automated tests).
func (c *Controller) StartWithHost(bindHost string, proxyPort int, uiPort int) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.running {
		return nil
	}
	if bindHost == "" {
		bindHost = "127.0.0.1"
	}
	if proxyPort < 0 {
		proxyPort = 8888
	}
	if uiPort < 0 {
		uiPort = 8889
	}

	proxyAddr := fmt.Sprintf("%s:%d", bindHost, proxyPort)
	proxyLn, err := net.Listen("tcp", proxyAddr)
	if err != nil {
		return fmt.Errorf("listen proxy %s: %w", proxyAddr, err)
	}

	uiAddr := fmt.Sprintf("%s:%d", bindHost, uiPort)
	uiLn, err := net.Listen("tcp", uiAddr)
	if err != nil {
		_ = proxyLn.Close()
		return fmt.Errorf("listen ui %s: %w", uiAddr, err)
	}

	// Capture actual ephemeral ports if 0 was requested
	actualProxyPort := proxyLn.Addr().(*net.TCPAddr).Port
	actualUIPort := uiLn.Addr().(*net.TCPAddr).Port

	c.proxyPort = actualProxyPort
	c.uiPort = actualUIPort

	c.proxySrv = &http.Server{
		Handler: proxy.NewServer(c.caMgr, c.engine, c.capStore, proxy.Options{
			InsecureUpstream: c.insecureTLS,
			UIAddr:           uiAddr,
		}),
		ReadHeaderTimeout: 30 * time.Second,
	}

	c.uiSrv = &http.Server{
		Handler:           webui.NewServer(c.caMgr, c.engine, c.cfgStore, c.capStore, actualProxyPort, actualUIPort),
		ReadHeaderTimeout: 30 * time.Second,
	}

	c.running = true

	go func() {
		_ = c.proxySrv.Serve(proxyLn)
	}()
	go func() {
		_ = c.uiSrv.Serve(uiLn)
	}()

	return nil
}

// Stop gracefully shuts down both proxy and UI servers.
func (c *Controller) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	proxySrv := c.proxySrv
	uiSrv := c.uiSrv
	c.proxySrv = nil
	c.uiSrv = nil
	c.running = false
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if proxySrv != nil {
		_ = proxySrv.Shutdown(ctx)
	}
	if uiSrv != nil {
		_ = uiSrv.Shutdown(ctx)
	}
	return nil
}

func (c *Controller) IsRunning() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

func (c *Controller) ProxyPort() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.proxyPort
}

func (c *Controller) UIPort() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.uiPort
}

// ReloadRulesFromDisk reloads rules.json from the shared App Group directory without restarting the tunnel.
func (c *Controller) ReloadRulesFromDisk() error {
	rs, err := c.cfgStore.Load()
	if err != nil {
		return err
	}
	c.engine.SetRuleSet(rs)
	return nil
}

func (c *Controller) GetStatusJSON() string {
	c.mu.Lock()
	running := c.running
	pPort := c.proxyPort
	uPort := c.uiPort
	c.mu.Unlock()

	rs := c.engine.GetRuleSet()
	b, _ := json.Marshal(map[string]any{
		"running":     running,
		"proxyPort":   pPort,
		"uiPort":      uPort,
		"mitmEnabled": rs.MitM.Enabled,
		"ca":          c.caMgr.Info(),
		"stats":       c.capStore.Stats(),
	})
	return string(b)
}

func (c *Controller) GetRulesJSON() string {
	b, _ := json.Marshal(c.engine.GetRuleSet())
	return string(b)
}

func (c *Controller) SaveRulesJSON(rulesJSON string) error {
	var rs rules.RuleSet
	if err := json.Unmarshal([]byte(rulesJSON), &rs); err != nil {
		return fmt.Errorf("invalid rules JSON: %w", err)
	}
	c.engine.SetRuleSet(&rs)
	return c.cfgStore.Save(c.engine.GetRuleSet())
}

func (c *Controller) SetMitMEnabled(enabled bool) error {
	rs := c.engine.GetRuleSet()
	rs.MitM.Enabled = enabled
	c.engine.SetRuleSet(rs)
	return c.cfgStore.Save(c.engine.GetRuleSet())
}

func (c *Controller) AddMitMHostname(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("empty hostname")
	}
	rs := c.engine.GetRuleSet()
	rs.MitM.Enabled = true
	for _, h := range rs.MitM.Hostnames {
		if strings.EqualFold(h, host) {
			return nil
		}
	}
	rs.MitM.Hostnames = append(rs.MitM.Hostnames, host)
	c.engine.SetRuleSet(rs)
	return c.cfgStore.Save(c.engine.GetRuleSet())
}

func (c *Controller) ExportConf() string {
	return rules.ExportConf(c.engine.GetRuleSet())
}

func (c *Controller) ImportConf(conf string, replace bool) error {
	parsed, err := rules.ParseConf(conf)
	if err != nil {
		return err
	}
	if replace {
		c.engine.SetRuleSet(parsed)
	} else {
		cur := c.engine.GetRuleSet()
		seen := make(map[string]bool)
		for _, h := range cur.MitM.Hostnames {
			seen[strings.ToLower(h)] = true
		}
		for _, h := range parsed.MitM.Hostnames {
			if !seen[strings.ToLower(h)] {
				cur.MitM.Hostnames = append(cur.MitM.Hostnames, h)
				seen[strings.ToLower(h)] = true
			}
		}
		cur.URLRewrites = append(cur.URLRewrites, parsed.URLRewrites...)
		cur.HeaderRewrites = append(cur.HeaderRewrites, parsed.HeaderRewrites...)
		cur.BodyRewrites = append(cur.BodyRewrites, parsed.BodyRewrites...)
		cur.Scripts = append(cur.Scripts, parsed.Scripts...)
		c.engine.SetRuleSet(cur)
	}
	return c.cfgStore.Save(c.engine.GetRuleSet())
}

func (c *Controller) GetTrafficListJSON() string {
	b, _ := json.Marshal(c.capStore.List())
	return string(b)
}

func (c *Controller) GetTrafficDetailJSON(id int64) string {
	rec, ok := c.capStore.Get(id)
	if !ok {
		return "{}"
	}
	b, _ := json.Marshal(rec)
	return string(b)
}

func (c *Controller) ClearTraffic() {
	c.capStore.Clear()
}

func (c *Controller) GetCAInfoJSON() string {
	b, _ := json.Marshal(c.caMgr.Info())
	return string(b)
}

func (c *Controller) GetRootCertDER() []byte {
	return c.caMgr.RootCertDER()
}

func (c *Controller) GetMobileConfig() []byte {
	return c.caMgr.MobileConfig()
}

func (c *Controller) RegenerateCA() error {
	return c.caMgr.Regenerate()
}

// EvalResponseDryRun lets iOS UI or XCTest verify Body Rewrite and JS script rules directly.
func (c *Controller) EvalResponseDryRun(targetURL string, body string) string {
	reqData := &rules.RequestData{
		Method:  "GET",
		URL:     targetURL,
		Headers: http.Header{"User-Agent": []string{"RocketProxy-iOS"}},
	}
	respData := &rules.ResponseData{
		StatusCode: 200,
		Headers:    http.Header{"Content-Type": []string{"application/json"}},
		Body:       []byte(body),
	}
	eval := c.engine.EvalResponse(reqData, respData)
	out, _ := json.Marshal(map[string]any{
		"modified":     eval.Modified,
		"matchedRules": eval.MatchedRules,
		"scriptLogs":   eval.ScriptLogs,
		"statusCode":   respData.StatusCode,
		"headers":      respData.Headers,
		"body":         string(respData.Body),
	})
	return string(out)
}
