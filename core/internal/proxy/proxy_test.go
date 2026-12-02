package proxy

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"rocket-proxy/internal/ca"
	"rocket-proxy/internal/capture"
	"rocket-proxy/internal/rules"
)

func TestHTTPSMitMAndBodyRewriteEndToEnd(t *testing.T) {
	// 1. Start a local upstream HTTPS server returning gzipped JSON
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/profile":
			payload := `{"user":"alice","plan":"free","echoHeader":"` + r.Header.Get("X-Injected") + `"}`
			var gzBuf bytes.Buffer
			gw := gzip.NewWriter(&gzBuf)
			_, _ = gw.Write([]byte(payload))
			_ = gw.Close()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzBuf.Bytes())
		case "/old":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("should be redirected"))
		default:
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer upstream.Close()

	// 2. Setup CA, Rules, Capture Store, and Proxy Server
	caMgr, err := ca.NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("ca.NewManager: %v", err)
	}

	rs := &rules.RuleSet{
		MitM: rules.MitMConfig{
			Enabled:   true,
			Hostnames: []string{"127.0.0.1", "localhost"},
		},
		URLRewrites: []rules.URLRewriteRule{
			{
				ID:          "r1",
				Name:        "Redirect /old",
				Enabled:     true,
				Pattern:     `^https://127\.0\.0\.1:\d+/old$`,
				Replacement: upstream.URL + "/new",
				Action:      "302",
			},
		},
		HeaderRewrites: []rules.HeaderRewriteRule{
			{
				ID:         "h1",
				Name:       "Inject request header",
				Enabled:    true,
				Scope:      "request",
				URLPattern: `/api/profile`,
				Action:     "add",
				HeaderName: "X-Injected",
				Value:      "hello-upstream",
			},
			{
				ID:         "h2",
				Name:       "Inject response header",
				Enabled:    true,
				Scope:      "response",
				URLPattern: `/api/profile`,
				Action:     "add",
				HeaderName: "X-Proxy-Tag",
				Value:      "RocketProxy",
			},
		},
		BodyRewrites: []rules.BodyRewriteRule{
			{
				ID:           "b1",
				Name:         "Regex rewrite plan",
				Enabled:      true,
				Scope:        "response",
				URLPattern:   `/api/profile`,
				Mode:         "regex",
				MatchPattern: `"plan":"free"`,
				Replacement:  `"plan":"pro"`,
			},
		},
		Scripts: []rules.ScriptRule{
			{
				ID:           "s1",
				Name:         "JS enrich",
				Enabled:      true,
				Type:         "http-response",
				URLPattern:   `/api/profile`,
				RequiresBody: true,
				TimeoutMs:    2000,
				Code: `
					let d = JSON.parse($response.body);
					d.viaJS = true;
					$done({ body: JSON.stringify(d) });
				`,
			},
		},
	}

	engine := rules.NewEngine(rs)
	store := capture.NewStore(100)
	proxySrv := httptest.NewServer(NewServer(caMgr, engine, store, Options{InsecureUpstream: true}))
	defer proxySrv.Close()

	// 3. Configure an HTTP client trusting RocketProxy's Root CA and routing through proxySrv
	proxyURL, _ := url.Parse(proxySrv.URL)
	roots := x509.NewCertPool()
	roots.AddCert(caMgr.RootCert())

	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: roots,
			},
		},
	}

	// 4. Test HTTPS MitM + gzip decompression + request header + regex body + JS body rewrite
	resp, err := client.Get(upstream.URL + "/api/profile")
	if err != nil {
		t.Fatalf("GET /api/profile via proxy failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(bodyBytes))
	}
	if resp.Header.Get("X-Proxy-Tag") != "RocketProxy" {
		t.Fatalf("missing injected response header X-Proxy-Tag")
	}

	var parsed map[string]any
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		t.Fatalf("invalid JSON response: %v (%s)", err, string(bodyBytes))
	}
	if parsed["plan"] != "pro" || parsed["viaJS"] != true || parsed["echoHeader"] != "hello-upstream" {
		t.Fatalf("unexpected rewritten payload: %s", string(bodyBytes))
	}

	// 5. Test HTTPS 302 redirect rule
	resp2, err := client.Get(upstream.URL + "/old")
	if err != nil {
		t.Fatalf("GET /old failed: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != 302 || !strings.HasSuffix(resp2.Header.Get("Location"), "/new") {
		t.Fatalf("expected 302 -> /new, got %d Location=%q", resp2.StatusCode, resp2.Header.Get("Location"))
	}

	// 6. Verify capture store recorded both transactions with before/after bodies
	list := store.List()
	if len(list) < 2 {
		t.Fatalf("expected >= 2 captured records, got %d", len(list))
	}
	// Find /api/profile record
	var found *capture.Record
	for _, s := range list {
		if strings.Contains(s.URL, "/api/profile") {
			r, _ := store.Get(s.ID)
			found = r
			break
		}
	}
	if found == nil || !found.MitM || !found.Modified {
		t.Fatalf("expected MitM & Modified capture record, got %+v", found)
	}
	if !strings.Contains(found.OrigResBody, `"plan":"free"`) || !strings.Contains(found.ModResBody, `"plan":"pro"`) {
		t.Fatalf("expected before/after body diff in capture record: orig=%s mod=%s", found.OrigResBody, found.ModResBody)
	}
}
