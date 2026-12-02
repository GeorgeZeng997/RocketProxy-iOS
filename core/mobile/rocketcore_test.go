package rocketcore

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestControllerLifecycleAndDryRun(t *testing.T) {
	dir := t.TempDir()
	ctrl, err := NewController(dir)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	if err := ctrl.StartWithHost("127.0.0.1", 0, 0); err != nil {
		t.Fatalf("StartWithHost: %v", err)
	}
	defer func() { _ = ctrl.Stop() }()

	if !ctrl.IsRunning() || ctrl.ProxyPort() == 0 || ctrl.UIPort() == 0 {
		t.Fatalf("expected running controller with bound ports")
	}

	// Verify mobileconfig endpoint works
	resp, err := http.Get("http://127.0.0.1:" + itoa(ctrl.UIPort()) + "/ca.mobileconfig")
	if err != nil {
		t.Fatalf("GET mobileconfig: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 for mobileconfig, got %d", resp.StatusCode)
	}

	// Test default JS script rule via dry-run
	resJSON := ctrl.EvalResponseDryRun("https://httpbin.org/get", `{"origin":"1.2.3.4"}`)
	var parsed map[string]any
	if err := json.Unmarshal([]byte(resJSON), &parsed); err != nil {
		t.Fatalf("unmarshal dryrun: %v", err)
	}
	if parsed["modified"] != true {
		t.Fatalf("expected modified=true, got %s", resJSON)
	}
	if !strings.Contains(parsed["body"].(string), "rocket_proxy") {
		t.Fatalf("expected rewritten rocket_proxy field, got %s", parsed["body"])
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
