package rules

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/dop251/goja"
)

// KVStore backs $persistentStore in JS scripts.
type KVStore struct {
	mu   sync.RWMutex
	data map[string]string
}

func NewKVStore() *KVStore {
	return &KVStore{data: make(map[string]string)}
}

func (s *KVStore) Read(key string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.data[key]
	return v, ok
}

func (s *KVStore) Write(val, key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[key] = val
	return true
}

// ScriptOutput holds the mutations requested by $done(...) in a JS script.
type ScriptOutput struct {
	Modified     bool
	HasStatus    bool
	Status       int
	HasURL       bool
	URL          string
	HasBody      bool
	Body         []byte
	HasHeaders   bool
	Headers      map[string]string
	ShortCircuit *SyntheticResponse
	Logs         []string
	Err          error
}

// SyntheticResponse is returned when an http-request script calls $done({response: {...}})
// or when a URL rewrite rule triggers reject/redirect.
type SyntheticResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

func runJSScript(
	code string,
	timeoutMs int,
	kv *KVStore,
	req *RequestData,
	resp *ResponseData,
) *ScriptOutput {
	out := &ScriptOutput{}
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}

	vm := goja.New()
	timer := time.AfterFunc(time.Duration(timeoutMs)*time.Millisecond, func() {
		vm.Interrupt("script execution timeout")
	})
	defer timer.Stop()

	appendLog := func(level string, args []goja.Value) {
		parts := make([]string, len(args))
		for i, a := range args {
			if a == nil || goja.IsUndefined(a) {
				parts[i] = "undefined"
			} else if goja.IsNull(a) {
				parts[i] = "null"
			} else {
				parts[i] = a.String()
			}
		}
		out.Logs = append(out.Logs, fmt.Sprintf("[%s] %s", level, strings.Join(parts, " ")))
	}

	// console
	consoleObj := vm.NewObject()
	_ = consoleObj.Set("log", func(call goja.FunctionCall) goja.Value {
		appendLog("LOG", call.Arguments)
		return goja.Undefined()
	})
	_ = consoleObj.Set("info", func(call goja.FunctionCall) goja.Value {
		appendLog("INFO", call.Arguments)
		return goja.Undefined()
	})
	_ = consoleObj.Set("warn", func(call goja.FunctionCall) goja.Value {
		appendLog("WARN", call.Arguments)
		return goja.Undefined()
	})
	_ = consoleObj.Set("error", func(call goja.FunctionCall) goja.Value {
		appendLog("ERROR", call.Arguments)
		return goja.Undefined()
	})
	_ = vm.Set("console", consoleObj)

	// $environment
	_ = vm.Set("$environment", map[string]any{
		"system":  "RocketProxy",
		"version": "1.0.0",
	})

	// $notification
	notifObj := vm.NewObject()
	_ = notifObj.Set("post", func(call goja.FunctionCall) goja.Value {
		appendLog("NOTIFY", call.Arguments)
		return goja.Undefined()
	})
	_ = vm.Set("$notification", notifObj)

	// $persistentStore
	storeObj := vm.NewObject()
	_ = storeObj.Set("read", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 1 || kv == nil {
			return goja.Null()
		}
		if v, ok := kv.Read(call.Arguments[0].String()); ok {
			return vm.ToValue(v)
		}
		return goja.Null()
	})
	_ = storeObj.Set("write", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 2 || kv == nil {
			return vm.ToValue(false)
		}
		ok := kv.Write(call.Arguments[0].String(), call.Arguments[1].String())
		return vm.ToValue(ok)
	})
	_ = vm.Set("$persistentStore", storeObj)

	// $request
	if req != nil {
		_ = vm.Set("$request", map[string]any{
			"url":     req.URL,
			"method":  req.Method,
			"headers": headerToFlatMap(req.Headers),
			"body":    string(req.Body),
		})
	}

	// $response
	if resp != nil {
		_ = vm.Set("$response", map[string]any{
			"status":  resp.StatusCode,
			"headers": headerToFlatMap(resp.Headers),
			"body":    string(resp.Body),
		})
	}

	doneCalled := false
	_ = vm.Set("$done", func(call goja.FunctionCall) goja.Value {
		if doneCalled {
			return goja.Undefined()
		}
		doneCalled = true
		if len(call.Arguments) == 0 || goja.IsUndefined(call.Arguments[0]) || goja.IsNull(call.Arguments[0]) {
			return goja.Undefined()
		}
		arg := call.Arguments[0].Export()
		m, ok := arg.(map[string]any)
		if !ok {
			return goja.Undefined()
		}

		// Check short-circuit { response: { status, headers, body } } on http-request
		if respObj, ok := m["response"].(map[string]any); ok {
			sr := &SyntheticResponse{
				StatusCode: http.StatusOK,
				Headers:    make(http.Header),
			}
			if st, ok := toInt(respObj["status"]); ok && st >= 100 && st <= 599 {
				sr.StatusCode = st
			}
			if hdrs, ok := toStringMap(respObj["headers"]); ok {
				for k, v := range hdrs {
					sr.Headers.Set(k, v)
				}
			}
			if b, ok := respObj["body"]; ok && b != nil {
				sr.Body = []byte(fmt.Sprint(b))
			}
			out.ShortCircuit = sr
			out.Modified = true
			return goja.Undefined()
		}

		if u, ok := m["url"].(string); ok && u != "" {
			out.HasURL = true
			out.URL = u
			out.Modified = true
		}
		if st, ok := toInt(m["status"]); ok && st >= 100 && st <= 599 {
			out.HasStatus = true
			out.Status = st
			out.Modified = true
		}
		if hdrs, ok := toStringMap(m["headers"]); ok {
			out.HasHeaders = true
			out.Headers = hdrs
			out.Modified = true
		}
		if b, exists := m["body"]; exists && b != nil {
			out.HasBody = true
			out.Body = []byte(fmt.Sprint(b))
			out.Modified = true
		}
		return goja.Undefined()
	})

	if _, err := vm.RunString(code); err != nil {
		out.Err = err
		out.Logs = append(out.Logs, "[ERROR] "+err.Error())
	}
	return out
}

func headerToFlatMap(h http.Header) map[string]string {
	m := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) > 0 {
			m[k] = strings.Join(vals, ", ")
		}
	}
	return m
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	default:
		return 0, false
	}
}

func toStringMap(v any) (map[string]string, bool) {
	raw, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	out := make(map[string]string, len(raw))
	for k, val := range raw {
		if val != nil {
			out[k] = fmt.Sprint(val)
		}
	}
	return out, true
}
