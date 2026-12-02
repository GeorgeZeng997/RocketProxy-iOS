package proxy

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/andybalholm/brotli"

	"rocket-proxy/internal/ca"
	"rocket-proxy/internal/capture"
	"rocket-proxy/internal/rules"
)

const (
	maxInspectBodyBytes = 16 * 1024 * 1024 // 16 MB max body buffered for rewrite
)

// Options configures the proxy server.
type Options struct {
	InsecureUpstream bool // Skip upstream TLS cert verification (for local self-signed servers/tests)
	UIAddr           string
}

// Server is the HTTP/HTTPS MitM proxy handler.
type Server struct {
	ca        *ca.Manager
	engine    *rules.Engine
	store     *capture.Store
	transport *http.Transport
	opts      Options
}

func NewServer(caMgr *ca.Manager, engine *rules.Engine, store *capture.Store, opts Options) *Server {
	tr := &http.Transport{
		Proxy:                 nil, // Never loop back into system proxy
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: opts.InsecureUpstream,
		},
	}

	return &Server{
		ca:        caMgr,
		engine:    engine,
		store:     store,
		transport: tr,
		opts:      opts,
	}
}

// ServeHTTP handles both standard HTTP proxy requests and HTTPS CONNECT tunnels.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}

	// Magic domain for easy mobile Root CA installation when proxy is configured on phone
	hostOnly := stripPort(r.Host)
	if strings.EqualFold(hostOnly, "rocket.proxy") || strings.EqualFold(hostOnly, "mitm.it") {
		s.serveMagicDomain(w, r)
		return
	}

	if r.URL.Scheme == "" {
		r.URL.Scheme = "http"
	}
	if r.URL.Host == "" {
		r.URL.Host = r.Host
	}

	s.handleHTTP(w, r, false)
}

func (s *Server) serveMagicDomain(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/ca.crt", "/cert.crt":
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="RocketProxyRootCA.crt"`)
		_, _ = w.Write(s.ca.RootCertDER())
	case "/ca.pem":
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="RocketProxyRootCA.pem"`)
		_, _ = w.Write(s.ca.RootCertPEM())
	case "/ca.mobileconfig":
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", `attachment; filename="RocketProxy.mobileconfig"`)
		_, _ = w.Write(s.ca.MobileConfig())
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>RocketProxy 证书安装</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:480px;margin:40px auto;padding:0 20px;background:#0f172a;color:#f8fafc}
a.btn{display:block;text-align:center;padding:14px 18px;margin:14px 0;border-radius:10px;background:#3b82f6;color:#fff;text-decoration:none;font-weight:600}
a.btn.sec{background:#1e293b;border:1px solid #334155}
.tip{font-size:14px;color:#94a3b8;line-height:1.6}</style></head><body>
<h2>RocketProxy CA 证书安装</h2>
<p class="tip">请选择对应设备的安装方式：</p>
<a class="btn" href="/ca.mobileconfig">iPhone / iPad 一键安装描述文件 (.mobileconfig)</a>
<a class="btn sec" href="/ca.crt">下载 DER 证书 (.crt / Windows & Android)</a>
<a class="btn sec" href="/ca.pem">下载 PEM 证书 (.pem)</a>
<p class="tip">iOS 安装后请前往：<strong>设置 → 通用 → VPN 与设备管理</strong> 安装描述文件，再前往 <strong>设置 → 通用 → 关于本机 → 证书信任设置</strong> 开启完全信任。</p>
</body></html>`))
	}
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	targetAddr := r.Host
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":443"
	}
	targetHost := stripPort(targetAddr)

	clientConn, bufRW, err := hijacker.Hijack()
	if err != nil {
		return
	}

	if !s.engine.ShouldMitM(targetHost) {
		s.tunnelTransparent(clientConn, targetAddr, targetHost)
		return
	}

	// Acknowledge CONNECT tunnel and start TLS MitM handshake
	_, err = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if err != nil {
		_ = clientConn.Close()
		return
	}

	// Preserve any buffered bytes from hijack reader
	var rawConn net.Conn = clientConn
	if bufRW != nil && bufRW.Reader.Buffered() > 0 {
		rawConn = &bufferedConn{Conn: clientConn, r: bufRW.Reader}
	}

	tlsCfg := &tls.Config{
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := targetHost
			if hello != nil && hello.ServerName != "" {
				name = hello.ServerName
			}
			return s.ca.GetCertificate(name)
		},
	}

	tlsConn := tls.Server(rawConn, tlsCfg)
	defer tlsConn.Close()

	_ = tlsConn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		s.store.Add(&capture.Record{
			Method:   "CONNECT",
			Scheme:   "https",
			Host:     targetHost,
			URL:      "https://" + targetAddr,
			MitM:     true,
			Error:    "TLS handshake failed: " + err.Error(),
		})
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	// Serve one or more HTTP/1.1 requests over the decrypted TLS stream
	reader := bufio.NewReader(tlsConn)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		_ = tlsConn.SetReadDeadline(time.Time{})

		req.URL.Scheme = "https"
		if req.Host != "" {
			req.URL.Host = req.Host
		} else {
			req.URL.Host = targetAddr
			req.Host = targetHost
		}

		// Handle magic domain over HTTPS if requested
		if strings.EqualFold(stripPort(req.Host), "rocket.proxy") || strings.EqualFold(stripPort(req.Host), "mitm.it") {
			recW := newRawResponseWriter(tlsConn, req)
			s.serveMagicDomain(recW, req)
			_ = recW.Flush()
			if req.Close {
				return
			}
			continue
		}

		keepAlive := s.handleMitMRequest(tlsConn, req)
		if !keepAlive || req.Close {
			return
		}
	}
}

func (s *Server) tunnelTransparent(clientConn net.Conn, targetAddr, targetHost string) {
	defer clientConn.Close()
	start := time.Now()

	upstreamConn, err := net.DialTimeout("tcp", targetAddr, 15*time.Second)
	if err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		s.store.Add(&capture.Record{
			Method:     "CONNECT",
			Scheme:     "https",
			Host:       targetHost,
			URL:        "https://" + targetAddr,
			StatusCode: 502,
			DurationMs: time.Since(start).Milliseconds(),
			Tunneled:   true,
			Error:      err.Error(),
		})
		return
	}
	defer upstreamConn.Close()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	s.store.Add(&capture.Record{
		Method:     "CONNECT",
		Scheme:     "https",
		Host:       targetHost,
		URL:        "https://" + targetAddr,
		StatusCode: 200,
		DurationMs: time.Since(start).Milliseconds(),
		Tunneled:   true,
	})

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstreamConn, clientConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstreamConn)
		done <- struct{}{}
	}()
	<-done
}

// handleHTTP handles plain HTTP requests via ResponseWriter.
func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request, isMitM bool) {
	resp, rec := s.processRequest(r, isMitM)
	if rec != nil {
		s.store.Add(rec)
	}
	if resp == nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// handleMitMRequest handles a single HTTP request over a hijacked TLS connection.
func (s *Server) handleMitMRequest(conn net.Conn, r *http.Request) bool {
	resp, rec := s.processRequest(r, true)
	if rec != nil {
		s.store.Add(rec)
	}
	if resp == nil {
		errResp := &http.Response{
			StatusCode: http.StatusBadGateway,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}, "Connection": []string{"close"}},
			Body:       io.NopCloser(strings.NewReader("502 Bad Gateway")),
		}
		_ = errResp.Write(conn)
		return false
	}
	defer resp.Body.Close()

	if err := resp.Write(conn); err != nil {
		return false
	}
	return !resp.Close
}

// processRequest executes the full pipeline: request rewrite -> upstream round-trip -> decode -> response rewrite.
func (s *Server) processRequest(r *http.Request, isMitM bool) (*http.Response, *capture.Record) {
	start := time.Now()
	origURL := r.URL.String()

	// Read request body (if any)
	var reqBody []byte
	if r.Body != nil {
		bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxInspectBodyBytes))
		_ = r.Body.Close()
		if err == nil {
			reqBody = bodyBytes
		}
	}

	origReqHdrs := r.Header.Clone()
	origReqBodyCopy := append([]byte(nil), reqBody...)

	reqData := &rules.RequestData{
		Method:  r.Method,
		URL:     origURL,
		Headers: r.Header.Clone(),
		Body:    reqBody,
	}

	rec := &capture.Record{
		Timestamp:   start,
		Method:      r.Method,
		Scheme:      r.URL.Scheme,
		Host:        stripPort(r.URL.Host),
		URL:         origURL,
		MitM:        isMitM,
		OrigReqURL:  origURL,
		OrigReqHdrs: origReqHdrs,
	}
	rec.OrigReqBody, _, _ = capture.TruncateBody(origReqBodyCopy, origReqHdrs.Get("Content-Type"))

	// 1. Evaluate request rules (URL Rewrite / Header Rewrite / Body Rewrite / http-request JS)
	reqEval := s.engine.EvalRequest(reqData)
	rec.MatchedRules = append(rec.MatchedRules, reqEval.MatchedRules...)
	rec.ScriptLogs = append(rec.ScriptLogs, reqEval.ScriptLogs...)
	if reqEval.Modified {
		rec.Modified = true
	}

	// Short-circuit synthetic response (redirect / reject / JS local mock)
	if reqEval.ShortCircuit != nil {
		sc := reqEval.ShortCircuit
		hdrs := sc.Headers.Clone()
		if hdrs == nil {
			hdrs = make(http.Header)
		}
		hdrs.Set("Content-Length", strconv.Itoa(len(sc.Body)))

		rec.StatusCode = sc.StatusCode
		rec.DurationMs = time.Since(start).Milliseconds()
		rec.ContentType = hdrs.Get("Content-Type")
		rec.ResponseSize = len(sc.Body)
		rec.ModResHdrs = hdrs.Clone()
		rec.ModResBody, rec.BodyBinary, rec.BodyTruncated = capture.TruncateBody(sc.Body, rec.ContentType)

		return &http.Response{
			StatusCode:    sc.StatusCode,
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        hdrs,
			ContentLength: int64(len(sc.Body)),
			Body:          io.NopCloser(bytes.NewReader(sc.Body)),
			Request:       r,
		}, rec
	}

	// Build upstream request
	parsedURL, err := url.Parse(reqData.URL)
	if err != nil {
		rec.StatusCode = http.StatusBadRequest
		rec.Error = "invalid rewritten URL: " + err.Error()
		rec.DurationMs = time.Since(start).Milliseconds()
		return simpleErrorResponse(http.StatusBadRequest, rec.Error), rec
	}
	rec.URL = parsedURL.String()
	rec.Host = stripPort(parsedURL.Host)

	upReq, err := http.NewRequestWithContext(r.Context(), reqData.Method, parsedURL.String(), bytes.NewReader(reqData.Body))
	if err != nil {
		rec.StatusCode = http.StatusBadGateway
		rec.Error = err.Error()
		rec.DurationMs = time.Since(start).Milliseconds()
		return simpleErrorResponse(http.StatusBadGateway, err.Error()), rec
	}
	upReq.Header = reqData.Headers.Clone()
	upReq.Host = parsedURL.Host
	removeHopByHopHeaders(upReq.Header)

	// Normalize Accept-Encoding so we only receive encodings we decode cleanly (gzip, deflate, br)
	if ae := upReq.Header.Get("Accept-Encoding"); ae != "" {
		upReq.Header.Set("Accept-Encoding", filterAcceptEncoding(ae))
	}
	if len(reqData.Body) > 0 {
		upReq.ContentLength = int64(len(reqData.Body))
		upReq.Header.Set("Content-Length", strconv.Itoa(len(reqData.Body)))
	}

	if reqEval.Modified {
		rec.ModReqHdrs = upReq.Header.Clone()
		rec.ModReqBody, _, _ = capture.TruncateBody(reqData.Body, upReq.Header.Get("Content-Type"))
	}

	// 2. Execute upstream request
	upResp, err := s.transport.RoundTrip(upReq)
	if err != nil {
		rec.StatusCode = http.StatusBadGateway
		rec.Error = err.Error()
		rec.DurationMs = time.Since(start).Milliseconds()
		return simpleErrorResponse(http.StatusBadGateway, "Upstream error: "+err.Error()), rec
	}

	// Streaming responses (SSE) are passed through without buffering
	respCT := upResp.Header.Get("Content-Type")
	if strings.Contains(strings.ToLower(respCT), "text/event-stream") {
		rec.StatusCode = upResp.StatusCode
		rec.ContentType = respCT
		rec.DurationMs = time.Since(start).Milliseconds()
		rec.OrigResHdrs = upResp.Header.Clone()
		return upResp, rec
	}

	// Read response body
	rawRespBody, readErr := io.ReadAll(io.LimitReader(upResp.Body, maxInspectBodyBytes+1))
	_ = upResp.Body.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		rec.StatusCode = http.StatusBadGateway
		rec.Error = "read upstream body: " + readErr.Error()
		rec.DurationMs = time.Since(start).Milliseconds()
		return simpleErrorResponse(http.StatusBadGateway, rec.Error), rec
	}

	origResHdrs := upResp.Header.Clone()
	removeHopByHopHeaders(origResHdrs)

	// Decompress body for inspection and rewriting
	encoding := strings.ToLower(strings.TrimSpace(origResHdrs.Get("Content-Encoding")))
	decodedBody, decodedOK := decodeBody(rawRespBody, encoding)

	respData := &rules.ResponseData{
		StatusCode: upResp.StatusCode,
		Headers:    origResHdrs.Clone(),
		Body:       decodedBody,
	}

	// 3. Evaluate response rules (Header Rewrite / Body Rewrite / http-response JS)
	resEval := s.engine.EvalResponse(reqData, respData)
	rec.MatchedRules = append(rec.MatchedRules, resEval.MatchedRules...)
	rec.ScriptLogs = append(rec.ScriptLogs, resEval.ScriptLogs...)
	if resEval.Modified {
		rec.Modified = true
	}

	// Prepare final response bytes & headers
	var finalBody []byte
	finalHdrs := respData.Headers.Clone()

	if resEval.Modified || decodedOK {
		// Send cleanly decoded body with exact Content-Length
		finalBody = respData.Body
		finalHdrs.Del("Content-Encoding")
		finalHdrs.Del("Transfer-Encoding")
		finalHdrs.Set("Content-Length", strconv.Itoa(len(finalBody)))
	} else {
		// Unknown encoding and unmodified: forward raw bytes untouched
		finalBody = rawRespBody
		finalHdrs.Del("Transfer-Encoding")
		finalHdrs.Set("Content-Length", strconv.Itoa(len(finalBody)))
	}

	// Populate capture record
	rec.StatusCode = respData.StatusCode
	rec.DurationMs = time.Since(start).Milliseconds()
	rec.ContentType = finalHdrs.Get("Content-Type")
	rec.ResponseSize = len(finalBody)
	rec.OrigResHdrs = origResHdrs
	rec.OrigResBody, rec.BodyBinary, rec.BodyTruncated = capture.TruncateBody(decodedBody, origResHdrs.Get("Content-Type"))
	if resEval.Modified {
		rec.ModResHdrs = finalHdrs.Clone()
		rec.ModResBody, rec.BodyBinary, rec.BodyTruncated = capture.TruncateBody(respData.Body, rec.ContentType)
	}

	outResp := &http.Response{
		Status:        fmt.Sprintf("%d %s", respData.StatusCode, http.StatusText(respData.StatusCode)),
		StatusCode:    respData.StatusCode,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        finalHdrs,
		ContentLength: int64(len(finalBody)),
		Body:          io.NopCloser(bytes.NewReader(finalBody)),
		Request:       r,
		Close:         r.Close,
	}
	return outResp, rec
}

func decodeBody(raw []byte, encoding string) ([]byte, bool) {
	if len(raw) == 0 || encoding == "" || encoding == "identity" {
		return raw, true
	}
	switch encoding {
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return raw, false
		}
		defer gr.Close()
		out, err := io.ReadAll(gr)
		if err != nil {
			return raw, false
		}
		return out, true

	case "deflate":
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err == nil {
			defer zr.Close()
			if out, err := io.ReadAll(zr); err == nil {
				return out, true
			}
		}
		fr := flate.NewReader(bytes.NewReader(raw))
		defer fr.Close()
		if out, err := io.ReadAll(fr); err == nil {
			return out, true
		}
		return raw, false

	case "br":
		br := brotli.NewReader(bytes.NewReader(raw))
		out, err := io.ReadAll(br)
		if err != nil {
			return raw, false
		}
		return out, true

	default:
		return raw, false
	}
}

func filterAcceptEncoding(ae string) string {
	var allowed []string
	for _, part := range strings.Split(ae, ",") {
		tok := strings.ToLower(strings.TrimSpace(strings.Split(part, ";")[0]))
		if tok == "gzip" || tok == "deflate" || tok == "br" {
			allowed = append(allowed, tok)
		}
	}
	if len(allowed) == 0 {
		return "gzip, deflate, br"
	}
	return strings.Join(allowed, ", ")
}

func simpleErrorResponse(code int, msg string) *http.Response {
	body := []byte(msg)
	h := make(http.Header)
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	return &http.Response{
		Status:        fmt.Sprintf("%d %s", code, http.StatusText(code)),
		StatusCode:    code,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
}

var hopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHopHeaders(h http.Header) {
	if conn := h.Get("Connection"); conn != "" {
		for _, f := range strings.Split(conn, ",") {
			if f = strings.TrimSpace(f); f != "" {
				h.Del(f)
			}
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func stripPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(hostport, "[]")
}

// bufferedConn preserves bytes already buffered by a hijacked bufio.Reader.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// rawResponseWriter adapts a raw net.Conn to http.ResponseWriter for magic domain over HTTPS.
type rawResponseWriter struct {
	conn   net.Conn
	req    *http.Request
	header http.Header
	status int
	buf    bytes.Buffer
}

func newRawResponseWriter(conn net.Conn, req *http.Request) *rawResponseWriter {
	return &rawResponseWriter{
		conn:   conn,
		req:    req,
		header: make(http.Header),
		status: http.StatusOK,
	}
}

func (w *rawResponseWriter) Header() http.Header         { return w.header }
func (w *rawResponseWriter) WriteHeader(code int)        { w.status = code }
func (w *rawResponseWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *rawResponseWriter) Flush() error {
	b := w.buf.Bytes()
	w.header.Set("Content-Length", strconv.Itoa(len(b)))
	resp := &http.Response{
		StatusCode:    w.status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        w.header,
		ContentLength: int64(len(b)),
		Body:          io.NopCloser(bytes.NewReader(b)),
		Request:       w.req,
	}
	return resp.Write(w.conn)
}
