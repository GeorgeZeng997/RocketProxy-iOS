package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"rocket-proxy/internal/ca"
	"rocket-proxy/internal/capture"
	"rocket-proxy/internal/config"
	"rocket-proxy/internal/proxy"
	"rocket-proxy/internal/rules"
	"rocket-proxy/internal/webui"
)

func main() {
	proxyPort := flag.Int("proxy-port", 8888, "HTTP/HTTPS MitM proxy listen port")
	uiPort := flag.Int("ui-port", 8889, "Web management UI listen port")
	listenHost := flag.String("host", "0.0.0.0", "Listen bind address (0.0.0.0 allows LAN/iPhone connections)")
	dataDir := flag.String("data-dir", "./data", "Directory for Root CA certificates and rules.json")
	insecureUpstream := flag.Bool("insecure-upstream", false, "Skip TLS verification for upstream servers")
	flag.Parse()

	absDataDir, err := filepath.Abs(*dataDir)
	if err != nil {
		log.Fatalf("resolve data dir: %v", err)
	}

	caDir := filepath.Join(absDataDir, "ca")
	caMgr, err := ca.NewManager(caDir)
	if err != nil {
		log.Fatalf("init CA manager: %v", err)
	}

	cfgStore := config.NewStore(filepath.Join(absDataDir, "rules.json"))
	ruleSet, err := cfgStore.Load()
	if err != nil {
		log.Fatalf("load rules config: %v", err)
	}

	engine := rules.NewEngine(ruleSet)
	capStore := capture.NewStore(500)

	proxyAddr := fmt.Sprintf("%s:%d", *listenHost, *proxyPort)
	uiAddr := fmt.Sprintf("%s:%d", *listenHost, *uiPort)

	proxySrv := &http.Server{
		Addr:              proxyAddr,
		Handler:           proxy.NewServer(caMgr, engine, capStore, proxy.Options{InsecureUpstream: *insecureUpstream, UIAddr: uiAddr}),
		ReadHeaderTimeout: 30 * time.Second,
	}

	uiSrv := &http.Server{
		Addr:              uiAddr,
		Handler:           webui.NewServer(caMgr, engine, cfgStore, capStore, *proxyPort, *uiPort),
		ReadHeaderTimeout: 30 * time.Second,
	}

	lanIP := firstLANIP()
	fmt.Println("============================================================")
	fmt.Println("  RocketProxy — Local HTTPS MitM & Body Rewrite Proxy")
	fmt.Println("============================================================")
	fmt.Printf("  Proxy Listen : %s  (LAN: %s:%d)\n", proxyAddr, lanIP, *proxyPort)
	fmt.Printf("  Web Console  : http://127.0.0.1:%d  (LAN: http://%s:%d)\n", *uiPort, lanIP, *uiPort)
	fmt.Printf("  iOS CA Setup : http://%s:%d/ca.mobileconfig  (or http://rocket.proxy via proxy)\n", lanIP, *uiPort)
	fmt.Printf("  Data Dir     : %s\n", absDataDir)
	fmt.Println("============================================================")

	errCh := make(chan error, 2)
	go func() {
		if err := proxySrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("proxy server: %w", err)
		}
	}()
	go func() {
		if err := uiSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("ui server: %w", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatal(err)
	case sig := <-sigCh:
		log.Printf("received %s, shutting down...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = proxySrv.Shutdown(ctx)
		_ = uiSrv.Shutdown(ctx)
	}
}

func firstLANIP() string {
	var preferred []string
	var fallback []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return "127.0.0.1"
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
	if len(preferred) > 0 {
		return preferred[0]
	}
	if len(fallback) > 0 {
		return fallback[0]
	}
	return "127.0.0.1"
}
