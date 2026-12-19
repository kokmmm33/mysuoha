package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/kokmmm33/newsuoha.sh/panel/internal/config"
	"github.com/kokmmm33/newsuoha.sh/panel/internal/server"
	"github.com/kokmmm33/newsuoha.sh/panel/internal/subgen"
	"github.com/kokmmm33/newsuoha.sh/panel/internal/supervisor"
)

func TestExitRoutesAndSubscriptions(t *testing.T) {
	store, err := config.LoadOrInit(t.TempDir(), config.LegacyPaths{}, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := store.GetConfig()
	p := &cfg.Protocols
	p.RealityEnabled, p.IPv6SSEnabled, p.IPv6Addr = true, true, "2001:db8::1"
	rt := subgen.RuntimeState{ArgoVL: "vl.example.org", ArgoTR: "tr.example.org", ServerIP: "192.0.2.1"}
	before := subgen.Generate(cfg, config.PreferredStore{}, rt)
	direct := supervisor.BuildXrayConfig(*p)
	if direct["routing"] != nil || len(direct["outbounds"].([]map[string]any)) != 1 {
		t.Fatal("legacy config must stay direct")
	}

	p.ExitProxies = []config.ExitProxy{
		{ID: "a", Type: "socks5", Name: "共享", Host: "a.example.org", Port: 1080, Username: "user", Password: "private-pass"},
		{ID: "b", Type: "http", Name: "备用", Host: "b.example.org", Port: 3128},
		{ID: "c", Type: "http", Name: "闲置", Host: "c.example.org", Port: 3128},
	}
	p.ExitRoutes = map[string]string{"vless-in": "a", "trojan-in": "a", "vless-reality-in": "b", "ss-ipv6": ""}
	doc := supervisor.BuildXrayConfig(*p)
	out := doc["outbounds"].([]map[string]any)
	if len(out) != 4 || out[0]["protocol"] != "freedom" {
		t.Fatalf("expected direct, shared SOCKS, HTTP and UDP block, got %d outbounds", len(out))
	}
	protocols := map[string]string{}
	for _, item := range out[1:] {
		protocols[item["tag"].(string)] = item["protocol"].(string)
	}
	rules := doc["routing"].(map[string]any)["rules"].([]map[string]any)
	type route struct{ inbound, network, outbound string }
	var routes []route
	for _, rule := range rules {
		network, _ := rule["network"].(string)
		routes = append(routes, route{rule["inboundTag"].([]string)[0], network, protocols[rule["outboundTag"].(string)]})
	}
	want := []route{
		{"vless-in", "", "socks"},
		{"trojan-in", "", "socks"},
		{"vless-reality-in", "udp", "blackhole"},
		{"vless-reality-in", "", "http"},
	}
	if !slices.Equal(routes, want) {
		t.Fatalf("unexpected routes %v", routes)
	}
	after := subgen.Generate(cfg, config.PreferredStore{}, rt)
	if before.SubBase64 != after.SubBase64 || before.DirectSubURL != after.DirectSubURL ||
		strings.Contains(after.ClashYAML, "private-pass") || strings.Count(after.ClashYAML, "udp: false") != 1 {
		t.Fatal("subscription must preserve links and disable UDP only for HTTP exits")
	}
}

func TestExitSettingsApply(t *testing.T) {
	dir := t.TempDir()
	store, err := config.LoadOrInit(dir, config.LegacyPaths{}, false)
	if err != nil {
		t.Fatal(err)
	}
	mgr := supervisor.NewManager(store, supervisor.NewRingLog(10), nil)
	h, err := server.NewHandler(store, mgr, embeddedWebFS, nil)
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	body := fmt.Sprintf(`{"username":"admin","password":%q}`, store.InitialGeneratedPassword())
	h.ServeHTTP(login, httptest.NewRequest("POST", "/api/admin/login", strings.NewReader(body)))
	if login.Code != http.StatusOK {
		t.Fatal("admin login failed")
	}
	cookie := login.Result().Cookies()[0]
	apply := func(p config.ProtocolConfig, status int) {
		t.Helper()
		raw, _ := json.Marshal(p)
		req := httptest.NewRequest("POST", "/api/admin/protocols/apply", bytes.NewReader(raw))
		req.AddCookie(cookie)
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		if resp.Code != status {
			t.Fatalf("apply returned %d, want %d: %s", resp.Code, status, resp.Body)
		}
	}
	legacy := store.GetConfig().Protocols
	p := legacy
	p.ExitProxies = []config.ExitProxy{{ID: "a", Name: "出口", Type: "http", Host: "[2001:db8::2]", Port: 3128, Username: "u", Password: "secret123"}}
	p.ExitRoutes = map[string]string{"vless-in": "a", "trojan-in": "a"}
	apply(p, http.StatusOK)
	req := httptest.NewRequest("GET", "/api/admin/overview", nil)
	req.AddCookie(cookie)
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "secret123") {
		t.Fatal("overview unavailable or returned saved proxy password")
	}
	p.ExitProxies[0].Name = "改名"
	p.ExitProxies[0].Password = ""
	apply(p, http.StatusOK)
	apply(legacy, http.StatusOK)
	p.ExitProxies = []config.ExitProxy{}
	p.ExitRoutes = map[string]string{"vless-in": ""}
	apply(p, http.StatusBadRequest) // Trojan still uses this proxy.
	reloaded, err := config.LoadOrInit(dir, config.LegacyPaths{}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"vless-in", "trojan-in"} {
		got := reloaded.GetConfig().Protocols.ExitFor(tag)
		if got == nil || got.Host != "2001:db8::2" || got.Name != "改名" || got.Password != "secret123" {
			t.Fatalf("lost proxy settings for %s", tag)
		}
	}
	p.ExitRoutes["trojan-in"] = ""
	apply(p, http.StatusOK)
	if len(store.GetConfig().Protocols.ExitProxies) != 0 {
		t.Fatal("unused proxy not removed")
	}
}
