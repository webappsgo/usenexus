package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestAreaValuesExcludeNodeLocalAndSecretSettings(t *testing.T) {
	for _, path := range []string{"debug.pprof", "debug.runtime_endpoints", "debug.block_profile_rate"} {
		if IsSharedConfigPath(path) {
			t.Errorf("node-local debug setting %q was marked shared", path)
		}
	}
	data := []byte("server:\n  port: 9010\n  cluster:\n    id: node-a\n  branding:\n    title: Shared title\n  notifications:\n    email:\n      smtp:\n        password: private\n        host: mail.example.test\n  metrics:\n    auth:\n      tokens:\n        prometheus: private-token\nweb:\n  ui:\n    theme: dark\n")
	values, err := AreaValues("branding.yml", data)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"server.port", "server.cluster.id", "server.notifications.email.smtp.password", "server.metrics.auth.tokens.prometheus"} {
		if _, ok := values[forbidden]; ok {
			t.Errorf("AreaValues() included non-shared or secret key %q", forbidden)
		}
	}
	for key, want := range map[string]string{"server.branding.title": `"Shared title"`, "server.notifications.email.smtp.host": `"mail.example.test"`, "web.ui.theme": `"dark"`} {
		if got := values[key]; got != want {
			t.Errorf("AreaValues()[%q] = %q, want %q", key, got, want)
		}
	}
}

func TestURLSettingsUseSharedWebArea(t *testing.T) {
	for _, path := range []string{"server.url_detection.learning", "server.url_detection.sample_window", "server.public_origin"} {
		if filename, ok := AreaFileForConfigKey(path); !ok || filename != "web.yml" {
			t.Errorf("AreaFileForConfigKey(%q) = %q, %t; want web.yml", path, filename, ok)
		}
	}
}

func TestTorSettingsUseCanonicalSharedArea(t *testing.T) {
	if filename, ok := AreaFileForConfigKey("tor.use_network"); !ok || filename != "tor.yml" {
		t.Fatalf("AreaFileForConfigKey(tor.use_network) = %q, %t; want tor.yml", filename, ok)
	}
	values, err := AreaValues("tor.yml", []byte("tor:\n  use_network: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if values["tor.use_network"] != "true" {
		t.Fatalf("AreaValues(tor.yml) = %#v, want tor.use_network=true", values)
	}
	legacy, err := AreaValues("tor.yml", []byte("server:\n  tor:\n    use_network: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if legacy["tor.use_network"] != "true" || legacy["server.tor.use_network"] != "" {
		t.Fatalf("legacy Tor paths were not normalized: %#v", legacy)
	}
	data, err := AreaFileData("tor.yml", map[string]string{
		"server.tor.use_network": `false`,
		"tor.use_network":        `true`,
	})
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	tor := yamlMapNode(document.Content[0], "tor")
	useNetwork := yamlMapNode(tor, "use_network")
	if tor == nil || useNetwork == nil || useNetwork.Value != "true" || yamlMapNode(yamlMapNode(document.Content[0], "server"), "tor") != nil {
		t.Fatalf("AreaFileData did not write the canonical Tor path with canonical precedence: %s", data)
	}
}

func TestI2PSettingsUseCanonicalSharedArea(t *testing.T) {
	if filename, ok := AreaFileForConfigKey("i2p.sam_address"); !ok || filename != "i2p.yml" {
		t.Fatalf("AreaFileForConfigKey(i2p.sam_address) = %q, %t; want i2p.yml", filename, ok)
	}
	values, err := AreaValues("i2p.yml", []byte("i2p:\n  sam_address: 127.0.0.1:7656\n"))
	if err != nil {
		t.Fatal(err)
	}
	if values["i2p.sam_address"] != `"127.0.0.1:7656"` {
		t.Fatalf("AreaValues(i2p.yml) = %#v, want canonical i2p.sam_address", values)
	}
	legacy, err := AreaValues("i2p.yml", []byte("server:\n  i2p:\n    sam_address: 127.0.0.1:7656\n"))
	if err != nil || legacy["i2p.sam_address"] != `"127.0.0.1:7656"` || legacy["server.i2p.sam_address"] != "" {
		t.Fatalf("legacy I2P paths were not normalized: %#v, %v", legacy, err)
	}
}

func TestSharedAreaWriterPersistsBeforeFileAndCanRejectWrite(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	areaPath := filepath.Join(dir, "server.d", "branding.yml")
	if err := os.MkdirAll(filepath.Dir(areaPath), 0700); err != nil {
		t.Fatal(err)
	}
	original := []byte("server:\n  branding:\n    title: Before\n")
	if err := os.WriteFile(areaPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	document := &yaml.Node{}
	if err := yaml.Unmarshal([]byte("server:\n  branding:\n    title: After\n"), document); err != nil {
		t.Fatal(err)
	}
	called := false
	restore := RegisterSharedAreaWriter(configPath, func(_ string, filename string, previous, current []byte) error {
		called = true
		if filename != "branding.yml" || string(previous) != string(original) || !strings.Contains(string(current), "title: After") {
			t.Errorf("persistence callback received unexpected area state: %s %q %q", filename, previous, current)
		}
		actual, err := os.ReadFile(areaPath)
		if err != nil || string(actual) != string(original) {
			t.Errorf("area file changed before database callback completed: %q, %v", actual, err)
		}
		return errors.New("database unavailable")
	})
	defer restore()
	if err := saveAreaDocument(configPath, "branding.yml", document); err == nil {
		t.Fatal("saveAreaDocument() succeeded after database callback rejected the write")
	}
	if !called {
		t.Fatal("database persistence callback was not called")
	}
	actual, err := os.ReadFile(areaPath)
	if err != nil || string(actual) != string(original) {
		t.Fatalf("rejected database write changed the area file: %q, %v", actual, err)
	}
}

func TestAreaFileDataRoundTripsStableJSONValues(t *testing.T) {
	values := map[string]string{
		"server.branding.title":    `"Shared title"`,
		"server.branding.keywords": `["one","two"]`,
		"web.ui.theme":             `"dark"`,
	}
	data, err := AreaFileData("branding.yml", values)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "web:") {
		t.Fatalf("branding.yml omitted a key owned by branding: %s", data)
	}
	decoded, err := AreaValues("branding.yml", data)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]any{"server.branding.title": "Shared title", "server.branding.keywords": []any{"one", "two"}, "web.ui.theme": "dark"} {
		var got any
		if err := json.Unmarshal([]byte(decoded[key]), &got); err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(value)
		actual, _ := json.Marshal(got)
		if string(actual) != string(want) {
			t.Errorf("round trip %s = %s, want %s", key, actual, want)
		}
	}
}

func TestAssetConfigSyncWritesPrivateFilesAndAppliesTombstones(t *testing.T) {
	dir := t.TempDir()
	encoded := `{"content":"aGVsbG8="}`
	if err := WriteAssetValues(dir, map[string]string{"assets.logo.svg": encoded}); err != nil {
		t.Fatal(err)
	}
	values, err := ReadAssetValues(dir)
	if err != nil {
		t.Fatal(err)
	}
	if values["assets.logo.svg"] != encoded {
		t.Fatalf("ReadAssetValues() = %#v", values)
	}
	path := filepath.Join(dir, "assets", "logo.svg")
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("asset mode = %v, %v; want 0600", info, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "assets")); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("assets directory mode = %v, %v; want 0700", info, err)
	}
	if err := WriteAssetValues(dir, map[string]string{"assets.logo.svg": AssetTombstoneValue()}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("asset tombstone left the file in place: %v", err)
	}
}

func TestAssetConfigSyncRejectsPathNames(t *testing.T) {
	for _, name := range []string{"../logo.svg", "nested/logo.svg", "logo.gif", ""} {
		if validConfigAssetName(name) {
			t.Errorf("validConfigAssetName(%q) = true", name)
		}
	}
}
