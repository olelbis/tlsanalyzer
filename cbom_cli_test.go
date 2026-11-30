package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type cliCBOM struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Components   []struct {
		BOMRef           string `json:"bom-ref"`
		Name             string `json:"name"`
		CryptoProperties struct {
			AssetType string `json:"assetType"`
		} `json:"cryptoProperties"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"components"`
}

func readCLICBOM(t *testing.T, path string) cliCBOM {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("CBOM was not written: %v", err)
	}
	var doc cliCBOM
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("CBOM is not JSON: %v\n%s", err, data)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") {
		t.Fatalf("CBOM header = %s %s %s", doc.BOMFormat, doc.SpecVersion, doc.SerialNumber)
	}
	return doc
}

func countAssets(doc cliCBOM, assetType string) int {
	n := 0
	for _, c := range doc.Components {
		if c.CryptoProperties.AssetType == assetType {
			n++
		}
	}
	return n
}

func TestRunWritesCBOM(t *testing.T) {
	server, host, port := newMainLocalTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	defer server.Close()

	path := filepath.Join(t.TempDir(), "inventory")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--host", host, "--port", port,
		"--min-version", "1.3", "--skip-verify", "--no-clear",
		"--cbom", path,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "CBOM report saved to "+path+".cdx.json") {
		t.Fatalf("stdout does not name the file that was written:\n%s", stdout.String())
	}

	doc := readCLICBOM(t, path+".cdx.json")
	if countAssets(doc, "protocol") != 1 || countAssets(doc, "algorithm") == 0 {
		t.Fatalf("components = %+v, want one TLS 1.3 protocol and its algorithms", doc.Components)
	}
	if countAssets(doc, "certificate") != 1 {
		t.Fatalf("certificates = %d, want the server certificate", countAssets(doc, "certificate"))
	}
	var named bool
	for _, c := range doc.Components {
		if c.CryptoProperties.AssetType == "protocol" && c.Name == "TLSv1.3" {
			named = true
		}
	}
	if !named {
		t.Fatalf("no TLSv1.3 protocol component in %+v", doc.Components)
	}
}

func TestRunWritesCBOMWithJSONOnStdoutUntouched(t *testing.T) {
	server, host, port := newMainLocalTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	defer server.Close()

	path := filepath.Join(t.TempDir(), "bom.cdx.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--host", host, "--port", port,
		"--min-version", "1.3", "--skip-verify", "--no-clear",
		"--cbom", path, "--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d\nstderr:\n%s", code, stderr.String())
	}
	var anyJSON map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &anyJSON); err != nil {
		t.Fatalf("--json stdout must stay pure JSON next to --cbom: %v\n%s", err, stdout.String())
	}
	if anyJSON["schema_version"] != "1.1" {
		t.Fatalf("schema_version = %v, want 1.1", anyJSON["schema_version"])
	}
	readCLICBOM(t, path)
}

func TestRunBatchWritesOneCBOM(t *testing.T) {
	server, host, port := newMainLocalTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	defer server.Close()

	dir := t.TempDir()
	targets := filepath.Join(dir, "targets.json")
	body := `[{"host":"` + host + `","port":"` + port + `"},{"host":"` + host + `","port":"` + port + `","sni":"alias.test"}]`
	if err := os.WriteFile(targets, []byte(body), 0640); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "fleet.cdx.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--targets-file", targets,
		"--min-version", "1.3", "--skip-verify", "--no-clear",
		"--cbom", path,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	doc := readCLICBOM(t, path)
	if got := countAssets(doc, "protocol"); got != 2 {
		t.Fatalf("protocol components = %d, want one per target", got)
	}
	if got := countAssets(doc, "certificate"); got != 1 {
		t.Fatalf("certificates = %d, want the shared certificate once", got)
	}
}

func TestParseCLIArgsReadsCBOMFromFlagAndConfig(t *testing.T) {
	var stderr bytes.Buffer
	cfg, err := parseCLIArgs([]string{"--host", "example.com", "--cbom", "out.cdx.json"}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.outputCBOM != "out.cdx.json" {
		t.Fatalf("outputCBOM = %q", cfg.outputCBOM)
	}

	configPath := filepath.Join(t.TempDir(), "tlsanalyzer.json")
	if err := os.WriteFile(configPath, []byte(`{"host":"example.com","cbom":"from-config.cdx.json"}`), 0640); err != nil {
		t.Fatal(err)
	}
	cfg, err = parseCLIArgs([]string{"--config", configPath}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.outputCBOM != "from-config.cdx.json" {
		t.Fatalf("outputCBOM from config = %q", cfg.outputCBOM)
	}
	cfg, err = parseCLIArgs([]string{"--config", configPath, "--cbom", "cli.cdx.json"}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.outputCBOM != "cli.cdx.json" {
		t.Fatalf("a flag must override the config file, got %q", cfg.outputCBOM)
	}
}
