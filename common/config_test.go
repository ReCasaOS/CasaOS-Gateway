package common

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestLoadConfigGatewayAddress(t *testing.T) {
	load := func(t *testing.T, ini string) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "gateway.ini"), []byte(ini), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CASAOS_CONFIG_PATH", dir)
		config, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig() = %v", err)
		}
		return config.GetString(ConfigKeyGatewayAddress)
	}

	// Every existing install has no address key: it must keep binding all interfaces.
	if got := load(t, "[gateway]\nport=80\n"); got != "" {
		t.Fatalf("address without key = %q, want empty", got)
	}
	if got := load(t, "[gateway]\nport=80\naddress=10.1.1.5\n"); got != "10.1.1.5" {
		t.Fatalf("address = %q, want 10.1.1.5", got)
	}
}

// A change is written in one rename, keeps the file's mode, and is undone in memory when it cannot
// be written.
func TestSaveConfigWritesWholeOrNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.ini")
	if err := os.WriteFile(path, []byte("[gateway]\nport = 80\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	config := viper.New()
	config.SetConfigFile(path)
	if err := config.ReadInConfig(); err != nil {
		t.Fatal(err)
	}

	if err := SaveConfig(config, ConfigKeyGatewayHTTPSRedirect, true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(string(raw)), "httpsredirect") || !strings.Contains(string(raw), "80") {
		t.Fatalf("the whole configuration must be written: %s", raw)
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
		t.Fatalf("the file's mode must be kept: %v", info.Mode())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("no temporary file may be left: %v", entries)
	}

	config.SetConfigFile(filepath.Join(dir, "gone", "gateway.ini")) // a directory that is not there: the write fails
	if err := SaveConfig(config, ConfigKeyGatewayHTTPSRedirect, false); err == nil {
		t.Fatal("the write must fail")
	}
	if !config.GetBool(ConfigKeyGatewayHTTPSRedirect) {
		t.Fatal("a change that was not written must not stay in memory")
	}
}
