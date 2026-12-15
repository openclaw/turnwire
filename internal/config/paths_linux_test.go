//go:build linux && !android

package config

import (
	"path/filepath"
	"testing"
)

func TestLinuxDefaultDirectories(t *testing.T) {
	const home = "/home/fixture"
	for _, tc := range []struct{ name, home, config, state, wantConfig, wantData string }{
		{"home", home, "", "", home + "/.config", home + "/.local/state"},
		{"relative overrides", home, "./config", "../state", home + "/.config", home + "/.local/state"},
		{"absolute overrides", home, "/opt/config", "/var/state", "/opt/config", "/var/state"},
		{"independent state override", home, "relative", "/var/state", home + "/.config", "/var/state"},
		{"independent config override", home, "/opt/config", "relative", "/opt/config", home + "/.local/state"},
		{"config fallback without home", "", "/opt/config", "relative", "/opt/config", "/opt/config"},
		{"unavailable home", "", "relative", "relative", "", ""},
		{"relative home", "relative-home", "relative", "relative", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", tc.home)
			t.Setenv("XDG_CONFIG_HOME", tc.config)
			t.Setenv("XDG_STATE_HOME", tc.state)
			wantConfig, wantData := tc.wantConfig, tc.wantData
			if wantConfig != "" {
				wantConfig = filepath.Join(wantConfig, "turnwire", "config.json")
			}
			if wantData != "" {
				wantData = filepath.Join(wantData, "turnwire")
			}
			if got := DefaultConfigPath(); got != wantConfig {
				t.Errorf("config path = %q; want %q", got, wantConfig)
			}
			if got := DefaultDataDir(); got != wantData {
				t.Errorf("data directory = %q; want %q", got, wantData)
			}
		})
	}
}
