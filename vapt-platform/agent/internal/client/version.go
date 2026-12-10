package client

import (
	"fmt"
	"runtime/debug"
	"strings"
)

// Features names what this build can do. The console reads FeatureMarker straight from the .exe
// it serves, so it can warn an administrator before endpoints fail: a console with a self-signed
// or internal-CA certificate needs an agent with "tls-pin". Add a name here with each new ability
// the console has to know about: "tls-pin" trusts the console's self-signed / internal-CA
// certificate by its SHA-256; "autostart" starts with Windows (delayed), restarts after a failure
// and checks in after the PC wakes up.
const Features = "tls-pin,autostart"

// FeatureMarker is kept in the binary verbatim (the version command prints it).
const FeatureMarker = "VAP_AGENT_FEATURES=" + Features + ";"

// VersionText describes this build: its features, and the commit it was built from (Go embeds
// that automatically when the agent is built inside the git checkout).
func VersionText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "VAP Windows Endpoint Agent\n%s\ndefault console: %s\n", FeatureMarker, DefaultConsoleURL)
	if info, ok := debug.ReadBuildInfo(); ok {
		settings := map[string]string{}
		for _, s := range info.Settings {
			settings[s.Key] = s.Value
		}
		if rev := settings["vcs.revision"]; rev != "" {
			fmt.Fprintf(&b, "built from commit %s (%s)", rev, settings["vcs.time"])
			if settings["vcs.modified"] == "true" {
				b.WriteString(", with uncommitted changes")
			}
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "%s\n", info.GoVersion)
	}
	return b.String()
}
