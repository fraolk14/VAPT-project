package collector

import (
	"encoding/json"
	"testing"
)

// Windows 11 no longer ships wmic, so the hotfix list came back nil and was sent as
// "installed_patches": null, which made the console reject every check-in from those PCs.
func TestCollectedListsEncodeAsArrays(t *testing.T) {
	ips, macs := getNetworkInterfaces()
	for name, list := range map[string][]string{
		"installed_patches": getInstalledHotfixes(),
		"ip_addresses":      ips,
		"mac_addresses":     macs,
		"enrollment ips":    NetworkAddresses(),
	} {
		encoded, _ := json.Marshal(list)
		if string(encoded) == "null" {
			t.Errorf("%s must encode as a JSON array, got null", name)
		}
	}
	if patches := getInstalledHotfixes(); len(patches) == 0 {
		t.Log("no hotfixes listed on this machine")
	} else {
		t.Logf("%d hotfixes listed, e.g. %s", len(patches), patches[0])
	}
}
