package client

import (
	"sort"
	"strings"
	"time"
)

// AddressPollInterval is how often the service looks at the PC's IPv4 addresses and whether a
// check-in is due. Looking is cheap (it lists the network adapters); a check-in only follows when
// the addresses changed or one is due (see CheckinSchedule).
const AddressPollInterval = time.Minute

// addressRetryAfter keeps a PC that cannot reach the console from repeating the full collection
// every poll: a failed address-change check-in is retried after this long, or at the next change.
const addressRetryAfter = 30 * time.Minute

// AddressWatch notices when the PC's addresses differ from those the console last received, such
// as after a new DHCP lease, a different Wi-Fi network or a VPN, so the service can check in at once.
type AddressWatch struct {
	reported string // addresses at the last successful check-in
	tried    string // addresses at the last failed check-in
	triedAt  time.Time
}

func addressKey(addrs []string) string {
	sorted := append([]string(nil), addrs...)
	sort.Strings(sorted)
	return strings.Join(sorted, ",")
}

// Changed reports whether a check-in should go now for the PC's current addresses.
func (w *AddressWatch) Changed(addrs []string, now time.Time) bool {
	key := addressKey(addrs)
	if key == "" || key == w.reported { // no address: between networks, so wait for the next one
		return false
	}
	return key != w.tried || now.Sub(w.triedAt) >= addressRetryAfter
}

// CheckedIn records the outcome of a check-in made while the PC had addrs.
func (w *AddressWatch) CheckedIn(addrs []string, ok bool, now time.Time) {
	key := addressKey(addrs)
	if ok {
		w.reported, w.tried = key, ""
		return
	}
	w.tried, w.triedAt = key, now
}
