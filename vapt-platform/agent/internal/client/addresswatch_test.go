package client

import (
	"testing"
	"time"
)

func TestAddressWatch(t *testing.T) {
	start := time.Date(2026, 12, 9, 10, 54, 0, 0, time.UTC)
	home := []string{"192.168.10.219", "172.31.16.1"}
	var w AddressWatch

	w.CheckedIn(home, true, start)
	if w.Changed([]string{"172.31.16.1", "192.168.10.219"}, start.Add(time.Minute)) {
		t.Fatal("the same addresses in another order are not a change")
	}
	if w.Changed(nil, start.Add(2*time.Minute)) {
		t.Fatal("no address at all (between networks) must not trigger a check-in")
	}

	renewed := []string{"192.168.10.57", "172.31.16.1"}
	if !w.Changed(renewed, start.Add(4*time.Minute)) {
		t.Fatal("a new DHCP address must trigger a check-in")
	}
	w.CheckedIn(renewed, false, start.Add(4*time.Minute)) // console unreachable
	if w.Changed(renewed, start.Add(10*time.Minute)) {
		t.Fatal("after a failed check-in, wait before collecting everything again")
	}
	if !w.Changed(renewed, start.Add(34*time.Minute)) {
		t.Fatal("retry the failed address change after addressRetryAfter")
	}
	if !w.Changed([]string{"10.250.3.14"}, start.Add(11*time.Minute)) {
		t.Fatal("moving to yet another address is a new change, tried at once")
	}
	if w.Changed(home, start.Add(12*time.Minute)) {
		t.Fatal("back on the addresses the console already has: nothing to send")
	}
	w.CheckedIn(renewed, true, start.Add(35*time.Minute))
	if w.Changed(renewed, start.Add(36*time.Minute)) {
		t.Fatal("once the console has the addresses, nothing more to send")
	}

	var fresh AddressWatch // initial check-in failed before the network was up
	fresh.CheckedIn(nil, false, start)
	if !fresh.Changed(home, start.Add(2*time.Minute)) {
		t.Fatal("when the network comes up after a failed start-up check-in, check in")
	}
}
