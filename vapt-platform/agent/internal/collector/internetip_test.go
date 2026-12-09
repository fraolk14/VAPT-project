package collector

import "testing"

func TestPrimaryFirst(t *testing.T) {
	got := primaryFirst([]string{"192.168.160.1", "10.250.0.49", "192.168.1.2"}, "192.168.1.2")
	want := []string{"192.168.1.2", "192.168.160.1", "10.250.0.49"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if got := primaryFirst([]string{"10.0.0.5"}, ""); len(got) != 1 || got[0] != "10.0.0.5" {
		t.Fatalf("no internet route: keep the list as it is, got %v", got)
	}
	if got := primaryFirst(nil, "172.18.4.9"); len(got) != 1 || got[0] != "172.18.4.9" {
		t.Fatalf("an internet address the adapter filter dropped is still reported, got %v", got)
	}
}

// On a PC with internet access the reported list starts with the address Windows routes it through.
func TestInternetIPLeadsTheReportedAddresses(t *testing.T) {
	ip := InternetIP()
	if ip == "" {
		t.Skip("no route to the internet on this machine")
	}
	if addrs := NetworkAddresses(); addrs[0] != ip {
		t.Fatalf("internet address %s must come first, got %v", ip, addrs)
	}
	if snap := AddressSnapshot(); snap[0] != "internet="+ip {
		t.Fatalf("the watched snapshot must include the internet address, got %v", snap)
	}
	t.Logf("internet-facing address: %s", ip)
}
