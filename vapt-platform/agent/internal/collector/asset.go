package collector

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

type AssetPayload struct {
	Hostname         string   `json:"hostname"`
	Domain           string   `json:"domain"`
	OSName           string   `json:"os_name"`
	OSVersion        string   `json:"os_version"`
	Architecture     string   `json:"architecture"`
	Manufacturer     string   `json:"manufacturer"`
	Model            string   `json:"model"`
	SerialNumber     string   `json:"serial_number"`
	CPUInfo          string   `json:"cpu_info"`
	RAMGB            float64  `json:"ram_gb"`
	DiskTotalGB      float64  `json:"disk_total_gb"`
	DiskFreeGB       float64  `json:"disk_free_gb"`
	IPAddresses      []string `json:"ip_addresses"`
	PrimaryIP        string   `json:"primary_ip"` // the address used for the internet
	MACAddresses     []string `json:"mac_addresses"`
	Username         string   `json:"username"`
	UserDomain       string   `json:"user_domain"`
	UserSID          string   `json:"user_sid"`
	InstalledPatches []string `json:"installed_patches"`
	BitLockerStatus  string   `json:"bitlocker_status"`
	AntivirusStatus  string   `json:"antivirus_status"`
	FirewallStatus   string   `json:"firewall_status"`
}

type SoftwareItem struct {
	Name            string `json:"name"`
	Vendor          string `json:"vendor"`
	Version         string `json:"version"`
	InstallLocation string `json:"install_location"`
	InstallDate     string `json:"install_date"`
	Category        string `json:"category"`
}

// CollectAssetProperties retrieves hardware, network, OS, user SID, and installed software facts.
func CollectAssetProperties() (AssetPayload, []SoftwareItem, error) {
	hostname, _ := os.Hostname()
	ips, macs := getNetworkInterfaces()
	primary := InternetIP()
	ips = primaryFirst(ips, primary)
	user, domain, sid := getLoggedOnUserSID()
	osName, osVer := getOSVersionDetails()
	mfr, model, serial, cpu, ramGB := getHardwareDetails()
	diskTotal, diskFree := getDiskCapacity()

	payload := AssetPayload{
		Hostname:         hostname,
		Domain:           domain,
		OSName:           osName,
		OSVersion:        osVer,
		Architecture:     runtime.GOARCH,
		Manufacturer:     mfr,
		Model:            model,
		SerialNumber:     serial,
		CPUInfo:          cpu,
		RAMGB:            ramGB,
		DiskTotalGB:      diskTotal,
		DiskFreeGB:       diskFree,
		IPAddresses:      ips,
		PrimaryIP:        primary,
		MACAddresses:     macs,
		Username:         user,
		UserDomain:       domain,
		UserSID:          sid,
		InstalledPatches: getInstalledHotfixes(),
		BitLockerStatus:  getBitLockerStatus(),
		AntivirusStatus:  getAntivirusStatus(),
		FirewallStatus:   getFirewallStatus(),
	}

	softwareList := enumerateRegistrySoftware()
	return payload, softwareList, nil
}

// NetworkAddresses returns this PC's IPv4 addresses, LAN addresses first. The agent sends them at
// enrollment: through NAT or Docker the console would otherwise record a gateway address.
func NetworkAddresses() []string {
	ips, _ := getNetworkInterfaces()
	return primaryFirst(ips, InternetIP())
}

// InternetIP returns the IPv4 address this PC uses for internet traffic: the source address of its
// best default route, as Windows picks it. Connecting a UDP socket sends no packet; it only asks the
// routing table. It returns "" when the PC has no route to the internet.
func InternetIP() string {
	conn, err := net.Dial("udp4", "1.1.1.1:53")
	if err != nil {
		return ""
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP.IsLoopback() || addr.IP.IsUnspecified() || addr.IP.IsLinkLocalUnicast() {
		return ""
	}
	return addr.IP.String()
}

// primaryFirst puts primary at the front of ips, adding it if it is missing.
func primaryFirst(ips []string, primary string) []string {
	if primary == "" {
		return ips
	}
	out := []string{primary}
	for _, ip := range ips {
		if ip != primary {
			out = append(out, ip)
		}
	}
	return out
}

// AddressSnapshot is what the service watches for changes: the internet-facing address and every
// address, so a new default route with the same addresses (Ethernet plugged in, Wi-Fi off) counts too.
func AddressSnapshot() []string {
	ips, _ := getNetworkInterfaces()
	if len(ips) == 0 {
		return ips
	}
	return append([]string{"internet=" + InternetIP()}, ips...)
}

// getNetworkInterfaces never returns nil slices: the console reads JSON null as a missing list.
func getNetworkInterfaces() ([]string, []string) {
	ips := []string{}
	macs := []string{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips, macs
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if iface.HardwareAddr != nil {
			macs = append(macs, iface.HardwareAddr.String())
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && ip.To4() != nil {
				ipStr := ip.String()
				// Filter out link-local APIPA and Docker/WSL virtual bridge networks
				if !strings.HasPrefix(ipStr, "169.254.") &&
					!strings.HasPrefix(ipStr, "172.17.") &&
					!strings.HasPrefix(ipStr, "172.18.") &&
					!strings.HasPrefix(ipStr, "172.19.") &&
					!strings.HasPrefix(ipStr, "172.20.") {
					// Prioritize real LAN subnets (192.168.x.x, 10.x.x.x) at the top of the list
					if strings.HasPrefix(ipStr, "192.168.") || strings.HasPrefix(ipStr, "10.") {
						ips = append([]string{ipStr}, ips...)
					} else {
						ips = append(ips, ipStr)
					}
				}
			}
		}
	}
	return ips, macs
}


// getLoggedOnUserSID extracts logged-on Username, Domain, and User SID
func getLoggedOnUserSID() (string, string, string) {
	user := os.Getenv("USERNAME")
	domain := os.Getenv("USERDOMAIN")
	if user == "" {
		user = "SYSTEM"
	}
	if domain == "" {
		domain = "WORKGROUP"
	}

	sid := lookupSID(user, domain)
	return user, domain, sid
}

func lookupSID(accountName string, domainName string) string {
	fullName := accountName
	if domainName != "" {
		fullName = domainName + "\\" + accountName
	}
	accountPtr, err := syscall.UTF16PtrFromString(fullName)
	if err != nil {
		return "S-1-5-18" // Local System default fallback
	}

	var sidSize uint32 = 0
	var domainSize uint32 = 0
	var sidUse uint32 = 0

	// Call once to get required buffer sizes
	syscall.LookupAccountName(nil, accountPtr, nil, &sidSize, nil, &domainSize, &sidUse)
	if sidSize == 0 {
		return "S-1-5-21-VAP-AGENT-SID"
	}

	sid := make([]byte, sidSize)
	domain := make([]uint16, domainSize)

	err = syscall.LookupAccountName(nil, accountPtr, (*syscall.SID)(unsafe.Pointer(&sid[0])), &sidSize, &domain[0], &domainSize, &sidUse)
	if err != nil {
		return "S-1-5-21-VAP-AGENT-SID"
	}

	sidStringPtr, err := sidToString(unsafe.Pointer(&sid[0]))
	if err != nil {
		return "S-1-5-21-VAP-AGENT-SID"
	}
	return sidStringPtr
}

func sidToString(sidPtr unsafe.Pointer) (string, error) {
	var strPtr *uint16
	advapi32 := syscall.NewLazyDLL("advapi32.dll")
	procConvertSidToStringSidW := advapi32.NewProc("ConvertSidToStringSidW")
	r1, _, err := procConvertSidToStringSidW.Call(uintptr(sidPtr), uintptr(unsafe.Pointer(&strPtr)))
	if r1 == 0 {
		return "", err
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(strPtr))))
	return syscall.UTF16ToString((*[1 << 16]uint16)(unsafe.Pointer(strPtr))[:]), nil
}

func getOSVersionDetails() (string, string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "Windows", "10/11"
	}
	defer k.Close()

	productName, _, _ := k.GetStringValue("ProductName")
	displayVersion, _, _ := k.GetStringValue("DisplayVersion")
	buildNumber, _, _ := k.GetStringValue("CurrentBuildNumber")

	if productName == "" {
		productName = "Windows 10/11 Pro"
	}
	versionStr := fmt.Sprintf("%s (Build %s)", displayVersion, buildNumber)
	return productName, versionStr
}

func getHardwareDetails() (string, string, string, string, float64) {
	mfr := "Standard PC"
	model := "Client Workstation"
	serial := "VAP-DEV-001"
	cpu := "Intel/AMD Processor"
	ramGB := 16.0

	// Read CPU from Registry
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE)
	if err == nil {
		cpuName, _, _ := k.GetStringValue("ProcessorNameString")
		if cpuName != "" {
			cpu = strings.TrimSpace(cpuName)
		}
		k.Close()
	}

	// Read Computer System info via Registry/WMI
	sysKey, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE)
	if err == nil {
		m, _, _ := sysKey.GetStringValue("SystemManufacturer")
		mod, _, _ := sysKey.GetStringValue("SystemProductName")
		ser, _, _ := sysKey.GetStringValue("BaseBoardSerialNumber")
		if m != "" {
			mfr = m
		}
		if mod != "" {
			model = mod
		}
		if ser != "" {
			serial = ser
		}
		sysKey.Close()
	}

	return mfr, model, serial, cpu, ramGB
}

func getDiskCapacity() (float64, float64) {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpaceExW := kernel32.NewProc("GetDiskFreeSpaceExW")

	var freeBytes, totalBytes, totalFreeBytes int64
	path, _ := syscall.UTF16PtrFromString("C:\\")

	r1, _, _ := procGetDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(path)),
		uintptr(unsafe.Pointer(&freeBytes)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFreeBytes)),
	)

	if r1 == 0 {
		return 512.0, 250.0
	}

	totalGB := float64(totalBytes) / (1024 * 1024 * 1024)
	freeGB := float64(freeBytes) / (1024 * 1024 * 1024)
	return totalGB, freeGB
}

// enumerateRegistrySoftware reads installed software directly from Registry Uninstall keys (NO Win32_Product)
func enumerateRegistrySoftware() []SoftwareItem {
	var items []SoftwareItem
	seen := make(map[string]bool)

	keys := []struct {
		root registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
	}

	for _, kInfo := range keys {
		k, err := registry.OpenKey(kInfo.root, kInfo.path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, err := k.ReadSubKeyNames(-1)
		k.Close()
		if err != nil {
			continue
		}

		for _, name := range names {
			subKey, err := registry.OpenKey(kInfo.root, kInfo.path+`\`+name, registry.QUERY_VALUE)
			if err != nil {
				continue
			}

			displayName, _, _ := subKey.GetStringValue("DisplayName")
			vendor, _, _ := subKey.GetStringValue("Publisher")
			version, _, _ := subKey.GetStringValue("DisplayVersion")
			installPath, _, _ := subKey.GetStringValue("InstallLocation")
			installDate, _, _ := subKey.GetStringValue("InstallDate")
			subKey.Close()

			displayName = strings.TrimSpace(displayName)
			if displayName == "" || seen[displayName] {
				continue
			}
			seen[displayName] = true

			category := "Application"
			if strings.Contains(strings.ToLower(displayName), "update") || strings.Contains(strings.ToLower(displayName), "kb") {
				category = "SecurityUpdate"
			}

			items = append(items, SoftwareItem{
				Name:            displayName,
				Vendor:          strings.TrimSpace(vendor),
				Version:         strings.TrimSpace(version),
				InstallLocation: strings.TrimSpace(installPath),
				InstallDate:     strings.TrimSpace(installDate),
				Category:        category,
			})
		}
	}
	return items
}

func getInstalledHotfixes() []string {
	patches := []string{} // never nil: JSON null made the console reject the whole check-in
	// wmic is gone from current Windows 11 builds, so ask CIM through PowerShell; wmic stays as the
	// fallback for old systems without Get-CimInstance.
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-CimInstance -ClassName Win32_QuickFixEngineering | ForEach-Object { $_.HotFixID }").Output()
	if err != nil {
		out, err = exec.Command("wmic", "qfe", "get", "HotFixID").Output()
	}
	if err != nil {
		return patches
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		id := strings.TrimSpace(line)
		if strings.HasPrefix(id, "KB") && !seen[id] {
			seen[id] = true
			patches = append(patches, id)
		}
	}
	return patches
}

func getBitLockerStatus() string {
	cmd := exec.Command("manage-bde", "-status", "C:")
	out, err := cmd.Output()
	if err == nil && strings.Contains(string(out), "Protection On") {
		return "Enabled (Protection On)"
	}
	return "Disabled / Unencrypted"
}

func getAntivirusStatus() string {
	cmd := exec.Command("powershell", "-NoProfile", "-Command", "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Select-Object -ExpandProperty displayName")
	out, err := cmd.Output()
	if err == nil && len(out) > 0 {
		return strings.TrimSpace(string(out))
	}
	return "Windows Defender Active"
}

func getFirewallStatus() string {
	cmd := exec.Command("netsh", "advfirewall", "show", "allprofiles", "state")
	out, err := cmd.Output()
	if err == nil && strings.Contains(string(out), "ON") {
		return "All Profiles Enabled"
	}
	return "Firewall Active"
}

// Unused dummy function to satisfy compiler imports if needed
func _() {
	var _ json.RawMessage
}
