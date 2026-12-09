package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"vap-agent/internal/client"
	"vap-agent/internal/collector"
)

const serviceName = "VAPAgent"
const serviceDesc = "VAP Endpoint Security & Misconfiguration Inventory Agent Service"

type vapService struct{}

func (m *vapService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (ssec bool, errno uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	log.Println("VAP Agent Windows Service started.")

	// The console keeps the address from the last check-in, so a new DHCP lease, another Wi-Fi
	// network or a VPN is reported straight away rather than at the next 4-hourly check-in.
	watch := &client.AddressWatch{}
	checkin := func(reason string) {
		addrs := collector.NetworkAddresses()
		cfg, _ := client.LoadConfigFromRegistry()
		err := client.NewAgentClient(cfg).PerformCheckin()
		if err != nil {
			log.Printf("%s checkin error: %v\n", reason, err)
		}
		watch.CheckedIn(addrs, err == nil, time.Now())
	}

	checkin("Initial")

	ticker := time.NewTicker(4 * time.Hour)
	defer ticker.Stop()
	addressTicker := time.NewTicker(client.AddressPollInterval)
	defer addressTicker.Stop()

loop:
	for {
		select {
		case <-ticker.C:
			log.Println("Executing periodic VAP Agent checkin...")
			checkin("Periodic")
		case <-addressTicker.C:
			if addrs := collector.NetworkAddresses(); watch.Changed(addrs, time.Now()) {
				log.Printf("Network addresses changed to %v; checking in now.\n", addrs)
				checkin("Address-change")
			}
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				log.Println("Stopping VAP Agent Windows Service...")
				changes <- svc.Status{State: svc.StopPending}
				break loop
			default:
				log.Printf("Unexpected service control request #%d\n", c.Cmd)
			}
		}
	}

	changes <- svc.Status{State: svc.Stopped}
	return false, 0
}

func main() {
	if len(os.Args) > 1 {
		cmd := strings.ToLower(os.Args[1])
		switch cmd {
		case "enroll":
			enrollFlags := flag.NewFlagSet("enroll", flag.ExitOnError)
			url := enrollFlags.String("url", "http://localhost:18080", "VAP Backend URL")
			token := enrollFlags.String("token", "", "Single-use Enrollment Token")
			certPin := enrollFlags.String("cert-sha256", "", "SHA-256 fingerprint of the console's TLS certificate (self-signed / internal CA)")
			_ = enrollFlags.Parse(os.Args[2:])

			if *token == "" {
				log.Fatal("Error: --token flag is required for enrollment.")
			}

			pin := *certPin
			if pin == "" {
				pin = client.ReadTLSPinFromRegistry() // written by the GPO/Intune install script
			}
			cfg := client.Config{BackendURL: *url, TLSPinSHA256: pin}
			if strings.HasPrefix(strings.ToLower(*url), "http://") {
				log.Println("Warning: the console address uses plain HTTP; the agent key will travel unencrypted. Use the https:// address.")
			}
			cli := client.NewAgentClient(cfg)
			if err := cli.Enroll(*token, *url); err != nil {
				log.Fatalf("Enrollment failed: %v", err)
			}
			return

		case "version", "--version", "-v":
			fmt.Print(client.VersionText())
			return

		case "install":
			if err := installService(); err != nil {
				log.Fatalf("Failed to install service: %v", err)
			}
			fmt.Println("VAP Agent Windows Service installed successfully.")
			return

		case "uninstall":
			if err := removeService(); err != nil {
				log.Fatalf("Failed to uninstall service: %v", err)
			}
			fmt.Println("VAP Agent Windows Service uninstalled successfully.")
			return

		case "start":
			if err := startService(); err != nil {
				log.Fatalf("Failed to start service: %v", err)
			}
			fmt.Println("VAP Agent Windows Service started successfully.")
			return

		case "stop":
			if err := controlService(svc.Stop, svc.Stopped); err != nil {
				log.Fatalf("Failed to stop service: %v", err)
			}
			fmt.Println("VAP Agent Windows Service stopped successfully.")
			return

		case "run":
			log.Println("Running VAP Agent checkin in foreground...")
			cfg, _ := client.LoadConfigFromRegistry()
			cli := client.NewAgentClient(cfg)
			if err := cli.PerformCheckin(); err != nil {
				log.Fatalf("Checkin failed: %v", err)
			}
			fmt.Println("Foreground checkin completed successfully.")
			return
		}
	}

	inService, err := svc.IsWindowsService()
	if err != nil {
		log.Fatalf("Failed to determine service context: %v", err)
	}

	if inService {
		runService()
		return
	}

	printUsage()
}

func printUsage() {
	fmt.Println("VAP Windows Endpoint Agent")
	fmt.Println("Usage:")
	fmt.Println("  vap-agent.exe enroll --url <CONSOLE_URL> --token <ENROLLMENT_TOKEN> [--cert-sha256 <FINGERPRINT>]")
	fmt.Println("                           # the console's Agents page shows this command filled in")
	fmt.Println("  vap-agent.exe install    # Install Windows Service")
	fmt.Println("  vap-agent.exe start      # Start Windows Service")
	fmt.Println("  vap-agent.exe stop       # Stop Windows Service")
	fmt.Println("  vap-agent.exe uninstall  # Uninstall Windows Service")
	fmt.Println("  vap-agent.exe run        # Perform one-time checkin in foreground")
	fmt.Println("  vap-agent.exe version    # Show this build's features and source commit")
}

func runService() {
	elog, err := eventlog.Open(serviceName)
	if err == nil {
		defer elog.Close()
		elog.Info(1, "Starting VAP Agent Service")
	}

	err = svc.Run(serviceName, &vapService{})
	if err != nil {
		if elog != nil {
			elog.Error(1, fmt.Sprintf("Service failed: %v", err))
		}
		log.Fatalf("Service execution failed: %v", err)
	}
}

func installService() error {
	exepath, err := filepath.Abs(os.Args[0])
	if err != nil {
		return err
	}

	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists", serviceName)
	}

	s, err = m.CreateService(serviceName, exepath, mgr.Config{
		DisplayName: "VAP Endpoint Security Agent",
		Description: serviceDesc,
		StartType:   mgr.StartAutomatic,
	})
	if err != nil {
		return err
	}
	defer s.Close()

	_ = eventlog.Install(serviceName, exepath, false, eventlog.Error|eventlog.Warning|eventlog.Info)
	return nil
}

func removeService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service %s is not installed", serviceName)
	}
	defer s.Close()

	err = s.Delete()
	if err != nil {
		return err
	}
	_ = eventlog.Remove(serviceName)
	return nil
}

func startService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service %s is not installed", serviceName)
	}
	defer s.Close()

	return s.Start()
}

func controlService(c svc.Cmd, to svc.State) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service %s is not installed", serviceName)
	}
	defer s.Close()

	status, err := s.Control(c)
	if err != nil {
		return fmt.Errorf("could not send control %d: %v", c, err)
	}

	if status.State != to {
		cmd := exec.Command("sc.exe", "stop", serviceName)
		_ = cmd.Run()
	}
	return nil
}
