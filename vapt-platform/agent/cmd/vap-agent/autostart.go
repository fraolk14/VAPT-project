package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc/mgr"
)

// startTaskName is a scheduled task that starts the service five minutes after the PC boots. It
// covers the one case the service settings below cannot: during a slow boot Windows may give up
// waiting for a service to start (System log event 7000 or 7009) and then never tries it again,
// and recovery actions only apply to a service that was running.
const startTaskName = "VAP Agent Start"

// recoveryActions restart the service when it stops unexpectedly; the count resets after a day.
var recoveryActions = []mgr.RecoveryAction{
	{Type: mgr.ServiceRestart, Delay: time.Minute},
	{Type: mgr.ServiceRestart, Delay: time.Minute},
	{Type: mgr.ServiceRestart, Delay: 5 * time.Minute},
}

const recoveryResetSeconds = 24 * 60 * 60

// ensureAutoStart makes Windows start the service at every boot and after it fails:
//   - Automatic (Delayed Start): it starts about two minutes after the other services, when the
//     network is up and a busy boot no longer delays it past Windows' start timeout;
//   - recovery: restart after an unexpected stop, including an exit with an error;
//   - the start task above, for a start Windows gave up on.
//
// Agents installed by older versions had none of this; the service applies it to itself when it starts.
func ensureAutoStart(s *mgr.Service) error {
	cfg, err := s.Config()
	if err != nil {
		return fmt.Errorf("read the service settings: %w", err)
	}
	if cfg.StartType != mgr.StartAutomatic || !cfg.DelayedAutoStart {
		cfg.StartType = mgr.StartAutomatic
		cfg.DelayedAutoStart = true
		if err := s.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("set the start type: %w", err)
		}
	}
	if err := s.SetRecoveryActions(recoveryActions, recoveryResetSeconds); err != nil {
		return fmt.Errorf("set the recovery actions: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("set recovery on error exits: %w", err)
	}
	return ensureStartTask()
}

// ensureOwnAutoStart is ensureAutoStart for the installed VAPAgent service (called by the service).
func ensureOwnAutoStart() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	return ensureAutoStart(s)
}

func systemPath(name string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", name)
}

// startTaskArgs are the schtasks.exe arguments that create the start task: at system startup,
// wait five minutes, then start the service as SYSTEM ("already running" is not an error to it).
func startTaskArgs() []string {
	return []string{"/Create", "/F", "/TN", startTaskName, "/SC", "ONSTART", "/DELAY", "0005:00",
		"/RU", "SYSTEM", "/TR", systemPath("sc.exe") + " start " + serviceName}
}

func ensureStartTask() error {
	if exec.Command(systemPath("schtasks.exe"), "/Query", "/TN", startTaskName).Run() == nil {
		return nil
	}
	out, err := exec.Command(systemPath("schtasks.exe"), startTaskArgs()...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("create the %q scheduled task: %v: %s", startTaskName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func removeStartTask() {
	_ = exec.Command(systemPath("schtasks.exe"), "/Delete", "/F", "/TN", startTaskName).Run()
}

// samePath reports whether a service's binary path (quoted, as Windows stores it) is exe.
func samePath(binaryPathName, exe string) bool {
	return strings.EqualFold(strings.Trim(strings.TrimSpace(binaryPathName), `"`), exe)
}
