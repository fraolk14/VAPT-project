package main

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc/mgr"
)

func TestStartTaskStartsTheServiceAfterBoot(t *testing.T) {
	args := strings.Join(startTaskArgs(), " ")
	for _, want := range []string{"/SC ONSTART", "/DELAY 0005:00", "/RU SYSTEM", "/TN " + startTaskName, `sc.exe start VAPAgent`, "/F"} {
		if !strings.Contains(args, want) {
			t.Errorf("start task arguments %q lack %q", args, want)
		}
	}
}

func TestRecoveryRestartsTheService(t *testing.T) {
	if len(recoveryActions) == 0 {
		t.Fatal("no recovery actions")
	}
	for i, a := range recoveryActions {
		if a.Type != mgr.ServiceRestart || a.Delay <= 0 || a.Delay > 10*time.Minute {
			t.Errorf("recovery action %d is %+v; want a restart within 10 minutes", i, a)
		}
	}
	if recoveryResetSeconds < 3600 {
		t.Errorf("the failure count resets after %d s; too soon to stop a crash loop", recoveryResetSeconds)
	}
}

func TestSamePath(t *testing.T) {
	exe := `C:\Program Files\VAP\Agent\vap-agent.exe`
	if !samePath(`"C:\Program Files\VAP\Agent\vap-agent.exe"`, exe) || !samePath(`c:\program files\vap\agent\VAP-AGENT.EXE`, exe) {
		t.Fatal("the same file was not recognised")
	}
	if samePath(`"C:\Users\me\Downloads\vap-agent.exe"`, exe) {
		t.Fatal("another file was taken for the installed one")
	}
}
