package client

import (
	"testing"
	"time"
)

func TestCheckinScheduleFirstCheckinIsDue(t *testing.T) {
	var s CheckinSchedule
	if !s.Due(time.Now()) {
		t.Fatal("a service that never checked in should check in")
	}
}

func TestCheckinScheduleWaitsForTheInterval(t *testing.T) {
	var s CheckinSchedule
	start := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	s.CheckedIn(true, start)
	if s.Due(start.Add(3 * time.Hour)) {
		t.Fatal("due 3 hours after a successful check-in")
	}
	if !s.Due(start.Add(CheckinInterval)) {
		t.Fatal("not due after the check-in interval")
	}
}

func TestCheckinScheduleRetriesSoonAfterAFailure(t *testing.T) {
	var s CheckinSchedule
	boot := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	s.CheckedIn(false, boot) // network not up yet
	if s.Due(boot.Add(30 * time.Second)) {
		t.Fatal("retried before the first retry delay")
	}
	if !s.Due(boot.Add(time.Minute)) {
		t.Fatal("no retry a minute after a failed check-in")
	}
	// The delays grow, then stay at the last one.
	at := boot
	for i := 2; i <= 8; i++ {
		at = at.Add(time.Hour)
		s.CheckedIn(false, at)
	}
	if s.Due(at.Add(29 * time.Minute)) {
		t.Fatal("retried sooner than the longest delay after many failures")
	}
	if !s.Due(at.Add(30 * time.Minute)) {
		t.Fatal("no retry after the longest delay")
	}
	s.CheckedIn(true, at.Add(30*time.Minute))
	if s.Due(at.Add(time.Hour)) {
		t.Fatal("a success did not reset the retries")
	}
}

func TestCheckinScheduleChecksInAfterWaking(t *testing.T) {
	var s CheckinSchedule
	start := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	s.CheckedIn(true, start)
	s.Woke()
	if !s.Due(start.Add(time.Minute)) {
		t.Fatal("not due after the PC woke up")
	}
	s.CheckedIn(true, start.Add(time.Minute))
	if s.Due(start.Add(2 * time.Minute)) {
		t.Fatal("still due after the wake-up check-in")
	}
}

func TestCheckinScheduleUsesWallClock(t *testing.T) {
	// time.Now() carries a monotonic reading that stops while Windows sleeps; Due must compare
	// wall-clock times, so a PC that slept through the interval checks in when it wakes.
	var s CheckinSchedule
	before := time.Now()
	s.CheckedIn(true, before)
	afterSleep := before.Add(5 * time.Hour).Round(0)
	if !s.Due(afterSleep) {
		t.Fatal("not due 5 wall-clock hours later")
	}
}

func TestCheckinScheduleClockSetBack(t *testing.T) {
	var s CheckinSchedule
	start := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	s.CheckedIn(true, start)
	if !s.Due(start.Add(-2 * time.Hour)) {
		t.Fatal("a clock set back should not hold the next check-in for hours")
	}
}
