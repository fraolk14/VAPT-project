package client

import "time"

// CheckinInterval is how long a successful check-in lasts. The console shows a PC as online for
// 4.5 hours after its last check-in, so the next one is due well within that.
const CheckinInterval = 4 * time.Hour

// retryDelays space out the attempts after a failed check-in. Right after a boot the network or
// the console may not be reachable yet, so the first retries come quickly; a PC that stays away
// from the console's network then tries every half hour instead of collecting its inventory
// over and over.
var retryDelays = []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 30 * time.Minute}

// CheckinSchedule decides when the service checks in. It works on wall-clock time: Go's
// monotonic clock stops on Windows while the PC sleeps or hibernates (which is also what "Shut
// down" does with Fast Startup on), so a timer would leave a woken PC showing as offline for hours.
type CheckinSchedule struct {
	lastOK   time.Time // last successful check-in
	lastTry  time.Time // last failed check-in
	failures int       // failed check-ins since the last successful one
	woke     bool      // the PC resumed from sleep or hibernation
}

// Due reports whether a check-in should go now.
func (s *CheckinSchedule) Due(now time.Time) bool {
	now = now.Round(0) // wall clock only
	switch {
	case s.woke:
		return true
	case s.failures > 0:
		return now.Sub(s.lastTry) >= retryDelay(s.failures)
	default:
		return s.lastOK.IsZero() || now.Sub(s.lastOK) >= CheckinInterval || now.Before(s.lastOK)
	}
}

// CheckedIn records the outcome of a check-in.
func (s *CheckinSchedule) CheckedIn(ok bool, now time.Time) {
	now = now.Round(0)
	s.woke = false
	if ok {
		s.lastOK, s.failures = now, 0
		return
	}
	s.lastTry = now
	s.failures++
}

// Woke records that the PC resumed from sleep or hibernation: check in at the next look.
func (s *CheckinSchedule) Woke() { s.woke = true }

func retryDelay(failures int) time.Duration {
	if failures > len(retryDelays) {
		failures = len(retryDelays)
	}
	return retryDelays[failures-1]
}
