// Package clock provides injectable UTC and local time for deterministic tests.
package clock

import (
	"sync"
	"time"
)

// Clock supplies current UTC and local time.
type Clock interface {
	NowUTC() time.Time
	NowLocal() time.Time
}

// RealClock delegates to the system clock.
type RealClock struct{}

// NowUTC returns the current time in UTC.
func (RealClock) NowUTC() time.Time { return time.Now().UTC() }

// NowLocal returns the current time in the user's local timezone.
func (RealClock) NowLocal() time.Time { return time.Now() }

// FakeClock is a thread-safe deterministic clock for offline tests.
type FakeClock struct {
	mu  sync.RWMutex
	now time.Time
	loc *time.Location
}

// NewFake creates a FakeClock set to the given UTC time and optional local timezone.
func NewFake(utc time.Time, localLoc *time.Location) *FakeClock {
	if localLoc == nil {
		localLoc = time.UTC
	}
	return &FakeClock{
		now: utc.UTC(),
		loc: localLoc,
	}
}

// NowUTC returns the fake UTC time.
func (c *FakeClock) NowUTC() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

// NowLocal returns the fake time in its configured local timezone.
func (c *FakeClock) NowLocal() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now.In(c.loc)
}

// Set updates the fake clock instant.
func (c *FakeClock) Set(utc time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = utc.UTC()
}

// SetLocation updates the local timezone for NowLocal.
func (c *FakeClock) SetLocation(loc *time.Location) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if loc == nil {
		loc = time.UTC
	}
	c.loc = loc
}

// Advance moves the fake clock forward by d.
func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}
