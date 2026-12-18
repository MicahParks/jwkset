package jwksclient

import (
	"time"
)

type clock interface {
	now() time.Time
	newTimer(d time.Duration) timer
}

type timer interface {
	c() <-chan time.Time
	stop() bool
}

type realClock struct{}

func (realClock) now() time.Time {
	return time.Now()
}

func (realClock) newTimer(d time.Duration) timer {
	return realTimer{t: time.NewTimer(d)}
}

type realTimer struct {
	t *time.Timer
}

func (r realTimer) c() <-chan time.Time {
	return r.t.C
}

func (r realTimer) stop() bool {
	return r.t.Stop()
}
