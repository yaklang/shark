package state

import "github.com/yaklang/shark/bounded"

// Clock supplies capture time. Replay callers should return the current packet
// timestamp rather than wall-clock time.
type Clock = bounded.Clock

// ClockFunc adapts a function to Clock.
type ClockFunc = bounded.ClockFunc

func wallClock() Clock { return bounded.NewLiveClock() }
