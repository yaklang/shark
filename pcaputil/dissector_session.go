package pcaputil

import "time"

// DissectorSession is the pluggable per-flow L7 dissector contract. When a
// protocol binds one to a binFlow, Frame and Close delegate to the session
// first; un-migrated protocols keep the existing in-package path unchanged.
type DissectorSession interface {
	Frame(direction int, data []byte, ts time.Time)
	Close(reason TrafficFlowCloseReason)
}

// BindDissectorSession installs a pluggable dissector on this flow.
func (f *binFlow) BindDissectorSession(session DissectorSession) {
	if f == nil {
		return
	}
	f.Dissector = session
}
