// Package reassembly provides a passive, bounded TCP stream reassembler and
// connection pool. It depends only on pure-Go capture/record primitives and
// integrates with higher layers through narrow PoolHooks and StreamSession
// interfaces; it never imports pcaputil or any L7 protocol state machine.
package reassembly
