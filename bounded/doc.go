// Package bounded provides pure-Go bounded containers and explicit clocks used
// by the offline capture, flow record and protocol analysis layers.
//
// The package has no repository dependencies. Containers clear removed slots
// immediately so old pointers are never retained by shifted backing arrays.
package bounded
