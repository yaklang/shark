// Package capture is the only package in this repository that imports the
// libpcap-backed github.com/yaklang/pcap driver. It provides live device
// capture, native PCAP file handles and device enumeration, and registers the
// optional native driver used by pcaputil.
//
// Offline replay, protocol decoding and Suricata rule evaluation do not need
// to import this package and remain pure Go (CGO_ENABLED=0 compatible).
package capture
