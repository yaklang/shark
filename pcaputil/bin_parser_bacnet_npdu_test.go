package pcaputil

import (
	"bytes"
	"testing"

	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func bacnetReplayOne(t *testing.T, wire []byte) *ProtocolEvent {
	t.Helper()
	var all []*ProtocolEvent
	require.NoError(t, ReplayPcap(bytes.NewReader(sessionDatagramPCAP(t, []sessionStep{{dir: 0, wire: wire}}, layers.UDPPort(bacnetIPv4UDPPort))), WithOnProtocolMessage(func(e *ProtocolEvent) { all = append(all, e) })))
	require.Len(t, all, 1)
	return all[0]
}

func TestBACnetRoutedNPDUAccepted(t *testing.T) {
	whoIs := []byte{0x10, 8}
	for name, c := range map[string]struct {
		npdu []byte
		want map[string]any
	}{
		"mstp-source":      {[]byte{1, 8, 0, 3, 1, 0x6c}, map[string]any{"Source Network": uint16(3), "Source MAC": "6c", "Service": "Who-Is"}},
		"ip-source":        {[]byte{1, 8, 0, 1, 6, 192, 168, 0, 50, 0xba, 0xc0}, map[string]any{"Source Network": uint16(1), "Source MAC": "c0:a8:00:32:ba:c0"}},
		"lontalk-source":   {[]byte{1, 8, 0, 9, 7, 1, 2, 3, 4, 5, 6, 7}, map[string]any{"Source Network": uint16(9), "Source MAC": "01:02:03:04:05:06:07"}},
		"global-broadcast": {[]byte{1, 0x20, 0xff, 0xff, 0, 255}, map[string]any{"Destination Network": uint16(65535), "Hop Count": uint8(255)}},
		"both":             {[]byte{1, 0x28, 0, 7, 1, 4, 0, 3, 1, 9, 1}, map[string]any{"Destination Network": uint16(7), "Destination MAC": "04", "Source Network": uint16(3), "Source MAC": "09", "Hop Count": uint8(1)}},
	} {
		t.Run(name, func(t *testing.T) {
			wire := bacnetTestPacket(0x0b, append(bytes.Clone(c.npdu), whoIs...))
			e := bacnetReplayOne(t, wire)
			require.Equal(t, "decoded", e.Status, e.Error)
			require.Equal(t, "bacnet-ip-envelope", e.Profile)
			require.Equal(t, "Who-Is", e.Session["Service"])
			require.Equal(t, whoIs, e.Session["APDU"])
			require.Equal(t, whoIs, e.Fields["APDU"])
			for k, v := range c.want {
				require.Equal(t, v, e.Session[k], k)
				require.Equal(t, v, e.Fields[k], k)
			}
			if c.npdu[1]&0x20 == 0 {
				require.NotContains(t, e.Session, "Hop Count")
			}
			if c.npdu[1]&0x08 == 0 {
				require.NotContains(t, e.Session, "Source Network")
			}
		})
	}
}

func TestBACnetNetworkMessages(t *testing.T) {
	for name, c := range map[string]struct {
		nsdu []byte
		want map[string]any
	}{
		"who-is-router-any":   {[]byte{0x00}, map[string]any{"Network Message": "Who-Is-Router-To-Network"}},
		"who-is-router-one":   {[]byte{0x00, 0, 5}, map[string]any{"Networks": []uint16{5}}},
		"i-am-router":         {[]byte{0x01, 0, 2, 0, 3}, map[string]any{"Network Message": "I-Am-Router-To-Network", "Networks": []uint16{2, 3}}},
		"i-could-be-router":   {[]byte{0x02, 0, 9, 50}, map[string]any{"Networks": []uint16{9}}},
		"reject":              {[]byte{0x03, 1, 0, 9}, map[string]any{"Network Message": "Reject-Message-To-Network", "Reject Reason": uint8(1), "Networks": []uint16{9}}},
		"router-busy-all":     {[]byte{0x04}, map[string]any{"Network Message": "Router-Busy-To-Network"}},
		"routing-table-query": {[]byte{0x06, 0}, map[string]any{"Network Message": "Initialize-Routing-Table"}},
		"routing-table-ack":   {[]byte{0x07, 2, 0, 1, 1, 0, 0, 2, 2, 1, 0xaa}, map[string]any{"Networks": []uint16{1, 2}}},
		"disconnect":          {[]byte{0x09, 0, 4}, map[string]any{"Networks": []uint16{4}}},
		"security-payload":    {[]byte{0x0b, 1, 2, 3}, map[string]any{"Network Message": "Security-Payload"}},
		"what-is-number":      {[]byte{0x12}, map[string]any{"Network Message": "What-Is-Network-Number"}},
		"number-is":           {[]byte{0x13, 0, 7, 1}, map[string]any{"Network Message": "Network-Number-Is", "Networks": []uint16{7}}},
		"proprietary":         {[]byte{0x80, 0, 42, 9, 9}, map[string]any{"Network Message Vendor ID": uint16(42)}},
	} {
		t.Run(name, func(t *testing.T) {
			e := bacnetReplayOne(t, bacnetTestPacket(0x0b, append([]byte{1, 0x80}, c.nsdu...)))
			require.Equal(t, "decoded", e.Status, e.Error)
			require.Equal(t, c.nsdu[0], e.Session["Network Message Type"])
			for k, v := range c.want {
				require.Equal(t, v, e.Session[k], k)
				require.Equal(t, v, e.Fields[k], k)
			}
			for _, k := range []string{"APDU", "APDU Type", "Service Choice", "Service"} {
				require.NotContains(t, e.Session, k)
				require.NotContains(t, e.Fields, k)
			}
			if c.nsdu[0] < 0x80 {
				require.NotContains(t, e.Session, "Network Message Vendor ID")
			} else {
				require.NotContains(t, e.Session, "Network Message")
			}
		})
	}
}

// Routing and network-layer NPDUs are admitted only when the whole header is
// well formed; anything else on UDP 47808 stays unrecognized.
func TestBACnetRoutedNPDURefused(t *testing.T) {
	for name, npdu := range map[string][]byte{
		"dnet-zero":           {1, 0x20, 0, 0, 0, 255, 0x10, 8},
		"dnet-truncated":      {1, 0x20, 0, 5},
		"dadr-overruns":       {1, 0x20, 0, 5, 9, 1, 2},
		"dlen-eight":          {1, 0x20, 0, 5, 8, 1, 2, 3, 4, 5, 6, 7, 8, 255, 0x10, 8},
		"hop-zero":            {1, 0x20, 0xff, 0xff, 0, 0, 0x10, 8},
		"hop-missing":         {1, 0x20, 0xff, 0xff, 0},
		"snet-zero":           {1, 8, 0, 0, 1, 12, 0x10, 8},
		"snet-global":         {1, 8, 0xff, 0xff, 1, 12, 0x10, 8},
		"slen-zero":           {1, 8, 0, 5, 0, 0x10, 8},
		"slen-eight":          {1, 8, 0, 5, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0x10, 8},
		"routed-no-apdu":      {1, 8, 0, 5, 1, 12},
		"routed-bad-apdu":     {1, 8, 0, 5, 1, 12, 0x14, 8},
		"network-empty":       {1, 0x80},
		"network-reserved":    {1, 0x80, 0x14},
		"i-am-router-empty":   {1, 0x80, 0x01},
		"i-am-router-odd":     {1, 0x80, 0x01, 0, 2, 0},
		"who-is-router-long":  {1, 0x80, 0x00, 0, 2, 0, 3},
		"reject-short":        {1, 0x80, 0x03, 1, 0},
		"routing-table-short": {1, 0x80, 0x06, 1, 0, 1, 1, 2, 0xaa},
		"routing-table-extra": {1, 0x80, 0x07, 0, 9},
		"what-is-number-body": {1, 0x80, 0x12, 0},
		"proprietary-no-vid":  {1, 0x80, 0x80, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := bacnetReplayOne(t, bacnetTestPacket(0x0b, npdu))
			require.NotEqual(t, "bacnet", e.Protocol, "%s: %v", e.Status, e.Session)
			require.Equal(t, "unrecognized", e.Status)
		})
	}
}
