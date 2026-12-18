package shark_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark"
)

// TShark 4.4.19, Redline frame 1: dhcp.option.{hostname,vendor_class_id,
// request_list_item} and dhcp.fqdn.{flags,name}.
func TestCoreContractDHCPClient(t *testing.T) {
	req := contractFind(t, contractEvents(t, contractRedline, "dhcp"), func(e *shark.Event) bool {
		return e.Session["Message Type"] == byte(3)
	})
	require.Equal(t, []byte("DESKTOP-9PEA63H"), contractAt[[]byte](t, req.Session, "Hostname"))
	require.Equal(t, []byte("MSFT 5.0"), contractAt[[]byte](t, req.Session, "Vendor Class"))
	require.Equal(t, []uint16{1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252}, contractAt[[]uint16](t, req.Session, "Parameter Request List"))
	require.Equal(t, "1,3,6,15,31,33,43,44,46,47,119,121,249,252", contractAt[string](t, req.Session, "Parameter Request List String"))
	require.Equal(t, byte(0), contractAt[byte](t, req.Session, "Client FQDN Flags"))
	require.Equal(t, "DESKTOP-9PEA63H.coolweathercoat.com", contractAt[string](t, req.Session, "Client FQDN"))
}

// TShark 4.4.19, PsExec frames 4 and 5: ntlmssp.version.* and
// ntlmssp.challenge.target_info.* (also echoed in ntlmssp.ntlmv2_response.*).
func TestCoreContractNTLMMetadata(t *testing.T) {
	events := contractEvents(t, contractPsexec, "smb2")
	for _, tc := range []struct {
		name    string
		build   uint16
		version string
	}{
		{"CHALLENGE", 14393, "10.0.14393"},
		{"AUTHENTICATE", 10586, "10.0.10586"},
	} {
		e := contractFind(t, events, func(e *shark.Event) bool {
			auth, _ := e.Session["Authentication"].(map[string]any)
			m, _ := auth["Mechanism"].(map[string]any)
			return m["Message Name"] == tc.name
		})
		m := contractAt[map[string]any](t, e.Session, "Authentication", "Mechanism")
		require.Equal(t, m, contractAt[map[string]any](t, e.Fields, "Authentication", "Mechanism"))
		require.Equal(t, byte(10), contractAt[byte](t, m, "Product Major Version"))
		require.Equal(t, byte(0), contractAt[byte](t, m, "Product Minor Version"))
		require.Equal(t, tc.build, contractAt[uint16](t, m, "Product Build"))
		require.Equal(t, byte(15), contractAt[byte](t, m, "NTLM Revision"))
		require.Equal(t, tc.version, contractAt[string](t, m, "Version"))
		if tc.name == "CHALLENGE" {
			require.Equal(t, map[string]any{
				"NetBIOS Computer Name": "01566S-WIN16-IR", "NetBIOS Domain Name": "3B",
				"DNS Computer Name": "01566s-win16-ir.threebeesco.com",
				"DNS Domain Name":   "threebeesco.com", "DNS Tree Name": "threebeesco.com",
				"Timestamp": uint64(132396380811663607), // 2020-07-19 13:14:41.166360700 UTC
			}, contractAt[map[string]any](t, m, "Target Info"))
		} else {
			require.NotContains(t, m, "Target Info")
		}
	}
}
