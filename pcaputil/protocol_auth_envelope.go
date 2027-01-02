package pcaputil

import (
	"bytes"
	"encoding/hex"

	"github.com/yaklang/shark/bin-parser/parser/stream_parser"
	"github.com/yaklang/shark/internal/ntlm"
)

// Authentication envelopes are decoded only at the host protocol's exact token
// boundary. Searching an arbitrary payload for NTLMSSP would be false evidence.
// RFC 4178; MS-NLMP 2.2.1; MS-SMB2 2.2.5/2.2.6. No key/MIC is verified here.
func decodeAuthenticationEnvelope(w []byte) map[string]any {
	if bytes.HasPrefix(w, []byte("NTLMSSP\x00")) {
		info, err := decodeNTLMEnvelope(w)
		if err != nil {
			return map[string]any{"Status": "malformed", "Error": err.Error(), "Authentication Verified": false}
		}
		return info
	}
	if len(w) == 0 || w[0] != 0x60 && w[0] != 0xa1 {
		return map[string]any{"Status": "opaque", "Authentication Verified": false}
	}
	info, err := stream_parser.DecodeGSSAPIToken(w)
	if err != nil {
		return map[string]any{"Status": "malformed", "Error": err.Error(), "Authentication Verified": false}
	}
	info["Protocol"], info["Status"], info["Authentication Verified"] = "SPNEGO", "decoded", false
	if token, ok := info["Mechanism Token"].([]byte); ok && bytes.HasPrefix(token, []byte("NTLMSSP\x00")) {
		if selected, _ := info["Selected Mechanism"].(string); selected != "" && selected != "1.3.6.1.4.1.311.2.2.10" {
			info["Mechanism Error"] = "selected mechanism does not match NTLMSSP token"
			return info
		}
		child, err := decodeNTLMEnvelope(token)
		if err != nil {
			info["Mechanism Error"] = err.Error()
		} else {
			info["Mechanism"] = child
			info["Mechanism Semantics Decoded"] = true
		}
	}
	return info
}

func decodeNTLMEnvelope(w []byte) (map[string]any, error) {
	info := map[string]any{"Protocol": "NTLMSSP", "Status": "decoded", "Authentication Verified": false, "MIC Verified": false, "Identity Evidence": "client assertion; no credential verification"}
	m, err := ntlm.Parse(info, w)
	if err != nil {
		return nil, err
	}
	info["Message Type"], info["Negotiate Flags"] = m.Type, m.Flags
	info["Message Name"] = [...]string{1: "NEGOTIATE", 2: "CHALLENGE", 3: "AUTHENTICATE"}[m.Type]
	if m.Type == 2 {
		info["Server Challenge"] = hex.EncodeToString(w[24:32])
		info["Identity Evidence"] = "server challenge observed; no credential verification"
	}
	for key, raw := range map[string][]byte{"LM Response": m.LMResponse, "NT Response": m.NTResponse, "Session Key": m.SessionKey, "Target Info": m.TargetInfo} {
		if len(raw) != 0 {
			info[key+" Bytes"] = len(raw)
		}
	}
	for key, raw := range map[string][]byte{"Domain": m.Domain, "User Name": m.User, "Workstation": m.Workstation, "Target Name": m.Target} {
		if len(raw) == 0 {
			continue
		}
		text, ok, err := m.Text(raw)
		if err != nil {
			return nil, err
		}
		if ok {
			info[key] = text
			continue
		}
		info[key+" Bytes"] = bytes.Clone(raw)
		info["String Encoding"] = "OEM code page not supplied"
	}
	return info, nil
}

// Return only the NTLMSSP child. The SPNEGO envelope contains the original
// credentials and a second copy in the decoded field tree.
func ntlmAuthentication(token []byte) map[string]any {
	// Skip the GSSAPI field tree for non-NTLM mechanisms. This is only
	// a rejection filter. The envelope still has to prove token boundaries.
	if len(token) > 65535 || !bytes.Contains(token, []byte("NTLMSSP\x00")) {
		return nil
	}
	auth := decodeAuthenticationEnvelope(token)
	if auth["Protocol"] == "SPNEGO" {
		auth, _ = auth["Mechanism"].(map[string]any)
	}
	if auth["Protocol"] != "NTLMSSP" || auth["Message Type"] == uint32(1) {
		return nil
	}
	return auth
}
