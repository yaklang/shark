package parser

import (
	"strings"

	"github.com/yaklang/shark/internal/ntlm"
)

// ParseNTLMSSPFields exposes the bounded identity fields of an NTLMSSP
// message without attempting to recover secrets or decrypt RPC payloads.
// Offsets are checked against the token before any slice is read.
func ParseNTLMSSPFields(w []byte) (map[string]any, bool) {
	fields := map[string]any{}
	m, err := ntlm.Parse(fields, w)
	if err != nil {
		return nil, false
	}
	fields["Message Type"], fields["Negotiate Flags"] = m.Type, uint64(m.Flags)
	names := map[string][]byte{"Domain": m.Domain, "Workstation": m.Workstation}
	switch m.Type {
	case 2:
		names = map[string][]byte{"Target Name": m.Target}
	case 3:
		names["User"] = m.User
		fields["NT Response Length"] = uint64(len(m.NTResponse))
		fields["LM Response Length"] = uint64(len(m.LMResponse))
		fields["Session Key Length"] = uint64(len(m.SessionKey))
	}
	for key, raw := range names {
		text, ok, err := m.Text(raw)
		if err != nil {
			return nil, false
		}
		if !ok {
			text = strings.TrimRight(string(raw), "\x00")
		}
		fields[key] = text
	}
	return fields, true
}
