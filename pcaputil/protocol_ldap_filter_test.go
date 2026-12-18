package pcaputil

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func ldapFilterTLV(tag byte, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	return append([]byte{tag, byte(len(body))}, body...)
}

func TestLDAPSearchFilterString(t *testing.T) {
	str := func(tag byte, s string) []byte { return ldapFilterTLV(tag, []byte(s)) }
	ava := func(tag byte, attr, value string) []byte { return ldapFilterTLV(tag, str(4, attr), str(4, value)) }
	filter := ldapFilterTLV(0xa0,
		ava(0xa3, "objectClass", "user"),
		ldapFilterTLV(0xa1,
			ldapFilterTLV(0xa4, str(4, "cn"), ldapFilterTLV(0x30, str(0x80, "ab"), str(0x81, "c"))),
			ldapFilterTLV(0xa2, ava(0xa3, "sn", "x")),
		),
		str(0x87, "mail"),
		ava(0xa5, "uid", "5"),
		ldapFilterTLV(0xa9, str(0x81, "2.4.6"), str(0x82, "cn"), str(0x83, "v"), ldapFilterTLV(0x84, []byte{0xff})),
		ava(0xa3, "x", "a*(b)\\\x00"),
		ldapFilterTLV(0xa4, str(4, "y"), ldapFilterTLV(0x30, str(0x82, "z"))),
		ava(0xa8, "o", "\xff"),
	)
	body := append([]byte{}, str(4, "dc=example")...)
	body = append(body, 0x0a, 1, 2, 0x0a, 1, 0, 0x02, 1, 0, 0x02, 1, 0, 0x01, 1, 0)
	body = append(body, filter...)
	body = append(body, ldapFilterTLV(0x30)...)
	got, ok := ldapSearchFilter(body)
	require.True(t, ok)
	require.Equal(t, `(&(objectClass=user)(|(cn=ab*c*)(!(sn=x)))(mail=*)(uid>=5)(cn:dn:2.4.6:=v)(x=a\2a\28b\29\5c\00)(y=*z)(o~=\ff))`, got)

	_, ok = ldapSearchFilter(body[:len(body)-6])
	require.False(t, ok)
	_, ok = ldapSearchFilter(append(body[:27:27], ldapFilterTLV(0xa7)...))
	require.False(t, ok)
}
