package codec

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"golang.org/x/text/encoding/simplifiedchinese"
	"strconv"
)

func GB18030ToUtf8(b []byte) ([]byte, error) { return simplifiedchinese.GB18030.NewDecoder().Bytes(b) }
func Sha256(s string) string                 { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func Atoi(s string) int                      { n, _ := strconv.Atoi(s); return n }
func DecodeBase64(s string) ([]byte, error)  { return base64.StdEncoding.DecodeString(s) }
func DecodeHex(s string) ([]byte, error)     { return hex.DecodeString(s) }
func EncodeToHex(v any) string {
	if b, ok := v.([]byte); ok {
		return hex.EncodeToString(b)
	}
	return hex.EncodeToString([]byte(fmt.Sprint(v)))
}
