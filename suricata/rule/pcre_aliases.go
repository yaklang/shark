package rule

import "github.com/yaklang/shark/suricata/pcre"

// Type aliases exported from the lowest-level pcre package.
type Modifier = pcre.Modifier
type Matched = pcre.Matched

const (
	Base64Data         = pcre.Base64Data
	DCERPCStubData     = pcre.DCERPCStubData
	DNSQuery           = pcre.DNSQuery
	DNSQuestionName    = pcre.DNSQuestionName
	Default            = pcre.Default
	FileData           = pcre.FileData
	FileMagic          = pcre.FileMagic
	HTTPAccept         = pcre.HTTPAccept
	HTTPAcceptEnc      = pcre.HTTPAcceptEnc
	HTTPAcceptLang     = pcre.HTTPAcceptLang
	HTTPConnection     = pcre.HTTPConnection
	HTTPContentLen     = pcre.HTTPContentLen
	HTTPContentType    = pcre.HTTPContentType
	HTTPCookie         = pcre.HTTPCookie
	HTTPHeader         = pcre.HTTPHeader
	HTTPHeaderNames    = pcre.HTTPHeaderNames
	HTTPHeaderRaw      = pcre.HTTPHeaderRaw
	HTTPHost           = pcre.HTTPHost
	HTTPHostRaw        = pcre.HTTPHostRaw
	HTTPLocation       = pcre.HTTPLocation
	HTTPMethod         = pcre.HTTPMethod
	HTTPProtocol       = pcre.HTTPProtocol
	HTTPReferer        = pcre.HTTPReferer
	HTTPRequestBody    = pcre.HTTPRequestBody
	HTTPRequestHeader  = pcre.HTTPRequestHeader
	HTTPRequestLine    = pcre.HTTPRequestLine
	HTTPResponseBody   = pcre.HTTPResponseBody
	HTTPResponseHeader = pcre.HTTPResponseHeader
	HTTPResponseLine   = pcre.HTTPResponseLine
	HTTPServer         = pcre.HTTPServer
	HTTPStart          = pcre.HTTPStart
	HTTPStatCode       = pcre.HTTPStatCode
	HTTPStatMsg        = pcre.HTTPStatMsg
	HTTPUri            = pcre.HTTPUri
	HTTPUriRaw         = pcre.HTTPUriRaw
	HTTPUserAgent      = pcre.HTTPUserAgent
	ICMPV4HDR          = pcre.ICMPV4HDR
	ICMPV6HDR          = pcre.ICMPV6HDR
	IPv4HDR            = pcre.IPv4HDR
	IPv6HDR            = pcre.IPv6HDR
	JA3Hash            = pcre.JA3Hash
	JA3SHash           = pcre.JA3SHash
	JA3SString         = pcre.JA3SString
	JA3String          = pcre.JA3String
	SSHProto           = pcre.SSHProto
	SSHSoftware        = pcre.SSHSoftware
	TCPHDR             = pcre.TCPHDR
	TLSCertFingerprint = pcre.TLSCertFingerprint
	TLSCertIssuer      = pcre.TLSCertIssuer
	TLSCertSerial      = pcre.TLSCertSerial
	TLSCertSubject     = pcre.TLSCertSubject
	TLSCerts           = pcre.TLSCerts
	TLSRandom          = pcre.TLSRandom
	TLSRandomBytes     = pcre.TLSRandomBytes
	TLSRandomTime      = pcre.TLSRandomTime
	TLSSNI             = pcre.TLSSNI
	UDPHDR             = pcre.UDPHDR
)

var HTTP_REQ_ONLY = pcre.HTTP_REQ_ONLY
var HTTP_RESP_ONLY = pcre.HTTP_RESP_ONLY

// IsHTTPModifier reports whether mdf selects an HTTP buffer.
func IsHTTPModifier(mdf Modifier) bool { return pcre.IsHTTPModifier(mdf) }

// IsMultiBuffer reports whether a selection inspects individual values.
func IsMultiBuffer(mdf Modifier) bool { return pcre.IsMultiBuffer(mdf) }
