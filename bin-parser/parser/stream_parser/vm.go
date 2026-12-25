package stream_parser

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"reflect"
	"unicode/utf16"

	"github.com/davecgh/go-spew/spew"

	"github.com/yaklang/shark/bin-parser/parser/base"
	"github.com/yaklang/shark/internal/log"
	"github.com/yaklang/shark/internal/utils"
)

type YakNode struct {
	origin               *base.Node
	Process              func() any
	Result               func() any
	Name                 string
	SetCfg               func(k string, v any)
	GetCfg               func(k string) any
	AppendNode           func(d *YakNode)
	ForEachChild         func(f func(child *YakNode))
	GetParent            func() *YakNode
	GetSubNode           func(name string) *YakNode
	GetRemainingSpace    func() uint64
	CalcNodeResultLength func() uint64
	NewElement           func() *YakNode

	SetChildren       func([]*YakNode)
	GetChildren       func() []*YakNode
	Length            func(uint ...string) uint64
	SetMaxLength      func(l uint64, uint ...string)
	GetMaxLength      func(uint ...string) uint64
	HasMaxLength      func() bool
	NewSubNode        func(datas ...any) *YakNode
	NewUnknownNode    func(name ...string) *YakNode
	NewEmptyNode      func(name ...string) *YakNode
	ProcessSubNode    func(name string) any
	TryProcessSubNode func(name string) (any, map[string]any)
	ProcessByType     func(datas ...any) any
	TryProcessByType  func(datas ...string) (any, map[string]any)
	Tell              func() uint64
	Skip              func(count uint64, name string)
	AddInfo           func(key string, v any)
	GetInfo           func(key string) any
}

func ConvertToYakNode(node *base.Node, operator func(node *base.Node) (func(bool), error)) *YakNode {
	getRootNode := func(key string) *YakNode { // 需要处理mapData
		rootMap := node.Ctx.GetItem(CfgRootMap).(map[string]*base.Node)
		if v, ok := rootMap[key]; ok {
			return ConvertToYakNode(v, operator)
		}
		panic("not found root node " + key)
	}
	yakNode := &YakNode{}
	yakNode.origin = node
	yakNode.AddInfo = func(key string, v any) {
		if node.Cfg.Has("additionInfo") {
			additionInfo := node.Cfg.GetItem("additionInfo").(map[string]any)
			additionInfo[key] = v
		} else {
			node.Cfg.SetItem("additionInfo", map[string]any{
				key: v,
			})
		}
	}
	yakNode.GetInfo = func(key string) any {
		if node.Cfg.Has("additionInfo") {
			additionInfo := node.Cfg.GetItem("additionInfo").(map[string]any)
			return additionInfo[key]
		}
		return nil
	}
	yakNode.ProcessSubNode = func(name string) any {
		return yakNode.GetSubNode(name).Process()
	}
	// Tell reports the byte position already consumed from this SMB2/node
	// header. SkipTo advances to an absolute wire offset by consuming the
	// intervening bytes as an owned padding node. Both are forward-only so a
	// declared buffer cannot rewind and reinterpret already-decoded bytes.
	yakNode.Tell = func() uint64 {
		return yakNode.Length()
	}
	yakNode.Skip = func(count uint64, name string) {
		if count == 0 {
			return
		}
		skipped := yakNode.NewUnknownNode(name)
		skipped.SetMaxLength(count)
		skipped.Process()
	}
	yakNode.TryProcessSubNode = func(name string) (result any, response map[string]any) {
		typeNode := yakNode.GetSubNode(name)
		response = map[string]any{
			"OK":       false,
			"Message":  "",
			"Save":     func() {},
			"Recovery": func() {},
		}
		defer func() {
			if e := recover(); e != nil {
				response["Message"] = fmt.Sprintf("%v", e)
			}
		}()

		//copyNode := node.origin.Copy()
		//copyYakNode := ConvertToYakNode(copyNode, operator)
		yakNode.AppendNode(typeNode)
		copyNode := yakNode.origin.Children[len(yakNode.origin.Children)-1]
		copyYakNode := ConvertToYakNode(copyNode, operator)
		//err := appendNode(copyNode, yakNode.origin)
		//if err != nil {
		//	response["Message"] = err.Error()
		//	return
		//}
		deferFun, err := operator(copyNode)
		response["Save"] = func() {
			deferFun(false)
		}
		response["GetNode"] = func() any {
			return copyYakNode
		}
		response["Recovery"] = func() {
			deferFun(true)
			nodeChanging(yakNode.origin)
			yakNode.origin.Children = yakNode.origin.Children[:len(yakNode.origin.Children)-1]
		}
		if err != nil {
			response["Message"] = err.Error()
			return nil, response
		}

		result = copyYakNode.Result()
		response["Result"] = result
		response["OK"] = true
		return result, response
	}
	yakNode.GetMaxLength = func(uints ...string) uint64 {
		n := getMulti(yakNode.origin, uints...)
		l, err := getNodeLength(yakNode.origin)
		if err != nil {
			panic(err)
		}
		return l / n
	}
	// A stream with no declared end is different from a bounded empty value.
	// Rules must not allocate the sentinel returned by GetMaxLength as padding.
	yakNode.HasMaxLength = func() bool {
		_, bounded, err := parseLengthByLengthConfig(yakNode.origin)
		if err != nil {
			panic(err)
		}
		return bounded
	}
	yakNode.NewUnknownNode = func(datas ...string) *YakNode {
		name := utils.InterfaceToString(utils.GetLastElement(datas))
		unknownNode := ConvertToYakNode(&base.Node{
			Name:   "Unknown",
			Origin: "raw",
			Cfg:    base.NewConfig(yakNode.origin.Cfg),
			Ctx:    yakNode.origin.Ctx,
		}, operator)
		err := appendNode(node, unknownNode.origin)
		if err != nil {
			panic(err)
		}
		if name != "" {
			utils.GetLastElement(node.Children).Name = name
		}
		return ConvertToYakNode(utils.GetLastElement(node.Children), operator)
	}
	yakNode.NewEmptyNode = func(datas ...string) *YakNode {
		name := utils.InterfaceToString(utils.GetLastElement(datas))
		unknownNode := ConvertToYakNode(&base.Node{
			Name:   "Empty",
			Origin: "raw",
			Cfg:    base.NewConfig(yakNode.origin.Cfg),
			Ctx:    yakNode.origin.Ctx,
		}, operator)
		err := appendNode(node, unknownNode.origin)
		if err != nil {
			panic(err)
		}
		if name != "" {
			utils.GetLastElement(node.Children).Name = name
		}
		return ConvertToYakNode(utils.GetLastElement(node.Children), operator)
	}
	yakNode.SetMaxLength = func(l uint64, uints ...string) {
		n := getMulti(yakNode.origin, uints...)
		node.Cfg.SetItem(CfgLength, l*uint64(n))
	}
	yakNode.ProcessByType = func(datas ...any) any {
		var typeName, nodeName string
		switch len(datas) {
		case 1:
			typeName = utils.InterfaceToString(datas[0])
			nodeName = typeName
		case 2:
			typeName = utils.InterfaceToString(datas[0])
			nodeName = utils.InterfaceToString(datas[1])
		default:
			panic("invalid args")
		}
		typeNode := getRootNode(typeName)
		yakNode.AppendNode(typeNode)
		target := utils.GetLastElement(yakNode.origin.Children)
		target.Name = nodeName
		return ConvertToYakNode(target, operator).Process()
	}
	yakNode.SetChildren = func(nodes []*YakNode) {
		readLive(yakNode.origin)
		yakNode.origin.Children = nil
		for _, node := range nodes {
			yakNode.origin.Children = append(yakNode.origin.Children, node.origin)
		}
	}
	yakNode.GetChildren = func() []*YakNode {
		res := []*YakNode{}
		for _, node := range yakNode.origin.Children {
			res = append(res, ConvertToYakNode(node, operator))
		}
		return res
	}
	yakNode.GetCfg = func(k string) any {
		return exposeNode(node, node.Cfg.GetItem(k))
	}
	yakNode.Result = func() any {
		res, err := node.Result()
		if err != nil {
			panic(err)
		}
		return res
	}
	yakNode.NewElement = func() *YakNode {
		element, err := ListNodeNewElement(node)
		if err != nil {
			panic(err)
		}
		return ConvertToYakNode(element, operator)
	}
	yakNode.TryProcessByType = func(datas ...string) (result any, response map[string]any) {
		var typeName, nodeName string
		switch len(datas) {
		case 1:
			typeName = utils.InterfaceToString(datas[0])
			nodeName = typeName
		case 2:
			typeName = utils.InterfaceToString(datas[0])
			nodeName = utils.InterfaceToString(datas[1])
		default:
			panic("invalid args")
		}
		typeNode := getRootNode(typeName)
		response = map[string]any{
			"OK":       false,
			"Message":  "",
			"Save":     func() {},
			"Recovery": func() {},
		}
		defer func() {
			if e := recover(); e != nil {
				response["Message"] = fmt.Sprintf("%v", e)
			}
		}()

		//copyNode := node.origin.Copy()
		//copyYakNode := ConvertToYakNode(copyNode, operator)
		yakNode.AppendNode(typeNode)
		copyNode := yakNode.origin.Children[len(yakNode.origin.Children)-1]
		if nodeName != "" {
			copyNode.Name = nodeName
		}
		copyYakNode := ConvertToYakNode(copyNode, operator)
		//err := appendNode(copyNode, yakNode.origin)
		//if err != nil {
		//	response["Message"] = err.Error()
		//	return
		//}
		deferFun, err := operator(copyNode)
		response["Save"] = func() {
			deferFun(false)
		}
		response["GetNode"] = func() any {
			return copyYakNode
		}
		response["Recovery"] = func() {
			deferFun(true)
			nodeChanging(yakNode.origin)
			yakNode.origin.Children = yakNode.origin.Children[:len(yakNode.origin.Children)-1]
		}
		if err != nil {
			response["Message"] = err.Error()
			return nil, response
		}

		result = copyYakNode.Result()
		response["Result"] = result
		response["OK"] = true
		return result, response
	}
	yakNode.Process = func() any {
		//defer func() {
		//	if e := recover(); e != nil {
		//		utils.PrintCurrentGoroutineRuntimeStack()
		//	}
		//}()
		deferFun, err := operator(node)
		if err != nil {
			if deferFun != nil {
				deferFun(true)
			}
			panic(err)
		}
		deferFun(false)
		return yakNode.Result()
	}
	yakNode.ForEachChild = func(f func(child *YakNode)) {
		for _, child := range node.Children {
			f(ConvertToYakNode(child, operator))
		}
	}
	yakNode.GetParent = func() *YakNode {
		if node.Cfg.Has(CfgParent) {
			parent := node.Cfg.GetItem(CfgParent).(*base.Node)
			return ConvertToYakNode(parent, operator)
		}
		return nil
	}
	yakNode.GetSubNode = func(name string) *YakNode {
		for _, child := range node.Children {
			if child.Name == name {
				return ConvertToYakNode(child, operator)
			}
		}
		panic(spew.Sprintf("node %s not found", name))
	}
	yakNode.Name = node.Name
	yakNode.SetCfg = func(k string, v any) {
		cfgChanging(node, k)
		node.Cfg.SetItem(k, v)
	}
	yakNode.NewSubNode = func(datas ...any) *YakNode {
		var typeName, nodeName string
		switch len(datas) {
		case 1:
			typeName = utils.InterfaceToString(datas[0])
			nodeName = typeName
		case 2:
			typeName = utils.InterfaceToString(datas[0])
			nodeName = utils.InterfaceToString(datas[1])
		default:
			panic("invalid args")
		}
		typeNode := getRootNode(typeName)
		err := appendNode(node, typeNode.origin)
		if err != nil {
			panic(err)
		}
		utils.GetLastElement(node.Children).Name = nodeName
		return ConvertToYakNode(utils.GetLastElement(node.Children), operator)
	}
	yakNode.AppendNode = func(d *YakNode) {
		err := appendNode(node, d.origin)
		if err != nil {
			panic(err)
		}
	}
	yakNode.GetRemainingSpace = func() uint64 {
		res, err := getNodeLength(yakNode.origin)
		if err != nil {
			panic(err)
		}
		return res / getMulti(node)
	}
	yakNode.Length = func(uints ...string) uint64 {
		n := getMulti(yakNode.origin, uints...)
		return CalcNodeConsumedLength(yakNode.origin) / uint64(n)
	}
	return yakNode
}

type operatorInvocation struct {
	node     *base.Node
	operator func(*base.Node) (func(bool), error)
	modes    []string
}

// Lookup binds only names actually reached by the bytecode. Native operators
// never construct this library, and a skipped branch creates no closures.
func (invocation *operatorInvocation) Lookup(name string) (any, bool) {
	switch name {
	case "ext":
		return invocation.node.Extensions()
	case "decodeUTF16LE":
		return func(data any) string {
			return decodeUTF16LEValue(data, false)
		}, true
	case "decodeUTF16LEZ":
		return func(data any) string {
			return decodeUTF16LEValue(data, true)
		}, true
	case "parseMemcachedFields":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("memcached-fields: structured generation is unsupported")
			}
			return parseMemcachedFields(invocation.node, invocation.operator, profile)
		}, true
	case "parseCassandraFields":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("cassandra-fields: structured generation is unsupported")
			}
			return parseCassandraFields(invocation.node, invocation.operator, profile)
		}, true
	case "parseTNSFields":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("tns-fields: structured generation is unsupported")
			}
			return parseTNSFields(invocation.node, invocation.operator, profile)
		}, true
	case "parseTDSFields":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("tds-fields: structured generation is unsupported")
			}
			return parseTDSFields(invocation.node, invocation.operator, profile)
		}, true
	case "parseSMB3TransformFields":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("smb3-transform: structured generation is unsupported")
			}
			return parseSMB3TransformFields(invocation.node, invocation.operator)
		}, true
	case "parseSMB2QueryInfoBody":
		return func(response bool, status uint32) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("smb2-query-info: structured generation is unsupported")
			}
			return parseSMB2QueryInfoBody(invocation.node, invocation.operator, response, status)
		}, true
	case "parseSMB2QueryInfoOutput":
		return func(infoType, infoClass uint8) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("smb2-query-output: structured generation is unsupported")
			}
			return parseSMB2QueryInfoOutput(invocation.node, invocation.operator, infoType, infoClass)
		}, true
	case "parseSMB2ErrorBody":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("smb2-error: structured generation is unsupported")
			}
			return parseSMB2ErrorBody(invocation.node, invocation.operator)
		}, true
	case "parseLDAPFields":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("ldap-fields: structured generation is unsupported")
			}
			return parseLDAPFields(invocation.node, invocation.operator, profile)
		}, true
	case "parsePostgreSQLFields":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("postgresql-fields: structured generation is unsupported")
			}
			return parsePostgreSQLFields(invocation.node, invocation.operator, profile)
		}, true
	case "parseMySQLFields":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("mysql-fields: structured generation is unsupported")
			}
			return parseMySQLFields(invocation.node, invocation.operator, profile)
		}, true
	case "parseIMAPSASL":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("imap-sasl: structured generation is unsupported")
			}
			return parseIMAPSASL(invocation.node, invocation.operator, profile)
		}, true
	case "parseIMAPFields":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("imap-fields: structured generation is unsupported")
			}
			return parseIMAPFields(invocation.node, invocation.operator, profile)
		}, true
	case "parsePOP3Fields":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("pop3-fields: structured generation is not supported")
			}
			return parsePOP3Fields(invocation.node, invocation.operator, profile)
		}, true
	case "parseSMTPFields":
		return func(data bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("smtp-fields: structured generation is not supported")
			}
			return parseSMTPFields(invocation.node, invocation.operator, data)
		}, true
	case "parseCIFSTreeConnectAndX":
		return func(response bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("cifs-tree-connect-andx: generation is unsupported")
			}
			return parseCIFSTreeConnectAndX(invocation.node, invocation.operator, response)
		}, true
	case "parseCIFSDelete":
		return func(response bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("cifs-delete: generation is unsupported")
			}
			return parseCIFSDelete(invocation.node, invocation.operator, response)
		}, true
	case "parseCIFSNTCreateAndX":
		return func(response bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("cifs-nt-create-andx: generation is unsupported")
			}
			return parseCIFSNTCreateAndX(invocation.node, invocation.operator, response)
		}, true
	case "parseCIFSWriteAndX":
		return func(response bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("cifs-write-andx: generation is unsupported")
			}
			return parseCIFSWriteAndX(invocation.node, invocation.operator, response)
		}, true
	case "parseCIFSSetInformation2":
		return func(response bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("cifs-set-information2: generation is unsupported")
			}
			return parseCIFSSetInformation2(invocation.node, invocation.operator, response)
		}, true
	case "parseCIFSQueryInformation2":
		return func(response bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("cifs-query-information2: generation is unsupported")
			}
			return parseCIFSQueryInformation2(invocation.node, invocation.operator, response)
		}, true
	case "parseCIFSTransaction2":
		return func(response bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("cifs-transaction2: generation is unsupported")
			}
			return parseCIFSTransaction2(invocation.node, invocation.operator, response)
		}, true
	case "parseCIFSTransaction2Secondary":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("cifs-transaction2-secondary: generation is unsupported")
			}
			return parseCIFSTransaction2Secondary(invocation.node, invocation.operator)
		}, true
	case "parseCIFSSessionSetup":
		return func(response bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("cifs-session-setup: generation is unsupported")
			}
			return parseCIFSSessionSetup(invocation.node, invocation.operator, response)
		}, true
	case "parseKafkaFields":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("kafka-fields: structured generation is not supported")
			}
			return parseKafkaFields(invocation.node, invocation.operator, profile)
		}, true
	case "parseMongoDBFields":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("mongodb-fields: structured generation is not supported")
			}
			return parseMongoDBFields(invocation.node, invocation.operator)
		}, true
	case "parseMQTTFields":
		return func(level int) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("mqtt-fields: structured generation is not supported")
			}
			return parseMQTTFields(invocation.node, invocation.operator, level)
		}, true
	case "parseKerberosFields":
		return func(tcp bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("kerberos-fields: structured generation is not supported")
			}
			return parseKerberosFields(invocation.node, invocation.operator, tcp)
		}, true
	case "parseHTTP2Fields":
		return func(mode string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("http2-fields: structured generation is not supported")
			}
			return parseHTTP2Fields(invocation.node, invocation.operator, mode)
		}, true
	case "validateSSHIdentification":
		return validateSSHIdentification, true
	case "parseSSHPlaintextPacket":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("ssh-plaintext: structured generation is not supported")
			}
			return parseSSHPlaintextPacket(invocation.node, invocation.operator, profile)
		}, true
	case "parseX509CertificateDERPublicKey":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("x509-public-key: structured generation is not supported")
			}
			return parseCertificateFieldTree(invocation.node, invocation.operator, decodeX509CertificateDERPublicKey, "x509-public-key")
		}, true
	case "parseX509CertificateDERExtensions":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("x509-extensions: structured generation is not supported")
			}
			return parseCertificateFieldTree(invocation.node, invocation.operator, decodeX509CertificateDERExtensions, "x509-extensions")
		}, true
	case "parseX509CertificateDER":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("x509-der: structured generation is not supported")
			}
			return parseCertificateFieldTree(invocation.node, invocation.operator, decodeX509CertificateDER, "x509-der")
		}, true
	case "parseTLSChangeCipherSpecRecord":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("tls-ccs: structured generation is not supported")
			}
			return parseTLSChangeCipherSpecRecord(invocation.node, invocation.operator)
		}, true
	case "parseTLS12CertificateAuth":
		return func(messageType uint8) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("tls-certificate-auth: structured generation is not supported")
			}
			return parseTLS12CertificateAuth(invocation.node, invocation.operator, messageType)
		}, true
	case "parseTLS12KeyExchange":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("tls12-key-exchange: structured generation is not supported")
			}
			return parseTLS12KeyExchange(invocation.node, invocation.operator, profile)
		}, true
	case "parseTLS12ControlHandshake":
		return func(messageType uint8) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("tls-control-handshake: structured generation is not supported")
			}
			return parseTLS12ControlHandshake(invocation.node, invocation.operator, messageType)
		}, true
	case "parseTLSEndOfEarlyData":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("tls-end-of-early-data: structured generation is not supported")
			}
			return parseTLSEndOfEarlyData(invocation.node, invocation.operator)
		}, true
	case "parseTLSCertificateHandshake":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("tls-certificate: structured generation is not supported")
			}
			return parseTLSCertificateHandshake(invocation.node, invocation.operator)
		}, true
	case "parseTLSServerHello":
		return func(record bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("tls-server-hello: structured generation is not supported")
			}
			return parseTLSServerHello(invocation.node, record, invocation.operator)
		}, true
	case "parseZlibJSONRecord":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("zlib-json: structured generation is not supported")
			}
			return parseZlibJSONRecord(invocation.node, invocation.operator)
		}, true
	case "parseKCP":
		return func(singleSegment bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("kcp: structured generation is not supported")
			}
			return parseKCP(invocation.node, invocation.operator, singleSegment)
		}, true
	case "parseSMTPReply":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("smtp-reply: structured generation is not supported")
			}
			return parseSMTPReply(invocation.node, invocation.operator)
		}, true
	case "parseGQUIC35":
		return func(fromServer bool, clientHello bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("gquic35: structured generation is not supported")
			}
			return parseGQUIC35(invocation.node, invocation.operator, fromServer, clientHello)
		}, true
	case "parseBrowserMailslotDatagram":
		return func(strict bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("browser-mailslot: structured generation is not supported")
			}
			return parseBrowserMailslotDatagram(invocation.node, strict, invocation.operator)
		}, true
	case "parseHTTP3Stream":
		return func(mode string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("http3: structured generation is not supported")
			}
			return parseHTTP3Stream(invocation.node, mode, invocation.operator)
		}, true
	case "parseT38SDPAdvertisement":
		return func(h248 bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("t38-sdp: structured generation is not supported")
			}
			return parseT38SDPAdvertisement(invocation.node, invocation.operator, h248)
		}, true
	case "parseDoQStream":
		return func(mode string, response bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("doq: structured generation is not supported")
			}
			return parseDoQStream(invocation.node, mode, response, invocation.operator)
		}, true
	case "parseEtcdVersionRecord":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("etcd: structured generation is not supported")
			}
			return parseEtcdVersionRecord(invocation.node, invocation.operator)
		}, true
	case "parseS3SignatureV4Request":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("s3: structured generation is not supported")
			}
			return parseS3SignatureV4Request(invocation.node, invocation.operator)
		}, true
	case "parseKubernetesAPIRequest":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("kubernetes: structured generation is not supported")
			}
			return parseKubernetesAPIRequest(invocation.node, invocation.operator)
		}, true
	case "parseWinRMRecord":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("winrm: structured generation is not supported")
			}
			return parseWinRMRecord(invocation.node, invocation.operator)
		}, true
	case "parseGSSAPIToken":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("gssapi: structured generation is not supported")
			}
			return parseGSSAPIToken(invocation.node, invocation.operator)
		}, true
	case "parseSSDPMessage":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("ssdp: structured generation is not supported")
			}
			return parseSSDPMessage(invocation.node, invocation.operator)
		}, true
	case "parseRDPUDPEnvelope":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("rdpudp: structured generation is not supported")
			}
			return parseRDPUDPEnvelope(invocation.node, invocation.operator, profile)
		}, true
	case "parseObservedSession":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("observed session: generation unavailable")
			}
			return parseObservedSession(invocation.node, invocation.operator, profile)
		}, true
	case "parseNetworkControl":
		return func(profile string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("network-control: generation unavailable")
			}
			return parseNetworkControl(invocation.node, invocation.operator, profile)
		}, true
	case "inspectGSSAPIBase64":
		return inspectGSSAPIBase64, true
	case "inspectACMEJWS":
		return inspectACMEJWS, true
	case "decodeRedfishServiceRootTarget":
		return decodeRedfishServiceRootTarget, true
	case "decodeDockerContainerListTarget":
		return decodeDockerContainerListTarget, true
	case "parseSMB3Negotiate":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("smb3: structured generation is not supported")
			}
			return parseSMB3Negotiate(invocation.node, invocation.operator)
		}, true
	case "parseRMIRecord":
		return func(mode string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("rmi: structured generation is not supported")
			}
			return parseRMIRecord(invocation.node, invocation.operator, mode)
		}, true
	case "parseXTPMessage":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("xtp: structured generation is not supported")
			}
			return parseXTPMessage(invocation.node, invocation.operator)
		}, true
	case "parseH225Message":
		return func(mode string) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("h225: structured generation is not supported")
			}
			return parseH225Message(invocation.node, invocation.operator, mode)
		}, true
	case "parseMegacoMessage":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("megaco: structured generation is not supported")
			}
			return parseMegacoMessage(invocation.node, invocation.operator)
		}, true
	case "parseZigbeeFrame":
		return func(hasFCS bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("zigbee: structured generation is not supported")
			}
			return parseZigbeeFrame(invocation.node, invocation.operator, hasFCS)
		}, true
	case "parseLATMessage":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("lat: structured generation is not supported")
			}
			return parseLATMessage(invocation.node, invocation.operator)
		}, true
	case "parseGIOPMessage":
		return func(exact bool) error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("giop: structured generation is not supported")
			}
			return parseGIOPMessage(invocation.node, invocation.operator, exact)
		}, true
	case "parseSteamDiscovery":
		return func() error {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode {
				return fmt.Errorf("steam discovery: structured generation is not supported")
			}
			return parseSteamDiscovery(invocation.node, invocation.operator)
		}, true
	case "tryParseWSMP":
		return func() (bool, error) {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode || invocation.node.Ctx.GetBool("wsmpLegacy") {
				return false, nil
			}
			return parseWSMP(invocation.node, invocation.operator)
		}, true
	case "tryParseNATTPayloads":
		return func() (bool, error) {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode || invocation.node.Ctx.GetBool("nattPayloadsLegacy") {
				return false, nil
			}
			return parseNATTPayloads(invocation.node, invocation.operator)
		}, true
	case "tryParseNHRPClients":
		return func() (bool, error) {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode || invocation.node.Ctx.GetBool("nhrpClientsLegacy") {
				return false, nil
			}
			return parseNHRPClients(invocation.node, invocation.operator)
		}, true
	case "tryParseDICOMUserInformation":
		return func() (bool, error) {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode || invocation.node.Ctx.GetBool("dicomUserLegacy") {
				return false, nil
			}
			return parseDICOMUserInformation(invocation.node, invocation.operator)
		}, true
	case "tryParseDICOMPDVList":
		return func() (bool, error) {
			if len(invocation.modes) == 0 || invocation.modes[0] != ParserMode || invocation.node.Ctx.GetBool("dicomPDVLegacy") {
				return false, nil
			}
			return parseDICOMPDVList(invocation.node, invocation.operator)
		}, true
	case "this":
		return convertOperatorNode(invocation.node, invocation.operator), true
	case "decodeJSONText":
		return decodeJSONText, true
	case "decodeXMLRPCText":
		return decodeXMLRPCText, true
	case "decodeWSDiscoveryText":
		return decodeWSDiscoveryText, true
	case "decodeXMPPText":
		return decodeXMPPText, true
	case "decodeHTTPServiceURL":
		return decodeHTTPServiceURL, true
	case "decodeC37118Frame":
		return decodeC37118Frame, true
	case "validateDCCPDataChecksums":
		return validateDCCPDataChecksums, true
	case "fcoeCRC32IEEE":
		return crc32.ChecksumIEEE, true
	case "decodePrometheusText":
		return decodePrometheusText, true
	case "decodeEtherSBusDatagram":
		return decodeEtherSBusDatagram, true
	case "decodeIPCompPayload":
		return decodeIPCompPayload, true
	case "unmaskWebSocket":
		return unmaskWebSocketPayload, true
	case "validateWebSocketValue":
		return validateWebSocketValue, true
	case "getNodeResult":
		return func(key string) any {
			targetNode := getNodeByPath(invocation.node, key)
			if targetNode == nil {
				panic("node not found")
			}
			res, err := targetNode.Result()
			if err != nil {
				panic(err)
			}
			return res
		}, true
	case "setCfg":
		return func(key string, value any) {
			targetNode, key := getNodeAttrByPath(invocation.node, key)
			if targetNode == nil {
				panic("node not found")
			}
			cfgChanging(targetNode, key)
			targetNode.Cfg.SetItem(key, value)
		}, true
	case "getCfg":
		return func(key string) any {
			targetNode, key := getNodeAttrByPath(invocation.node, key)
			if targetNode == nil {
				panic("node not found")
			}
			return exposeNode(targetNode, targetNode.Cfg.GetItem(key))
		}, true
	case "deleteCfg":
		return func(key string) {
			targetNode, key := getNodeAttrByPath(invocation.node, key)
			if targetNode == nil {
				panic("node not found")
			}
			cfgChanging(targetNode, key)
			targetNode.Cfg.DeleteItem(key)
		}, true
	case "setCtx":
		return func(key string, value any) {
			invocation.node.Ctx.SetItem(key, value)
		}, true
	case "getCtx":
		return func(key string) any {
			return exposeNode(invocation.node, invocation.node.Ctx.GetItem(key))
		}, true
	case "hasCtx":
		return func(key string) bool {
			return invocation.node.Ctx.Has(key)
		}, true
	case "deleteCtx":
		return func(key string) {
			invocation.node.Ctx.DeleteItem(key)
		}, true
	case "getRootNode":
		return func(key string) any { // 需要处理mapData
			rootMap := invocation.node.Ctx.GetItem(CfgRootMap).(map[string]*base.Node)
			if v, ok := rootMap[key]; ok {
				return convertOperatorNode(v, invocation.operator)
			}
			panic("not found root node " + key)
		}, true
	case "getNode":
		return func(key string) any {
			n := getNodeByPath(invocation.node, key)
			return convertOperatorNode(n, invocation.operator)
		}, true
	case "getCurrentPosition":
		return func() int {
			buf := invocation.node.Ctx.GetItem("buffer").(*bytes.Buffer)
			return len(buf.Bytes())
		}, true
	case "dump":
		return spew.Dump, true
	case "debug":
		return log.Debugf, true
	}
	return nil, false
}

func ExecOperator(node *base.Node, code string, operator func(node *base.Node) (func(bool), error), modes ...string) error {
	if handled, err := execOperatorPlan(node, code, operator, modes); handled {
		return err
	}
	if handled, err := execRegisteredNativeBridge(node, code, operator, modes); handled {
		return err
	}
	return execFreshOperator(node, code, operator, modes)
}

func execFreshOperator(node *base.Node, code string, operator func(node *base.Node) (func(bool), error), modes []string) error {
	exposeExpression(node, code, false)
	invocation := &operatorInvocation{node: node, operator: operator, modes: modes}
	p, err := node.Expression(code)
	if err != nil {
		return err
	}
	_, err = p.RunWithResolver(invocation)
	return err
}
func getMulti(node *base.Node, uints ...string) uint64 {
	var uint string
	if len(uints) > 0 {
		uint = utils.InterfaceToString(utils.GetLastElement(uints))
	}
	if uint == "" {
		value, _ := node.Cfg.LookupItem(CfgUnit)
		uint, _ = value.(string)
	}
	if uint == "" {
		uint = "byte"
	}
	n := 0
	switch uint {
	case "byte":
		n = 8
	case "bit":
		n = 1
	default:
		panic("unknown unit " + uint)
	}
	return uint64(n)
}
func ExecParser(node *base.Node) (res any, err error) {
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("%v", e)
		}
	}()
	code := node.Cfg.GetString("out")
	history := captureExpressionConfigHistory(node)
	node.Cfg.DeleteItem("out")
	defer func() {
		history.restore(node, "out", code)
	}()
	res, err = node.Result()
	if err != nil {
		return nil, err
	}
	engineLib := map[string]interface{}{
		"dump": func(d any) {
			spew.Dump(d)
		},
		"len": func(i interface{}) int {
			return reflect.ValueOf(i).Len()
		},
	}
	return runExpression(node, code, engineLib)
}
func decodeUTF16LEValue(raw any, stripNUL bool) string {
	var b []byte
	switch value := raw.(type) {
	case []byte:
		b = value
	case string:
		b = []byte(value)
	default:
		panic(fmt.Sprintf("decodeUTF16LE: expected raw bytes, got %T", raw))
	}
	if len(b)%2 != 0 {
		panic("decodeUTF16LE: odd UTF-16LE byte length")
	}
	if stripNUL && len(b) >= 2 && b[len(b)-2] == 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-2]
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(units))
}

func ExecOut(node *base.Node) (res *base.NodeValue, err error) {
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("%v", e)
		}
	}()
	code := node.Cfg.GetString("out")
	history := captureExpressionConfigHistory(node)
	node.Cfg.DeleteItem("out")
	defer func() {
		history.restore(node, "out", code)
	}()
	res, err = node.Result()
	if err != nil {
		return nil, err
	}
	if !node.Ctx.GetBool("outProgramLegacy") && !node.Ctx.GetBool("outScalarLegacy") {
		if value, handled := evalWSMPScalarOut(code, res); handled {
			return newNodeValue(node, value), nil
		}
		if kind := steamScalarOutKind(code); kind != "" {
			if raw, ok := res.Value.([]byte); ok {
				value, err := decodeSteamScalar(raw, kind)
				if err != nil {
					return nil, err
				}
				return newNodeValue(node, value), nil
			}
		}
		if value, handled := evalScalarOut(code, res); handled {
			return newNodeValue(node, value), nil
		}
	}
	engineLib := map[string]interface{}{
		"name": node.Name,
		"dump": func(d any) {
			spew.Dump(d)
		},
		"len": func(i interface{}) int {
			return reflect.ValueOf(i).Len()
		},
		"decodeSteamScalar": func(data []byte, kind string) any {
			value, err := decodeSteamScalar(data, kind)
			if err != nil {
				panic(err)
			}
			return value
		},
		"decodeUTF16LE": func(data any) string {
			return decodeUTF16LEValue(data, false)
		},
		"decodeUTF16LEZ": func(data any) string {
			return decodeUTF16LEValue(data, true)
		},
		"data":           res,
		"newStructValue": newStructValueAny,
		"newListValue":   newListNodeValue,
		"newValue":       newValueAny,
		"node":           node,
	}
	exposeExpression(node, code, true)
	returnV, err := runExpression(node, code, engineLib)
	if err != nil {
		return nil, err
	}
	v, ok := returnV.(*base.NodeValue)
	if !ok {
		return newNodeValue(node, returnV), nil
	}
	return v, nil
}
func ExecInput(node *base.Node) (res any, err error) {
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("%v", e)
		}
	}()
	code := node.Cfg.GetString("input")
	history := captureExpressionConfigHistory(node)
	node.Cfg.DeleteItem("input")
	defer func() {
		history.restore(node, "input", code)
	}()
	res, err = node.Result()
	if err != nil {
		return nil, err
	}
	engineLib := map[string]interface{}{
		"dump": spew.Dump,
		"data": res,
	}
	return runExpression(node, code, engineLib)
}

func runExpression(node *base.Node, code string, env map[string]any) (any, error) {
	p, err := node.Expression(code)
	if err != nil {
		return nil, err
	}
	if ext, ok := node.Extensions(); ok {
		env["ext"] = ext
	}
	return p.Run(env)
}
