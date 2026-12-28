package pcaputil

import (
	"encoding/binary"
	"math"
	"unicode/utf8"

	"github.com/yaklang/shark/internal/codec"
)

const (
	bacnetObjectDevice     = 8
	bacnetVendorIdentifier = 120
)

// Device object properties that identify the product (ASHRAE 135 clause 12.11).
// Vendor Identifier is an Unsigned16, every other one a CharacterString.
var bacnetDeviceProperties = map[uint32]string{
	12:  "Application Software Version",
	28:  "Description",
	44:  "Firmware Revision",
	58:  "Location",
	70:  "Model Name",
	77:  "Object Name",
	121: "Vendor Name",

	bacnetVendorIdentifier: "Vendor Identifier",
}

var bacnetSegmentation = [...]string{"segmented-both", "segmented-transmit", "segmented-receive", "no-segmentation"}

// projectBACnetDevice adds device identity from an unsegmented I-Am or a
// ReadProperty ComplexACK of a Device object property. Anything else, or a
// body it cannot read completely, adds nothing.
func projectBACnetDevice(out map[string]any, envelope bacnetIPEnvelope, apdu []byte) {
	switch {
	case envelope.apduType == 1 && envelope.service == 0:
		bacnetIAm(out, apdu[2:])
	case envelope.apduType == 3 && envelope.service == 12 && apdu[0]&0x08 == 0:
		bacnetDeviceProperty(out, apdu[3:])
	}
}

func bacnetIAm(out map[string]any, body []byte) {
	var values [4]map[string]any
	for i, typ := range []string{"ObjectIdentifier", "Unsigned", "Enumerated", "Unsigned"} {
		v, n, err := bacnetApplicationValue(body)
		if err != nil || v["Type"] != typ {
			return
		}
		values[i], body = v, body[n:]
	}
	if len(body) != 0 || values[0]["Object Type"] != uint32(bacnetObjectDevice) {
		return
	}
	// Neither an APDU in one datagram nor an Unsigned16 vendor exceeds 65535.
	maxAPDU, vendor := values[1]["Value"].(uint64), values[3]["Value"].(uint64)
	if maxAPDU > math.MaxUint16 || vendor > math.MaxUint16 {
		return
	}
	out["Device Instance"] = values[0]["Object Instance"]
	out["Max APDU Length Accepted"] = uint32(maxAPDU)
	if segmentation := values[2]["Value"].(uint32); segmentation < uint32(len(bacnetSegmentation)) {
		out["Segmentation Supported"] = bacnetSegmentation[segmentation]
	}
	out["Vendor ID"] = uint32(vendor)
}

// Context 0 object identifier, context 1 property, no array index, then one
// application value between opening tag 3 and closing tag 3.
func bacnetDeviceProperty(out map[string]any, body []byte) {
	if len(body) < 7 || body[0] != 0x0c || body[5]&0xf8 != 0x18 {
		return
	}
	object := binary.BigEndian.Uint32(body[1:5])
	n := int(body[5] & 7)
	if object>>22 != bacnetObjectDevice || n < 1 || n > 4 || len(body) < 6+n+2 {
		return
	}
	var property uint32
	for _, b := range body[6 : 6+n] {
		property = property<<8 | uint32(b)
	}
	key := bacnetDeviceProperties[property]
	body = body[6+n:]
	if key == "" || body[0] != 0x3e {
		return
	}
	v, n, err := bacnetApplicationValue(body[1:])
	if err != nil || len(body) != n+2 || body[n+1] != 0x3f {
		return
	}
	if property == bacnetVendorIdentifier {
		vendor, ok := v["Value"].(uint64)
		if !ok || vendor > math.MaxUint16 {
			return
		}
		out[key] = uint32(vendor)
	} else {
		if v["Type"] != "CharacterString" {
			return
		}
		text, ok := bacnetText(v["Encoding"].(uint8), v["Value"].([]byte))
		if !ok {
			return
		}
		out[key] = text
	}
	out["Object Type"], out["Object Instance"], out["Property Identifier"] = uint32(bacnetObjectDevice), object&0x3fffff, property
}

// bacnetText decodes the character sets an operator can read: UTF-8 (0),
// UCS-4 (3), UCS-2 (4) and ISO 8859-1 (5). DBCS and JIS need code pages.
// Text that is not valid in its declared character set is refused.
func bacnetText(charset uint8, b []byte) (string, bool) {
	switch charset {
	case 0:
		return string(b), utf8.Valid(b)
	case 3:
		if len(b)%4 != 0 {
			return "", false
		}
		r := make([]rune, len(b)/4)
		for i := range r {
			r[i] = rune(binary.BigEndian.Uint32(b[4*i:]))
			if !utf8.ValidRune(r[i]) {
				return "", false
			}
		}
		return string(r), true
	case 4:
		text, err := codec.DecodeUTF16(binary.BigEndian, b)
		return text, err == nil
	case 5:
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		return string(r), true
	}
	return "", false
}
