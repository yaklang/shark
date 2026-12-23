package pcaputil

import (
	"encoding/binary"
	"unicode/utf16"
)

const bacnetObjectDevice = 8

// Device object properties that identify the product (ASHRAE 135 clause 12.11).
var bacnetDeviceProperties = map[uint32]string{
	12:  "Application Software Version",
	28:  "Description",
	44:  "Firmware Revision",
	58:  "Location",
	70:  "Model Name",
	77:  "Object Name",
	120: "Vendor Identifier",
	121: "Vendor Name",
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
	out["Device Instance"] = values[0]["Object Instance"]
	out["Max APDU Length Accepted"] = uint32(values[1]["Value"].(uint64))
	if segmentation := values[2]["Value"].(uint32); segmentation < uint32(len(bacnetSegmentation)) {
		out["Segmentation Supported"] = bacnetSegmentation[segmentation]
	}
	out["Vendor ID"] = uint32(values[3]["Value"].(uint64))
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
	switch v["Type"] {
	case "CharacterString":
		text, ok := bacnetText(v["Encoding"].(uint8), v["Value"].([]byte))
		if !ok {
			return
		}
		out[key] = text
	case "Unsigned":
		out[key] = uint32(v["Value"].(uint64))
	default:
		return
	}
	out["Object Type"], out["Object Instance"], out["Property Identifier"] = uint32(bacnetObjectDevice), object&0x3fffff, property
}

// bacnetText decodes the character sets an operator can read: UTF-8 (0),
// UCS-4 (3), UCS-2 (4) and ISO 8859-1 (5). DBCS and JIS need code pages.
func bacnetText(charset uint8, b []byte) (string, bool) {
	switch charset {
	case 0:
		return string(b), true
	case 3:
		if len(b)%4 != 0 {
			return "", false
		}
		r := make([]rune, len(b)/4)
		for i := range r {
			r[i] = rune(binary.BigEndian.Uint32(b[4*i:]))
		}
		return string(r), true
	case 4:
		if len(b)%2 != 0 {
			return "", false
		}
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = binary.BigEndian.Uint16(b[2*i:])
		}
		return string(utf16.Decode(u)), true
	case 5:
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		return string(r), true
	}
	return "", false
}
