package pcaputil

import "fmt"

const modbusMEIDeviceID = 0x0e

// Basic and regular device identification objects (Modbus Application
// Protocol v1.1b3, 6.21). Extended objects 0x80-0xFF only appear in Objects.
var modbusDeviceIDNames = [...]string{"Vendor Name", "Product Code", "Major Minor Revision", "Vendor URL", "Product Name", "Model Name", "User Application Name"}

// modbusDeviceID validates FC 43 / MEI 14 Read Device Identification and, when
// out is not nil, projects it. The body follows the function code.
func modbusDeviceID(out map[string]any, body []byte, response bool) error {
	if len(body) < 3 || body[0] != modbusMEIDeviceID || body[1] < 1 || body[1] > 4 {
		return fmt.Errorf("modbus: unsupported MEI type or read device ID code")
	}
	if !response {
		if len(body) != 3 {
			return fmt.Errorf("modbus: read device identification request length")
		}
		if out != nil {
			out["MEI Type"], out["Read Device ID Code"], out["Object ID"] = int(body[0]), int(body[1]), int(body[2])
		}
		return nil
	}
	if len(body) < 6 || body[3] != 0 && body[3] != 0xff {
		return fmt.Errorf("modbus: read device identification response header")
	}
	count, objects := int(body[5]), body[6:]
	var list []map[string]any
	if out != nil {
		list = make([]map[string]any, 0, count)
	}
	for i := 0; i < count; i++ {
		if len(objects) < 2 || int(objects[1]) > len(objects)-2 {
			return fmt.Errorf("modbus: device identification object length")
		}
		id, value := objects[0], string(objects[2:2+int(objects[1])])
		objects = objects[2+int(objects[1]):]
		if out == nil {
			continue
		}
		list = append(list, map[string]any{"Object ID": int(id), "Value": value})
		if int(id) < len(modbusDeviceIDNames) {
			out[modbusDeviceIDNames[id]] = value
		}
	}
	if len(objects) != 0 {
		return fmt.Errorf("modbus: device identification trailing bytes")
	}
	if out != nil {
		out["MEI Type"], out["Read Device ID Code"], out["Conformity Level"] = int(body[0]), int(body[1]), int(body[2])
		out["More Follows"], out["Next Object ID"], out["Number of Objects"], out["Objects"] = body[3] == 0xff, int(body[4]), count, list
	}
	return nil
}
