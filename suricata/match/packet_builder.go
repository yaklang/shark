package match

import (
	"fmt"
	"net"

	"github.com/yaklang/shark/suricata/internal/pcapxcompat"
)

func buildTCPPacketBytes(src, dst string, srcPort, dstPort int, payload []byte) ([]byte, error) {
	if net.ParseIP(src) == nil || net.ParseIP(dst) == nil {
		return nil, fmt.Errorf("invalid packet endpoints %q -> %q", src, dst)
	}
	return pcapxcompat.PacketBuilder(
		pcapxcompat.WithEthernet_NextLayerType("ip"),
		pcapxcompat.WithEthernet_SrcMac("00:00:00:00:00:00"),
		pcapxcompat.WithEthernet_DstMac("00:00:00:00:00:00"),
		pcapxcompat.WithIPv4_SrcIP(src),
		pcapxcompat.WithIPv4_DstIP(dst),
		pcapxcompat.WithTCP_SrcPort(srcPort),
		pcapxcompat.WithTCP_DstPort(dstPort),
		pcapxcompat.WithPayload(payload),
	)
}
