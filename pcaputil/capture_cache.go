package pcaputil

import (
	"context"
	"github.com/gopacket/gopacket"
	"github.com/yaklang/shark/internal/omap"
	"sync"
)

type pcapPacketHandler func(ctx context.Context, packet gopacket.Packet) error

type pcapPacketHandlerContext struct {
	ctx     context.Context
	handler pcapPacketHandler
}

type daemonCache struct {
	handler            PcapHandleOperation
	registeredHandlers *omap.OrderedMap[string, *pcapPacketHandlerContext]
	startOnce          *sync.Once
	ctx                context.Context // lifetime of the cached handle
	cancel             context.CancelFunc
}

// packets reads source until the cached handle is closed. A read error other
// than EOF does not end a packet source, so its reader needs the context.
func (d *daemonCache) packets(source *gopacket.PacketSource) <-chan gopacket.Packet {
	return source.PacketsCtx(d.ctx)
}

func (d *daemonCache) close() {
	d.cancel()
	d.handler.close()
}
