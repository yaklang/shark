package netutil

import (
	"fmt"
	"github.com/yaklang/shark/internal/routewrapper"
	"net"
)

func FindInterfaceByIP(addr string) (net.Interface, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return net.Interface{}, err
	}
	for _, iface := range interfaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ip, _, _ := net.ParseCIDR(a.String())
			if ip != nil && ip.Equal(net.ParseIP(addr)) {
				return iface, nil
			}
		}
	}
	return net.Interface{}, fmt.Errorf("no interface for %s", addr)
}
func DefaultInterface() (*net.Interface, error) {
	router, err := routewrapper.NewRouteWrapper()
	if err != nil {
		return nil, err
	}
	routes, err := router.DefaultRoutes()
	if err != nil {
		return nil, err
	}
	for _, r := range routes {
		if r.Interface != nil {
			return r.Interface, nil
		}
	}
	return nil, fmt.Errorf("no default interface")
}
