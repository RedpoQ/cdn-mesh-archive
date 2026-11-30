package cfnet

import (
	"net"
	"sync"
)

var cidrs = []string{
	"104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "173.245.48.0/20",
	"103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
	"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
	"198.41.128.0/17", "162.158.0.0/15",
}

var (
	once sync.Once
	nets []*net.IPNet
)

func IsCloudflare(ip net.IP) bool {
	once.Do(func() {
		for _, cidr := range cidrs {
			_, network, _ := net.ParseCIDR(cidr)
			nets = append(nets, network)
		}
	})
	if ip == nil || ip.To4() == nil {
		return false
	}
	for _, network := range nets {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}
