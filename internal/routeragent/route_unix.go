//go:build linux

package routeragent

import (
	"bufio"
	"net"
	"os"
	"strconv"
	"strings"
)

func defaultRoute() (string, string, error) {
	file, err := os.Open("/proc/net/route")
	if err != nil {
		return "", "", err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	bestMetric := int(^uint(0) >> 1)
	iface, gateway := "", ""
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		metric, _ := strconv.Atoi(fields[6])
		if iface == "" || metric < bestMetric {
			iface, gateway, bestMetric = fields[0], fields[2], metric
		}
	}
	if err := scanner.Err(); err != nil {
		return "", "", err
	}
	if iface == "" {
		return "", "", os.ErrNotExist
	}
	if value, err := strconv.ParseUint(gateway, 16, 32); err == nil {
		b := []byte{byte(value), byte(value >> 8), byte(value >> 16), byte(value >> 24)}
		gateway = net.IP(b).String()
	}
	return iface, gateway, nil
}
