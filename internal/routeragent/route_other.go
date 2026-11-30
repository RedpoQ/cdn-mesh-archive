//go:build !linux

package routeragent

import "errors"

func defaultRoute() (string, string, error) {
	return "", "", errors.New("default route detection is unsupported on this platform")
}
