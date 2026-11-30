//go:build !linux

package routeragent

func diskFree(path string) (uint64, error) {
	return 0, nil
}
