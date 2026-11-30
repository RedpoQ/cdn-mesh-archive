// Package build carries the values stamped in at link time.
package build

// Version is replaced by -ldflags at release time, so the binary and the
// status endpoint cannot disagree about which build is running.
var Version = "dev"
