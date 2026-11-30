package cfst

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const Version = "v2.3.5"

type asset struct {
	Name   string
	SHA256 string
}

var assets = map[string]asset{
	"386":      {"cfst_linux_386.tar.gz", "e0706d0301deed9dad8c9c8c116e1b8e21f09abc0d5ec859c3308d1880574802"},
	"amd64":    {"cfst_linux_amd64.tar.gz", "c4c8fc76b4e1bf2bdb5ced8b765956d82dda7bc4eb59df5c04053f0f7db98d90"},
	"arm64":    {"cfst_linux_arm64.tar.gz", "0ac992fcf24d4684caed33620deb9b83ce82f32d2418dc1f90be490ce5900300"},
	"armv5":    {"cfst_linux_armv5.tar.gz", "ffe209c1cf654e8e08fc7135cc6135195215d55ebe6b8c34c2afa7a33c58d145"},
	"armv6":    {"cfst_linux_armv6.tar.gz", "a176a78b7883c92fe04b29e1682af2ce76ef0ca57a5b0abfc85c423df27ff836"},
	"armv7":    {"cfst_linux_armv7.tar.gz", "73386234fe07a766071709859168e19b37f6878345317ccaa992efe35f4ef5f0"},
	"mips":     {"cfst_linux_mips.tar.gz", "fe8f21157bc5862a2cdc417253984cd97e2ed6f52d6c0314c37c0e191d72f7fd"},
	"mipsle":   {"cfst_linux_mipsle.tar.gz", "405ac8f8d0ae018163f9acf6e1b7185b20b8539adf4f9302474e3336a29785ee"},
	"mips64":   {"cfst_linux_mips64.tar.gz", "01441efc723bd06506943384ca962ada504498cacaa17d773b04623c6ad1d09d"},
	"mips64le": {"cfst_linux_mips64le.tar.gz", "8df76aa0639fc23f3004b9ae0fb28fc7db0f9b93b6349bda6deeab83b90af9bf"},
}

func AssetNameFor(goos, goarch, goarm string) (string, error) {
	if goos != "linux" {
		return "", errors.New("CFST installer supports Linux only")
	}
	key := goarch
	if key == "arm" {
		switch goarm {
		case "5":
			key = "armv5"
		case "6":
			key = "armv6"
		default:
			key = "armv7"
		}
	}
	item, ok := assets[key]
	if !ok {
		return "", fmt.Errorf("unsupported architecture: %s", key)
	}
	return item.Name, nil
}

func Install(ctx context.Context, target, archOverride string) error {
	if runtime.GOOS != "linux" {
		return errors.New("CFST installer supports Linux only")
	}
	goarch := runtime.GOARCH
	if archOverride != "" {
		goarch = archOverride
	}
	name, err := AssetNameFor(runtime.GOOS, goarch, "")
	if err != nil {
		return err
	}
	item := assets[strings.TrimSuffix(strings.TrimPrefix(name, "cfst_linux_"), ".tar.gz")]
	url := "https://github.com/XIU2/CloudflareSpeedTest/releases/download/" + Version + "/" + name
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed: %s", resp.Status)
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".cfst-download-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if size >= 32*1024*1024 || hex.EncodeToString(hash.Sum(nil)) != item.SHA256 {
		return errors.New("CFST SHA256 mismatch")
	}
	binary, err := extractCFST(tmpName)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(target), ".cfst-install-")
	if err != nil {
		return err
	}
	outName := out.Name()
	defer os.Remove(outName)
	if _, err := out.Write(binary); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Chmod(outName, 0o755); err != nil {
		return err
	}
	return os.Rename(outName, target)
}

func extractCFST(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == "cfst" {
			return io.ReadAll(io.LimitReader(tr, 16*1024*1024))
		}
	}
	return nil, errors.New("cfst binary not found in archive")
}
