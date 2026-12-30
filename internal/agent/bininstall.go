package agent

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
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

type ghRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// ensureBinaryInstalled downloads and installs official open-source Linux binaries
// for FRP (fatedier/frp -> frps, frpc) or Paqet (hanselime/paqet -> paqet) strictly
// into /usr/local/bin when missing. Zero shell exec, pure Go tar+gzip extraction.
func ensureBinaryInstalled(ctx context.Context, kind string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("%s auto-install supported on linux only", kind)
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges required to install %s into /usr/local/bin", kind)
	}
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("unsupported architecture for %s: %s", kind, arch)
	}

	var repo string
	var wanted map[string]bool
	var matchSubstr string
	switch kind {
	case "frp":
		if _, e1 := os.Stat("/usr/local/bin/frps"); e1 == nil {
			if _, e2 := os.Stat("/usr/local/bin/frpc"); e2 == nil {
				return nil
			}
		}
		repo = "fatedier/frp"
		wanted = map[string]bool{"frps": true, "frpc": true}
		matchSubstr = "_linux_" + arch + ".tar.gz"
	case "paqet":
		if _, err := os.Stat("/usr/local/bin/paqet"); err == nil {
			return nil
		}
		repo = "hanselime/paqet"
		wanted = map[string]bool{"paqet": true}
		matchSubstr = "linux-" + arch
	default:
		return fmt.Errorf("no official auto-installer for %s", kind)
	}

	dlCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 90 * time.Second}

	apiURL := "https://api.github.com/repos/" + repo + "/releases/latest"
	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, apiURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "rahban-agent/2.2")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch %s release metadata: %w", kind, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("github API returned HTTP %d for %s", resp.StatusCode, repo)
	}
	var rel ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel); err != nil {
		return fmt.Errorf("decode %s release metadata: %w", kind, err)
	}

	assetURL := ""
	for _, a := range rel.Assets {
		nameL := strings.ToLower(a.Name)
		if strings.Contains(nameL, strings.ToLower(matchSubstr)) && strings.HasSuffix(nameL, ".tar.gz") {
			assetURL = a.BrowserDownloadURL
			break
		}
	}
	if assetURL == "" {
		return fmt.Errorf("no matching linux/%s .tar.gz asset found in %s %s", arch, repo, rel.TagName)
	}
	if !strings.HasPrefix(assetURL, "https://github.com/") && !strings.HasPrefix(assetURL, "https://objects.githubusercontent.com/") {
		return errors.New("rejected unexpected download host")
	}

	dReq, err := http.NewRequestWithContext(dlCtx, http.MethodGet, assetURL, nil)
	if err != nil {
		return err
	}
	dReq.Header.Set("User-Agent", "rahban-agent/2.2")
	dResp, err := client.Do(dReq)
	if err != nil {
		return fmt.Errorf("download %s archive: %w", kind, err)
	}
	defer dResp.Body.Close()
	if dResp.StatusCode >= 300 {
		return fmt.Errorf("download %s failed: HTTP %d", kind, dResp.StatusCode)
	}

	gzr, err := gzip.NewReader(io.LimitReader(dResp.Body, 128<<20))
	if err != nil {
		return fmt.Errorf("invalid gzip archive for %s: %w", kind, err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	installed := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar archive for %s: %w", kind, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(hdr.Name)
		if !wanted[base] {
			continue
		}
		dst := filepath.Join("/usr/local/bin", base)
		tmp := dst + ".rahban-tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(f, io.LimitReader(tr, 96<<20))
		closeErr := f.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(tmp)
			if copyErr != nil {
				return copyErr
			}
			return closeErr
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		installed++
	}
	if installed == 0 {
		return fmt.Errorf("expected binary not found inside %s archive (%s)", kind, rel.TagName)
	}
	return nil
}
