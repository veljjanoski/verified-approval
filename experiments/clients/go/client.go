// Runs go-tuf, unchanged, on every case. Started by ../../tuf_clients.py.
// arguments: base URL, folder with the cases
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

func update(url, root string) (string, error) {
	trusted, err := os.ReadFile(root)
	if err != nil {
		panic(err)
	}
	work, err := os.MkdirTemp(filepath.Dir(filepath.Dir(filepath.Dir(root))), "go-")
	if err != nil {
		panic(err)
	}
	cfg, err := config.New(url, trusted)
	if err != nil {
		return "", err
	}
	cfg.LocalMetadataDir, cfg.LocalTargetsDir = work, work
	cfg.RemoteTargetsURL = url
	cfg.PrefixTargetsWithHash = false
	up, err := updater.New(cfg)
	if err != nil {
		return "", err
	}
	if err = up.Refresh(); err != nil {
		return "", err
	}
	info, err := up.GetTargetInfo("app")
	if err != nil {
		return "", err
	}
	_, data, err := up.DownloadTarget(info, "", "")
	if err != nil {
		return "", err
	}
	if string(data) != "the real app" {
		return "WRONG FILE", nil
	}
	return "installed", nil
}

func main() {
	url, cases := os.Args[1], os.Args[2]
	version := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			if strings.HasSuffix(d.Path, "/go-tuf/v2") {
				version = d.Version
			}
		}
	}
	fmt.Printf("go-tuf %s, %s\n", version, runtime.Version())
	entries, err := os.ReadDir(cases)
	if err != nil {
		panic(err)
	}
	for _, e := range entries {
		result, err := update(url+"/"+e.Name(), filepath.Join(cases, e.Name(), "1.root.json"))
		if err != nil {
			result = fmt.Sprintf("refused (%T: %v)", err, err)
		}
		fmt.Printf("%s\t%s\n", e.Name(), strings.Join(strings.Fields(result), " "))
	}
}
