package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type module struct {
	Path    string
	Version string
	Dir     string
}

func writeNotices(output string) error {
	version, err := exec.Command("go", "version").Output()
	if err != nil || len(strings.Fields(string(version))) < 3 || strings.Fields(string(version))[2] != "go1.27.5" {
		return errors.New("unexpected Go version")
	}
	modules := map[string]module{}
	for _, target := range [][2]string{{"darwin", "arm64"}, {"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"}, {"windows", "arm64"}} {
		cmd := exec.Command("go", "list", "-deps", "-json", "./cmd/douve")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+target[0], "GOARCH="+target[1], "GOWORK=off")
		data, err := cmd.Output()
		if err != nil {
			return err
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		for {
			var pkg struct{ Module *module }
			if err := decoder.Decode(&pkg); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return err
			}
			if pkg.Module != nil && pkg.Module.Version != "" {
				modules[pkg.Module.Path+"@"+pkg.Module.Version] = *pkg.Module
			}
		}
	}
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return err
	}
	for _, name := range []string{"LICENSE", "PATENTS"} {
		if err := copyNotice(filepath.Join(strings.TrimSpace(string(goroot)), name), filepath.Join(output, "go1.27.5", name)); err != nil {
			return err
		}
	}
	keys := make([]string, 0, len(modules))
	for key := range modules {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		mod := modules[key]
		entries, err := os.ReadDir(mod.Dir)
		if err != nil {
			return err
		}
		foundLicense := false
		for _, entry := range entries {
			name := strings.ToLower(entry.Name())
			license := strings.HasPrefix(name, "license") || strings.HasPrefix(name, "copying")
			if !entry.Type().IsRegular() || !(license || strings.HasPrefix(name, "notice")) {
				continue
			}
			foundLicense = foundLicense || license
			if err := copyNotice(filepath.Join(mod.Dir, entry.Name()), filepath.Join(output, key, entry.Name())); err != nil {
				return err
			}
		}
		if !foundLicense {
			return errors.New("dependency license missing")
		}
	}
	return nil
}

func copyNotice(source, destination string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return err
	}
	return os.WriteFile(destination, data, 0o644)
}
