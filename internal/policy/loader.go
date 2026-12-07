package policy

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// LoadFile reads, parses, and validates a celguard YAML policy file.
func LoadFile(path string) (*PolicyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading policy file %q: %w", path, err)
	}
	return Parse(data)
}

// Parse unmarshals and validates YAML bytes into a PolicyFile.
func Parse(data []byte) (*PolicyFile, error) {
	var pf PolicyFile
	if err := yaml.Unmarshal(data, &pf); err != nil {
		return nil, fmt.Errorf("parsing policy YAML: %w", err)
	}
	if err := pf.Validate(); err != nil {
		return nil, err
	}
	return &pf, nil
}

// WatchFile polls a policy file for mtime/size changes and invokes onReload
// whenever a valid updated policy is detected. Stops when stopCh is closed.
func WatchFile(path string, interval time.Duration, onReload func(*PolicyFile), onErr func(error), stopCh <-chan struct{}) {
	info, err := os.Stat(path)
	var lastMod time.Time
	var lastSize int64
	if err == nil {
		lastMod = info.ModTime()
		lastSize = info.Size()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			cur, err := os.Stat(path)
			if err != nil {
				continue
			}
			if cur.ModTime().Equal(lastMod) && cur.Size() == lastSize {
				continue
			}
			pf, err := LoadFile(path)
			if err != nil {
				if onErr != nil {
					onErr(err)
				}
				continue
			}
			lastMod = cur.ModTime()
			lastSize = cur.Size()
			if onReload != nil {
				onReload(pf)
			}
		}
	}
}
