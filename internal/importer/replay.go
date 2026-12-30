package importer

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/oktaaa17/sshm/internal/config"
)

const (
	replayFileName   = "imported_bundles.json"
	maxReplayEntries = 500
)

type replayState struct {
	Bundles map[string]string `json:"bundles"`
}

// ReplayTracker records recently imported SSHM2 bundle IDs to detect and reject replay attacks.
type ReplayTracker struct {
	mu      sync.Mutex
	path    string
	bundles map[string]string
}

// LoadReplayTracker opens or initializes imported_bundles.json in configDir.
func LoadReplayTracker(configDir string) (*ReplayTracker, error) {
	rt := &ReplayTracker{
		path:    filepath.Join(configDir, replayFileName),
		bundles: map[string]string{},
	}
	raw, err := os.ReadFile(filepath.Clean(rt.path)) // #nosec G304 -- config-dir replay state file
	if errors.Is(err, os.ErrNotExist) {
		return rt, nil
	}
	if err != nil {
		return nil, err
	}
	var st replayState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if st.Bundles != nil {
		rt.bundles = st.Bundles
	}
	return rt, nil
}

// Seen reports whether bundleID was already imported and when.
func (rt *ReplayTracker) Seen(bundleID string) (time.Time, bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	ts, ok := rt.bundles[bundleID]
	if !ok {
		return time.Time{}, false
	}
	t, _ := time.Parse(time.RFC3339, ts)
	return t, true
}

// Record persists bundleID as imported, evicting oldest entries past maxReplayEntries.
func (rt *ReplayTracker) Record(bundleID string, at time.Time) error {
	if bundleID == "" {
		return nil
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()

	rt.bundles[bundleID] = at.UTC().Format(time.RFC3339)
	if len(rt.bundles) > maxReplayEntries {
		type item struct {
			id string
			ts string
		}
		items := make([]item, 0, len(rt.bundles))
		for k, v := range rt.bundles {
			items = append(items, item{id: k, ts: v})
		}
		sort.Slice(items, func(i, j int) bool {
			return items[i].ts < items[j].ts
		})
		drop := len(items) - maxReplayEntries
		for i := 0; i < drop; i++ {
			delete(rt.bundles, items[i].id)
		}
	}

	raw, err := json.MarshalIndent(replayState{Bundles: rt.bundles}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(rt.path), 0o700); err != nil {
		return err
	}
	if err := config.WriteFileAtomic(rt.path, raw, 0o600); err != nil {
		return err
	}
	_ = config.RestrictPathToCurrentUser(rt.path)
	return nil
}
