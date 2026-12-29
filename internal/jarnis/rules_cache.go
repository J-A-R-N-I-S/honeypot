package jarnis

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/j-a-r-n-i-s/honeypot/internal/cvematch"
)

// DefaultRulesCachePath is the signed rule pack cache on the state volume
// (same directory as config.json).
const DefaultRulesCachePath = "/var/lib/jarnis-honeypot/rules.cache"

// maxRulesCacheFileBytes: pack + JSON envelope; pack itself ≤ MaxPackBytes.
const maxRulesCacheFileBytes = cvematch.MaxPackBytes + 8<<10

// RulesCacheFile is the on-disk envelope (bytes + signature + key_id + version + etag).
type RulesCacheFile struct {
	Version   string    `json:"version"`
	KeyID     string    `json:"key_id"`
	Signature string    `json:"signature"`
	ETag      string    `json:"etag"`
	Content   []byte    `json:"content"`
	FetchedAt time.Time `json:"fetched_at"`
}

// RulesCachePathBeside returns rules.cache next to a config cache path.
// Empty config path → DefaultRulesCachePath; "off" handled by caller.
func RulesCachePathBeside(configCachePath string) string {
	if configCachePath == "" {
		return DefaultRulesCachePath
	}
	return filepath.Join(filepath.Dir(configCachePath), "rules.cache")
}

// SaveRulesCache writes the envelope atomically (temp, fsync, rename).
func SaveRulesCache(path string, f *RulesCacheFile) error {
	if f == nil || len(f.Content) == 0 {
		return fmt.Errorf("refusing to cache empty rules")
	}
	if len(f.Content) > cvematch.MaxPackBytes {
		return fmt.Errorf("rules cache content larger than %d bytes", cvematch.MaxPackBytes)
	}
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

// LoadRulesCache reads a cache written by SaveRulesCache. It does not verify
// the signature — callers must re-run full Verify before activating.
func LoadRulesCache(path string) (*RulesCacheFile, error) {
	file, fi, err := openCacheFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if fi.Mode().Perm()&0o077 != 0 {
		Logf("rules cache %s has mode %04o — tightening to 0600", path, fi.Mode().Perm())
		_ = file.Chmod(0o600)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxRulesCacheFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRulesCacheFileBytes {
		return nil, fmt.Errorf("rules cache %s larger than %d bytes", path, maxRulesCacheFileBytes)
	}
	var f RulesCacheFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("rules cache %s: %w", path, err)
	}
	if len(f.Content) == 0 || f.Version == "" || f.KeyID == "" || f.Signature == "" {
		return nil, fmt.Errorf("rules cache %s: incomplete envelope", path)
	}
	if len(f.Content) > cvematch.MaxPackBytes {
		return nil, fmt.Errorf("rules cache %s: content oversize", path)
	}
	return &f, nil
}

// RemoveRulesCache deletes a bad cache file (best effort).
func RemoveRulesCache(path string) {
	if path == "" {
		return
	}
	_ = os.Remove(path)
}
