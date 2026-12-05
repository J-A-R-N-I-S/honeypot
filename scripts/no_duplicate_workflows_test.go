package scripts

import (
	"os"
	"path/filepath"
	"testing"
)

// .github/workflows/ is the single source of truth for GitHub Actions
// workflows. Keep duplicate copies or snippets out of deploy/ci/.
func TestNoDuplicateCIWorkflows(t *testing.T) {
	dir := filepath.Join("..", "deploy", "ci")
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	for _, e := range entries {
		t.Errorf("unexpected duplicate CI file deploy/ci/%s: keep workflows only in .github/workflows/", e.Name())
	}
	if len(entries) == 0 {
		t.Errorf("empty deploy/ci directory should be removed; keep workflows only in .github/workflows/")
	}
}
