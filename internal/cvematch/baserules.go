package cvematch

import (
	_ "embed"
	"sync"
)

//go:embed baserules.json
var baseRulesJSON []byte

var (
	basePackOnce sync.Once
	basePack     *Pack
	basePackErr  error
)

// BasePack returns the embedded base rule pack (php2shell/node2shell checks
// plus selected portal rules from website api/honeypots/threat_rules.json and
// tests/fixtures/cve_rule_vectors.json at website commit 10182690).
func BasePack() *Pack {
	basePackOnce.Do(func() {
		basePack, basePackErr = ParsePack(baseRulesJSON)
		if basePackErr != nil {
			basePack = &Pack{PackVersion: 1, Rules: nil}
		}
	})
	return basePack
}

// BaseRulesJSON returns the raw embedded base rules (for tests/size checks).
func BaseRulesJSON() []byte { return baseRulesJSON }

// BasePackErr is non-nil if the embedded JSON failed to parse (should not happen).
func BasePackErr() error {
	_ = BasePack()
	return basePackErr
}
