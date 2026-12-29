package cvematch

import (
	_ "embed"
	"strconv"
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

// BaseRulesVersion is the rules_version string for the embedded base pack.
// It is strconv.Itoa of baserules.json pack_version (same field the portal
// stores as rules_version via (string)($pack['pack_version'] ?? ”)).
// Single source: BasePack().PackVersion — no second hard-coded literal.
func BaseRulesVersion() string {
	return strconv.Itoa(BasePack().PackVersion)
}

// BaseRulesJSON returns the raw embedded base rules (for tests/size checks).
func BaseRulesJSON() []byte { return baseRulesJSON }

// BasePackErr is non-nil if the embedded JSON failed to parse (should not happen).
func BasePackErr() error {
	_ = BasePack()
	return basePackErr
}
