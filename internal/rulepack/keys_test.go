package rulepack

import (
	"testing"
)

func TestEmbeddedKeyIDs(t *testing.T) {
	keys, err := EmbeddedKeys()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys[ActiveKeyID]; !ok {
		t.Fatalf("missing active key_id %s; have %#v", ActiveKeyID, keys)
	}
	if _, ok := keys[ReserveKeyID]; !ok {
		t.Fatalf("missing reserve key_id %s", ReserveKeyID)
	}
	if KeyID(keys[ActiveKeyID]) != ActiveKeyID {
		t.Fatalf("active KeyID=%s want %s", KeyID(keys[ActiveKeyID]), ActiveKeyID)
	}
	if KeyID(keys[ReserveKeyID]) != ReserveKeyID {
		t.Fatalf("reserve KeyID=%s want %s", KeyID(keys[ReserveKeyID]), ReserveKeyID)
	}
	if len(keys) != 2 {
		t.Fatalf("want 2 keys, got %d", len(keys))
	}
}
