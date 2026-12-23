package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestProviderSchemaIsValid(t *testing.T) {
	if err := New().InternalValidate(); err != nil {
		t.Fatalf("provider schema is invalid: %v", err)
	}
}

func TestSplitID(t *testing.T) {
	ns, name, err := splitID("app/card-key")
	if err != nil || ns != "app" || name != "card-key" {
		t.Fatalf("splitID = %q, %q, %v", ns, name, err)
	}
	for _, bad := range []string{"", "app", "/x", "app/", "a/b/c"} {
		if _, _, err := splitID(bad); err == nil {
			t.Fatalf("splitID(%q) should fail", bad)
		}
	}
	_ = schema.TypeString // keep schema import anchored for future schema tests
}
