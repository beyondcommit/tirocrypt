// Command terraform-provider-tirocrypt is a Terraform provider for
// managing TiroCrypt namespaces, key specs, and RBAC policies
// through the REST API (INT-006). It manages metadata only; it
// never sees key material or plaintext.
package main

import (
	"github.com/hashicorp/terraform-plugin-sdk/v2/plugin"

	"github.com/beyondcommit/tirocrypt/terraform-provider-tirocrypt/internal/provider"
)

func main() {
	plugin.Serve(&plugin.ServeOpts{
		ProviderFunc: provider.New,
	})
}
