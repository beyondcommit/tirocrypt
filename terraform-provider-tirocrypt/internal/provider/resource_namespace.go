package provider

import (
	"context"
	"fmt"
	"net/url"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// validateNamespaceName mirrors the server slug rule
// [a-z0-9][a-z0-9-]{0,62}.
func validateNamespaceName(v any, _ string) (warnings []string, errors []error) {
	s, ok := v.(string)
	if !ok || s == "" || len(s) > 63 {
		return nil, []error{fmt.Errorf("name must be 1..=63 characters matching [a-z0-9][a-z0-9-]{0,62}")}
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
		case i > 0 && r == '-':
		default:
			return nil, []error{fmt.Errorf("name %q must match [a-z0-9][a-z0-9-]{0,62}", s)}
		}
	}
	return nil, nil
}

func resourceNamespace() *schema.Resource {
	return &schema.Resource{
		Description:   "A TiroCrypt namespace. The server has no namespace deletion API, so destroy only removes the namespace from Terraform state and leaves it on the server; re-applying the same name then fails until the existing namespace is imported back into state.",
		CreateContext: namespaceCreate,
		ReadContext:   namespaceRead,
		DeleteContext: namespaceDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:         schema.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validateNamespaceName,
			},
			"namespace_id": {
				Type:     schema.TypeString,
				Computed: true,
			},
		},
	}
}

func namespaceCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	name := d.Get("name").(string)
	if _, err := c.call(ctx, "POST", "/v1/namespaces", map[string]any{"name": name}); err != nil {
		return diag.FromErr(err)
	}
	d.SetId(name)
	return namespaceRead(ctx, d, meta)
}

func namespaceRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	name := d.Id()
	ns, err := c.call(ctx, "GET", "/v1/namespaces/"+url.PathEscape(name), nil)
	if err != nil {
		return diag.FromErr(err)
	}
	if ns == nil || ns["deleted_at"] != nil {
		d.SetId("")
		return nil
	}
	if err := d.Set("name", name); err != nil {
		return diag.FromErr(err)
	}
	if id, ok := ns["id"].(string); ok {
		if err := d.Set("namespace_id", id); err != nil {
			return diag.FromErr(err)
		}
	}
	return nil
}

// namespaceDelete only drops the resource from state: the REST API
// has no namespace deletion, so the namespace stays on the server.
func namespaceDelete(_ context.Context, d *schema.ResourceData, _ any) diag.Diagnostics {
	d.SetId("")
	return diag.Diagnostics{{
		Severity: diag.Warning,
		Summary:  "Namespace not deleted on the server",
		Detail:   "TiroCrypt has no namespace deletion API; the namespace was removed from Terraform state only and still exists on the server. Re-applying the same name will fail with ALREADY_EXISTS until you run `terraform import <namespace resource address> <name>`.",
	}}
}
