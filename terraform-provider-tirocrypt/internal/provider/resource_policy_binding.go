package provider

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

func resourcePolicyBinding() *schema.Resource {
	return &schema.Resource{
		Description:   "Binds a TiroCrypt RBAC policy to a principal or role within a namespace.",
		CreateContext: policyBindingCreate,
		ReadContext:   policyBindingRead,
		DeleteContext: policyBindingDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"namespace": {
				Type:         schema.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validateNamespaceName,
			},
			"policy_name": {
				Type:         schema.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validatePolicyName,
			},
			"subject_type": {
				Type:         schema.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validation.StringInSlice([]string{"Principal", "Role"}, false),
			},
			"subject_id": {
				Type:     schema.TypeString,
				Required: true,
				ForceNew: true,
				ValidateFunc: func(v any, _ string) (warnings []string, errors []error) {
					if s, ok := v.(string); !ok || strings.TrimSpace(s) == "" {
						return nil, []error{fmt.Errorf("subject_id must not be empty")}
					}
					return nil, nil
				},
			},
			"binding_id": {
				Type:     schema.TypeString,
				Computed: true,
			},
			"policy_id": {
				Type:     schema.TypeString,
				Computed: true,
			},
			"created_at": {
				Type:     schema.TypeString,
				Computed: true,
			},
		},
	}
}

func policyBindingsPath(namespace, policyName string) string {
	return fmt.Sprintf(
		"/v1/namespaces/%s/policies/%s/bindings",
		url.PathEscape(namespace),
		url.PathEscape(policyName),
	)
}

func bindingID(namespace, policyName, bindingID string) string {
	return namespace + "/" + policyName + "/" + bindingID
}

func splitBindingID(id string) (string, string, string, error) {
	parts := strings.Split(id, "/")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || !isUUID(parts[2]) {
		return "", "", "", fmt.Errorf(
			"invalid ID %q: expected <namespace>/<policy>/<binding-uuid>",
			id,
		)
	}
	return parts[0], parts[1], parts[2], nil
}

// isUUID reports whether s has the canonical 8-4-4-4-12 UUID shape.
// It intentionally does not depend on a UUID package for one check.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
	}
	return true
}

func setPolicyBinding(d *schema.ResourceData, namespace, policyName string, binding map[string]any) diag.Diagnostics {
	id, ok := binding["id"].(string)
	if !ok || id == "" {
		return diag.Errorf("policy binding response is missing its ID")
	}
	fields := map[string]any{
		"namespace":    namespace,
		"policy_name":  policyName,
		"binding_id":   id,
		"subject_type": binding["subject_type"],
		"subject_id":   binding["subject_id"],
		"policy_id":    binding["policy_id"],
		"created_at":   binding["created_at"],
	}
	for _, key := range []string{"subject_type", "subject_id", "policy_id", "created_at"} {
		if value, ok := fields[key].(string); !ok || value == "" {
			return diag.Errorf("policy binding response is missing %s", key)
		}
	}
	d.SetId(bindingID(namespace, policyName, id))
	for key, value := range fields {
		if err := d.Set(key, value); err != nil {
			return diag.FromErr(err)
		}
	}
	return nil
}

func findPolicyBinding(bindings []any, bindingID string) map[string]any {
	for _, raw := range bindings {
		binding, ok := raw.(map[string]any)
		if ok && binding["id"] == bindingID {
			return binding
		}
	}
	return nil
}

func policyBindingCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	namespace := d.Get("namespace").(string)
	policyName := d.Get("policy_name").(string)
	body := map[string]any{
		"subject_type": d.Get("subject_type").(string),
		"subject_id":   d.Get("subject_id").(string),
	}
	binding, err := c.call(ctx, "POST", policyBindingsPath(namespace, policyName), body)
	if err != nil {
		return diag.FromErr(err)
	}
	if binding == nil {
		return diag.Errorf("policy binding creation returned no binding")
	}
	if diags := setPolicyBinding(d, namespace, policyName, binding); diags.HasError() {
		return diags
	}
	return policyBindingRead(ctx, d, meta)
}

func policyBindingRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	namespace, policyName, wantedID, err := splitBindingID(d.Id())
	if err != nil {
		return diag.FromErr(err)
	}
	bindings, err := c.callList(
		ctx,
		"GET",
		policyBindingsPath(namespace, policyName),
		nil,
	)
	if err != nil {
		return diag.FromErr(err)
	}
	binding := findPolicyBinding(bindings, wantedID)
	if binding == nil {
		d.SetId("")
		return nil
	}
	return setPolicyBinding(d, namespace, policyName, binding)
}

func policyBindingDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	namespace, policyName, wantedID, err := splitBindingID(d.Id())
	if err != nil {
		return diag.FromErr(err)
	}
	path := policyBindingsPath(namespace, policyName) + "/" + url.PathEscape(wantedID)
	if _, err := c.call(ctx, "DELETE", path, nil); err != nil {
		return diag.FromErr(err)
	}
	d.SetId("")
	return nil
}
