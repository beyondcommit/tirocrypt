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

// validatePolicyName rejects names the resource ID format
// (<namespace>/<name>) cannot represent.
func validatePolicyName(v any, _ string) (warnings []string, errors []error) {
	s, ok := v.(string)
	if !ok || s == "" || strings.Contains(s, "/") {
		return nil, []error{fmt.Errorf("policy name must be non-empty and contain no '/'")}
	}
	return nil, nil
}

var policyActions = []string{
	"Encrypt", "Decrypt", "Rewrap", "GenerateDataKey", "DecryptDataKey",
	"RewrapDataKey", "KeyRead", "KeyCreate", "KeyUpdate", "KeyRotate",
	"KeyDelete", "PolicyAdmin", "TokenAdmin", "AuditRead",
	"NamespaceAdmin", "SystemAdmin",
}

func resourcePolicy() *schema.Resource {
	return &schema.Resource{
		Description:   "A namespace-scoped RBAC policy for TiroCrypt key specs. Deleting a policy also removes its bindings server-side.",
		CreateContext: policyCreate,
		ReadContext:   policyRead,
		UpdateContext: policyUpdate,
		DeleteContext: policyDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"namespace": {
				Type:     schema.TypeString,
				Required: true,
				ForceNew: true,
			},
			"name": {
				Type:         schema.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validatePolicyName,
			},
			"rules": {
				Type:     schema.TypeList,
				Required: true,
				MinItems: 1,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"effect": {
							Type:         schema.TypeString,
							Required:     true,
							ValidateFunc: validation.StringInSlice([]string{"Allow", "Deny"}, false),
						},
						"key_spec_pattern": {
							Type:     schema.TypeString,
							Required: true,
						},
						"actions": {
							Type:     schema.TypeSet,
							Required: true,
							MinItems: 1,
							Elem: &schema.Schema{
								Type:         schema.TypeString,
								ValidateFunc: validation.StringInSlice(policyActions, false),
							},
						},
						"algorithms": {
							Type:     schema.TypeSet,
							Optional: true,
							Elem: &schema.Schema{
								Type:         schema.TypeString,
								ValidateFunc: validation.StringInSlice(keyAlgorithms, false),
							},
							Description: "Restrict this rule to keys using one of these algorithms; empty means any algorithm. Only Encrypt, Decrypt, Rewrap, RewrapDataKey, GenerateDataKey, DecryptDataKey, and KeyCreate actions may be restricted; the server rejects other combinations.",
						},
					},
				},
			},
		},
	}
}

func policiesPath(namespace string) string {
	return fmt.Sprintf("/v1/namespaces/%s/policies", url.PathEscape(namespace))
}

func expandRules(d *schema.ResourceData) []any {
	var out []any
	for _, raw := range d.Get("rules").([]any) {
		rule := raw.(map[string]any)
		var actions []any
		for _, a := range rule["actions"].(*schema.Set).List() {
			actions = append(actions, a.(string))
		}
		body := map[string]any{
			"effect":           rule["effect"].(string),
			"key_spec_pattern": rule["key_spec_pattern"].(string),
			"actions":          actions,
		}
		// Only send algorithms when set, so unrestricted rules keep
		// the pre-POL-001 wire shape.
		if set, ok := rule["algorithms"].(*schema.Set); ok && set.Len() > 0 {
			var algorithms []any
			for _, a := range set.List() {
				algorithms = append(algorithms, a.(string))
			}
			body["algorithms"] = algorithms
		}
		out = append(out, body)
	}
	return out
}

func flattenRules(raw any) []any {
	items, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []any
	for _, item := range items {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		var actions []any
		if list, ok := rule["actions"].([]any); ok {
			for _, a := range list {
				if s, ok := a.(string); ok {
					actions = append(actions, s)
				}
			}
		}
		var algorithms []any
		if list, ok := rule["algorithms"].([]any); ok {
			for _, a := range list {
				if s, ok := a.(string); ok {
					algorithms = append(algorithms, s)
				}
			}
		}
		out = append(out, map[string]any{
			"effect":           rule["effect"],
			"key_spec_pattern": rule["key_spec_pattern"],
			"actions":          actions,
			"algorithms":       algorithms,
		})
	}
	return out
}

func policyCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	namespace := d.Get("namespace").(string)
	body := map[string]any{
		"name":  d.Get("name").(string),
		"rules": expandRules(d),
	}
	if _, err := c.call(ctx, "POST", policiesPath(namespace), body); err != nil {
		return diag.FromErr(err)
	}
	d.SetId(resourceID(namespace, d.Get("name").(string)))
	return policyRead(ctx, d, meta)
}

func policyRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	ns, name, err := splitID(d.Id())
	if err != nil {
		return diag.FromErr(err)
	}
	policy, err := c.call(ctx, "GET", policiesPath(ns)+"/"+url.PathEscape(name), nil)
	if err != nil {
		return diag.FromErr(err)
	}
	if policy == nil {
		d.SetId("")
		return nil
	}
	if err := d.Set("namespace", ns); err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("name", name); err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("rules", flattenRules(policy["rules"])); err != nil {
		return diag.FromErr(err)
	}
	return nil
}

func policyUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	ns, name, err := splitID(d.Id())
	if err != nil {
		return diag.FromErr(err)
	}
	body := map[string]any{"rules": expandRules(d)}
	if _, err := c.call(ctx, "PUT", policiesPath(ns)+"/"+url.PathEscape(name), body); err != nil {
		return diag.FromErr(err)
	}
	return policyRead(ctx, d, meta)
}

func policyDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	ns, name, err := splitID(d.Id())
	if err != nil {
		return diag.FromErr(err)
	}
	if _, err := c.call(ctx, "DELETE", policiesPath(ns)+"/"+url.PathEscape(name), nil); err != nil {
		return diag.FromErr(err)
	}
	d.SetId("")
	return nil
}
