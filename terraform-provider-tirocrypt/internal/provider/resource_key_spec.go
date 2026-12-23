package provider

import (
	"context"
	"fmt"
	"net/url"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

var keyAlgorithms = []string{
	"HkdfAes256Gcm",
	"Aes256GcmSiv",
	"XChaCha20Poly1305",
	"FpeFf1",
}

// validateKeySpecName mirrors the server slug rule
// [a-z0-9][a-z0-9-_]{0,127}.
func validateKeySpecName(v any, _ string) (warnings []string, errors []error) {
	s, ok := v.(string)
	if !ok || s == "" || len(s) > 128 {
		return nil, []error{fmt.Errorf("name must be 1..=128 characters matching [a-z0-9][a-z0-9-_]{0,127}")}
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
		case i > 0 && (r == '-' || r == '_'):
		default:
			return nil, []error{fmt.Errorf("name %q must match [a-z0-9][a-z0-9-_]{0,127}", s)}
		}
	}
	return nil, nil
}

func resourceKeySpec() *schema.Resource {
	return &schema.Resource{
		Description:   "A TiroCrypt key specification. Deleting schedules the key for deletion server-side (the name stays reserved until purge); it does not purge versions.",
		CreateContext: keySpecCreate,
		ReadContext:   keySpecRead,
		UpdateContext: keySpecUpdate,
		DeleteContext: keySpecDelete,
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
				ValidateFunc: validateKeySpecName,
			},
			"algorithm": {
				Type:         schema.TypeString,
				Optional:     true,
				ForceNew:     true,
				Default:      "HkdfAes256Gcm",
				ValidateFunc: validation.StringInSlice(keyAlgorithms, false),
			},
			"ff1_format": {
				Type:     schema.TypeString,
				Optional: true,
				Computed: true,
				ForceNew: true,
			},
			"allowed_ops": {
				Type:         schema.TypeInt,
				Optional:     true,
				Computed:     true,
				ValidateFunc: validation.IntBetween(0, 15),
			},
			"require_aad": {
				Type:     schema.TypeBool,
				Optional: true,
				Computed: true,
			},
			"max_payload_bytes": {
				Type:         schema.TypeInt,
				Optional:     true,
				Computed:     true,
				ValidateFunc: validation.IntAtLeast(1),
			},
			"auto_rotate": {
				Type:     schema.TypeBool,
				Optional: true,
				Default:  false,
			},
			"rotation_interval_secs": {
				Type:         schema.TypeInt,
				Optional:     true,
				ValidateFunc: validation.IntAtLeast(1),
			},
			"state": {
				Type:     schema.TypeString,
				Computed: true,
			},
			"current_version": {
				Type:     schema.TypeInt,
				Computed: true,
			},
		},
	}
}

func keysPath(namespace string) string {
	return fmt.Sprintf("/v1/namespaces/%s/keys", url.PathEscape(namespace))
}

func keySpecCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	body := map[string]any{
		"name":        d.Get("name").(string),
		"algorithm":   d.Get("algorithm").(string),
		"require_aad": d.Get("require_aad").(bool),
		"rotation_policy": map[string]any{
			"auto_rotate":   d.Get("auto_rotate").(bool),
			"interval_secs": nullableInt(d, "rotation_interval_secs"),
		},
	}
	if v, ok := d.GetOk("ff1_format"); ok {
		body["ff1_format"] = v.(string)
	}
	if v, ok := d.GetOk("allowed_ops"); ok {
		body["allowed_ops"] = v.(int)
	}
	if v, ok := d.GetOk("max_payload_bytes"); ok {
		body["max_payload_bytes"] = v.(int)
	}
	if _, err := c.call(ctx, "POST", keysPath(d.Get("namespace").(string)), body); err != nil {
		return diag.FromErr(err)
	}
	d.SetId(resourceID(d.Get("namespace").(string), d.Get("name").(string)))
	return keySpecRead(ctx, d, meta)
}

func keySpecRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	ns, name, err := splitID(d.Id())
	if err != nil {
		return diag.FromErr(err)
	}
	spec, err := c.call(ctx, "GET", keysPath(ns)+"/"+url.PathEscape(name), nil)
	if err != nil {
		return diag.FromErr(err)
	}
	if spec == nil {
		d.SetId("")
		return nil
	}
	// KeyState serializes as a string for unit variants and as
	// {"PendingDeletion": {...}} when deletion is scheduled. A key
	// pending deletion is gone from Terraform's perspective.
	switch state := spec["state"].(type) {
	case map[string]any:
		if _, pending := state["PendingDeletion"]; pending {
			d.SetId("")
			return nil
		}
	case string:
		if err := d.Set("state", state); err != nil {
			return diag.FromErr(err)
		}
	}
	if err := d.Set("namespace", ns); err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("name", name); err != nil {
		return diag.FromErr(err)
	}
	if v, ok := spec["algorithm"].(string); ok {
		if err := d.Set("algorithm", v); err != nil {
			return diag.FromErr(err)
		}
	}
	if params, ok := spec["algorithm_params"].(map[string]any); ok {
		if ff1, ok := params["Ff1"].(map[string]any); ok {
			if format, ok := ff1["format"].(string); ok {
				if err := d.Set("ff1_format", format); err != nil {
					return diag.FromErr(err)
				}
			}
		}
	}
	if v, ok := spec["allowed_ops"].(float64); ok {
		if err := d.Set("allowed_ops", int(v)); err != nil {
			return diag.FromErr(err)
		}
	}
	if v, ok := spec["require_aad"].(bool); ok {
		if err := d.Set("require_aad", v); err != nil {
			return diag.FromErr(err)
		}
	}
	if v, ok := spec["max_payload_bytes"].(float64); ok {
		if err := d.Set("max_payload_bytes", int(v)); err != nil {
			return diag.FromErr(err)
		}
	}
	if v, ok := spec["current_version"].(float64); ok {
		if err := d.Set("current_version", int(v)); err != nil {
			return diag.FromErr(err)
		}
	}
	if policy, ok := spec["rotation_policy"].(map[string]any); ok {
		if v, ok := policy["auto_rotate"].(bool); ok {
			if err := d.Set("auto_rotate", v); err != nil {
				return diag.FromErr(err)
			}
		}
		// Explicitly clear the interval when the server reports
		// none, so removing it from config converges.
		if v, ok := policy["interval_secs"].(float64); ok {
			if err := d.Set("rotation_interval_secs", int(v)); err != nil {
				return diag.FromErr(err)
			}
		} else if _, present := d.GetOk("rotation_interval_secs"); present {
			if err := d.Set("rotation_interval_secs", 0); err != nil {
				return diag.FromErr(err)
			}
		}
	}
	return nil
}

func keySpecUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	ns, name, err := splitID(d.Id())
	if err != nil {
		return diag.FromErr(err)
	}
	body := map[string]any{
		"require_aad": d.Get("require_aad").(bool),
		"rotation_policy": map[string]any{
			"auto_rotate":   d.Get("auto_rotate").(bool),
			"interval_secs": nullableInt(d, "rotation_interval_secs"),
		},
	}
	if v, ok := d.GetOk("allowed_ops"); ok {
		body["allowed_ops"] = v.(int)
	}
	if v, ok := d.GetOk("max_payload_bytes"); ok {
		body["max_payload_bytes"] = v.(int)
	}
	if _, err := c.call(ctx, "PATCH", keysPath(ns)+"/"+url.PathEscape(name), body); err != nil {
		return diag.FromErr(err)
	}
	return keySpecRead(ctx, d, meta)
}

func keySpecDelete(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	c := meta.(*client)
	ns, name, err := splitID(d.Id())
	if err != nil {
		return diag.FromErr(err)
	}
	// Deletion is scheduled server-side with a recovery window; the
	// name stays reserved until the key is purged, so an immediate
	// re-apply of the same name can fail until then.
	if _, err := c.call(ctx, "POST", keysPath(ns)+"/"+url.PathEscape(name)+"/delete", map[string]any{}); err != nil {
		return diag.FromErr(err)
	}
	d.SetId("")
	return nil
}

// nullableInt returns the int value or nil when unset/zero.
func nullableInt(d *schema.ResourceData, key string) any {
	if v, ok := d.GetOk(key); ok {
		return v.(int)
	}
	return nil
}
