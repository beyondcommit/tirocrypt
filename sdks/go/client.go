// Package tirocrypt is the Go SDK for TiroCrypt: remote crypto over REST
// plus local envelope encryption with a TTL-bounded DEK cache.
// Envelope format is byte-compatible with the Rust SDK (tcsdk:v1:).
package tirocrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const LocalEnvelopePrefix = "tcsdk:v1:"
const PseudonymPrefix = "tcpseudo:v1:"
const TokenPrefix = "tctok:v1:"
const ExpiringTokenPrefix = "tctokexp:v1:"
const BlindIndexPrefix = "tcidx:v1:"

var pseudonymDomain = []byte("tirocrypt-pseudonym:v1")
var blindIndexDomain = []byte("tirocrypt-blind-index:v1")

// Redact fully hides a value for display or logging.
func Redact(_ string) string { return "***" }

// MaskLast reveals only the last visible runes; shorter values are fully masked.
func MaskLast(value string, visible int) string {
	runes := []rune(value)
	if visible < 0 {
		visible = 0
	}
	if len(runes) <= visible {
		return strings.Repeat("*", len(runes))
	}
	return strings.Repeat("*", len(runes)-visible) + string(runes[len(runes)-visible:])
}

// Pseudonymize returns a scoped, deterministic HMAC-SHA256 pseudonym using
// a dedicated key separate from encryption keys.
func Pseudonymize(key []byte, context, value string) (string, error) {
	if len(key) < 32 {
		return "", fmt.Errorf("pseudonym key must be at least 32 bytes")
	}
	if strings.TrimSpace(context) == "" {
		return "", fmt.Errorf("pseudonym context must not be empty")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(pseudonymDomain)
	mac.Write([]byte{0})
	mac.Write([]byte(context))
	mac.Write([]byte{0})
	mac.Write([]byte(value))
	return PseudonymPrefix + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// ReidentifyText restores caller-supplied originals in model output by
// replacing every occurrence of each pseudonym with its original. Pairs
// are [pseudonym, original] entries, mirroring the pair slices used by
// the other SDKs; they are applied longest-pseudonym-first so a
// pseudonym that is a prefix of another cannot partially replace it,
// and pairs with an empty pseudonym are ignored. This is pure text
// substitution: it does not decrypt or derive anything, because
// pseudonyms are one-way HMAC outputs. The caller is responsible for
// holding the mapping only where re-identification is authorized, and
// pseudonyms absent from the mapping are left unchanged, so unknown
// pseudonyms stay pseudonymous.
func ReidentifyText(text string, mapping [][2]string) string {
	pairs := make([][2]string, 0, len(mapping))
	for _, pair := range mapping {
		if pair[0] == "" {
			continue
		}
		pairs = append(pairs, pair)
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		return len(pairs[i][0]) > len(pairs[j][0])
	})
	result := text
	for _, pair := range pairs {
		result = strings.ReplaceAll(result, pair[0], pair[1])
	}
	return result
}

// BlindIndex returns a scoped HMAC-SHA256 blind index for exact-match
// lookup over encrypted values. Determinism leaks equality and
// frequency, and low-entropy values can be dictionary-attacked by key
// holders or oracle callers. Use a dedicated index key separate from
// encryption and pseudonym keys, and scope context by tenant, field,
// and purpose: indexes compare only within the same key and context.
// It is not encryption or anonymization, and it supports exact match
// only — never range, ordering, or substring search.
func BlindIndex(key []byte, context, value string) (string, error) {
	if len(key) < 32 {
		return "", fmt.Errorf("blind index key must be at least 32 bytes")
	}
	if strings.TrimSpace(context) == "" {
		return "", fmt.Errorf("blind index context must not be empty")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(blindIndexDomain)
	mac.Write([]byte{0})
	mac.Write([]byte(context))
	mac.Write([]byte{0})
	mac.Write([]byte(value))
	return BlindIndexPrefix + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

var localAADDomain = []byte("tirocrypt-sdk:v1")

type Config struct {
	BaseURL          string
	Token            string
	DEKCacheTTL      time.Duration
	DEKCacheMaxItems int
	HTTPClient       *http.Client
}

type cachedDEK struct {
	plaintext []byte
	wrapped   string
	version   uint32
	expiresAt time.Time
}

type Client struct {
	baseURL string
	token   string
	ttl     time.Duration
	max     int
	http    *http.Client
	mu      sync.Mutex
	cache   map[string]cachedDEK
}

func New(cfg Config) *Client {
	ttl := cfg.DEKCacheTTL
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	max := cfg.DEKCacheMaxItems
	if max <= 0 {
		max = 128
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{
		baseURL: strings.TrimRight(cfg.BaseURL, "/"),
		token:   cfg.Token,
		ttl:     ttl,
		max:     max,
		http:    hc,
		cache:   map[string]cachedDEK{},
	}
}

func (c *Client) post(path string, body any, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.baseURL+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		if len(data) > 300 {
			data = data[:300]
		}
		return fmt.Errorf("api error %d: %s", resp.StatusCode, data)
	}
	return json.Unmarshal(data, out)
}

func nsKey(ns, key, suffix string) string {
	return "/v1/namespaces/" + ns + "/keys/" + key + suffix
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func optB64(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b64(b)
}

type TransformKind string

const (
	TransformEncrypt      TransformKind = "encrypt"
	TransformRedact       TransformKind = "redact"
	TransformMaskLast     TransformKind = "mask_last"
	TransformPseudonymize TransformKind = "pseudonymize"
	TransformTokenize     TransformKind = "tokenize"
)

type TransformMethod struct {
	Kind    TransformKind
	Visible int
	Context string
}

func (m TransformMethod) Reversible() bool {
	return m.Kind == TransformEncrypt || m.Kind == TransformTokenize
}

type TransformOutput struct {
	Kind       TransformKind
	Value      string
	KeyVersion uint32
}

func (o TransformOutput) Reversible() bool {
	return o.Kind == TransformEncrypt || o.Kind == TransformTokenize
}

// Transform applies one method through the unified interface. Encryption
// and tokenization are reversible; masking, redaction, and
// pseudonymization are local and irreversible.
func (c *Client) Transform(ns, key string, plaintext, aad []byte, method TransformMethod, pseudonymKey []byte) (TransformOutput, error) {
	switch method.Kind {
	case TransformEncrypt:
		value, version, err := c.Encrypt(ns, key, plaintext, aad)
		return TransformOutput{Kind: method.Kind, Value: value, KeyVersion: version}, err
	case TransformRedact:
		if !utf8.Valid(plaintext) {
			return TransformOutput{}, fmt.Errorf("masking transforms require UTF-8 plaintext")
		}
		return TransformOutput{Kind: method.Kind, Value: Redact(string(plaintext))}, nil
	case TransformMaskLast:
		if !utf8.Valid(plaintext) {
			return TransformOutput{}, fmt.Errorf("masking transforms require UTF-8 plaintext")
		}
		return TransformOutput{Kind: method.Kind, Value: MaskLast(string(plaintext), method.Visible)}, nil
	case TransformPseudonymize:
		if pseudonymKey == nil {
			return TransformOutput{}, fmt.Errorf("pseudonymize transform requires a dedicated pseudonym key")
		}
		if !utf8.Valid(plaintext) {
			return TransformOutput{}, fmt.Errorf("masking transforms require UTF-8 plaintext")
		}
		value, err := Pseudonymize(pseudonymKey, method.Context, string(plaintext))
		return TransformOutput{Kind: method.Kind, Value: value}, err
	case TransformTokenize:
		if !utf8.Valid(plaintext) {
			return TransformOutput{}, fmt.Errorf("tokenize transform requires UTF-8 plaintext")
		}
		value, err := c.Tokenize(ns, key, string(plaintext), aad)
		return TransformOutput{Kind: method.Kind, Value: value}, err
	default:
		return TransformOutput{}, fmt.Errorf("unknown transform kind %q", method.Kind)
	}
}

func schemaNonNegInt(obj map[string]any, key, path string) (int64, bool, error) {
	raw, present := obj[key]
	if !present {
		return 0, false, nil
	}
	switch v := raw.(type) {
	case int:
		if v >= 0 {
			return int64(v), true, nil
		}
	case int64:
		if v >= 0 {
			return v, true, nil
		}
	case uint64:
		if v <= uint64(^uint64(0)>>1) {
			return int64(v), true, nil
		}
	case float64:
		if v >= 0 && v == float64(int64(v)) {
			return int64(v), true, nil
		}
	}
	return 0, false, fmt.Errorf("schema %s at %s must be a non-negative integer", key, path)
}

func schemaNumberValue(obj map[string]any, key, path string) (float64, bool, error) {
	raw, present := obj[key]
	if !present {
		return 0, false, nil
	}
	if f, ok := jsonNumber(raw); ok {
		return f, true, nil
	}
	return 0, false, fmt.Errorf("schema %s at %s must be a number", key, path)
}

func jsonNumber(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	return 0, false
}

func jsonEqual(a, b any) bool {
	if af, ok := jsonNumber(a); ok {
		bf, bok := jsonNumber(b)
		return bok && af == bf
	}
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, sub := range av {
			other, exists := bv[k]
			if !exists || !jsonEqual(sub, other) {
				return false
			}
		}
		return true
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !jsonEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	}
	return a == b
}

func schemaCombinatorBranches(obj map[string]any, key, path string) ([]any, bool, error) {
	raw, present := obj[key]
	if !present {
		return nil, false, nil
	}
	branches, ok := raw.([]any)
	if !ok || len(branches) == 0 {
		return nil, false, fmt.Errorf("schema %s at %s must be a non-empty array of objects", key, path)
	}
	for _, branch := range branches {
		if _, ok := branch.(map[string]any); !ok {
			return nil, false, fmt.Errorf("schema %s at %s must be a non-empty array of objects", key, path)
		}
	}
	return branches, true, nil
}

func resolveLocalRef(ref string, rootSchema any, path string) (map[string]any, error) {
	if ref == "#" {
		resolved, ok := rootSchema.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("schema $ref %q at %s must resolve to an object", ref, path)
		}
		return resolved, nil
	}
	current := rootSchema
	for _, rawToken := range strings.Split(strings.TrimPrefix(ref, "#"), "/")[1:] {
		token := strings.ReplaceAll(strings.ReplaceAll(rawToken, "~1", "/"), "~0", "~")
		switch node := current.(type) {
		case map[string]any:
			next, exists := node[token]
			if !exists {
				return nil, fmt.Errorf("schema $ref %q at %s cannot be resolved", ref, path)
			}
			current = next
		case []any:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(node) {
				return nil, fmt.Errorf("schema $ref %q at %s cannot be resolved", ref, path)
			}
			current = node[index]
		default:
			return nil, fmt.Errorf("schema $ref %q at %s cannot be resolved", ref, path)
		}
	}
	resolved, ok := current.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("schema $ref %q at %s must resolve to an object", ref, path)
	}
	return resolved, nil
}

func refInSet(refs []string, ref string) bool {
	for _, r := range refs {
		if r == ref {
			return true
		}
	}
	return false
}

// ValidateJSONSchema validates the supported subset: type, required,
// properties, additionalProperties, min/maxProperties, enum, const,
// min/maxLength, pattern (unanchored; RE2 engine — backreferences
// and look-around are schema errors, and \d/\w/\s, $ anchor, and .
// newline handling diverge across SDK engines; portable schemas
// should use explicit ASCII classes such as [0-9] and [a-z]),
// minimum, maximum,
// numeric exclusiveMinimum/
// exclusiveMaximum, min/maxItems, items, allOf, anyOf, oneOf, not,
// and $ref (local refs only). Unsupported types and malformed keyword
// values fail closed.
func ValidateJSONSchema(value any, schema any, path string) error {
	return validateJSONSchema(value, schema, path, schema, nil)
}

func validateJSONSchema(value any, schema any, path string, rootSchema any, expandingRefs []string) error {
	obj, ok := schema.(map[string]any)
	if !ok {
		return fmt.Errorf("schema at %s must be an object", path)
	}
	allOf, _, err := schemaCombinatorBranches(obj, "allOf", path)
	if err != nil {
		return err
	}
	anyOf, hasAnyOf, err := schemaCombinatorBranches(obj, "anyOf", path)
	if err != nil {
		return err
	}
	oneOf, hasOneOf, err := schemaCombinatorBranches(obj, "oneOf", path)
	if err != nil {
		return err
	}
	var notSchema any
	hasNot := false
	if rawNot, present := obj["not"]; present {
		if _, ok := rawNot.(map[string]any); !ok {
			return fmt.Errorf("schema not at %s must be an object", path)
		}
		notSchema = rawNot
		hasNot = true
	}
	var ref string
	hasRef := false
	if rawRef, present := obj["$ref"]; present {
		refStr, ok := rawRef.(string)
		if !ok || (refStr != "#" && !strings.HasPrefix(refStr, "#/")) {
			return fmt.Errorf("schema $ref at %s must be a local reference", path)
		}
		ref = refStr
		hasRef = true
	}
	if hasRef {
		if refInSet(expandingRefs, ref) {
			return fmt.Errorf("schema $ref cycle detected for %q at %s", ref, path)
		}
		resolved, err := resolveLocalRef(ref, rootSchema, path)
		if err != nil {
			return err
		}
		nextRefs := append(append([]string{}, expandingRefs...), ref)
		if err := validateJSONSchema(value, resolved, path, rootSchema, nextRefs); err != nil {
			return err
		}
	}
	for _, branch := range allOf {
		if err := validateJSONSchema(value, branch, path, rootSchema, expandingRefs); err != nil {
			return err
		}
	}
	if hasAnyOf {
		matched := false
		for _, branch := range anyOf {
			if err := validateJSONSchema(value, branch, path, rootSchema, expandingRefs); err == nil {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("value at %s does not match any schema in anyOf", path)
		}
	}
	if hasOneOf {
		matches := 0
		for _, branch := range oneOf {
			if err := validateJSONSchema(value, branch, path, rootSchema, expandingRefs); err == nil {
				matches++
			}
		}
		if matches != 1 {
			return fmt.Errorf("value at %s must match exactly one schema in oneOf, matched %d", path, matches)
		}
	}
	if hasNot {
		if err := validateJSONSchema(value, notSchema, path, rootSchema, expandingRefs); err == nil {
			return fmt.Errorf("value at %s must not match the schema in not", path)
		}
	}
	if rawType, present := obj["type"]; present {
		kind, ok := rawType.(string)
		if !ok {
			return fmt.Errorf("schema type at %s must be a string", path)
		}
		var matches bool
		switch kind {
		case "object":
			_, matches = value.(map[string]any)
		case "string":
			_, matches = value.(string)
		case "number":
			switch value.(type) {
			case float64, float32, int, int64, uint64:
				matches = true
			}
		case "integer":
			switch v := value.(type) {
			case int, int64, uint64:
				matches = true
			case float64:
				matches = v == float64(int64(v))
			}
		case "boolean":
			_, matches = value.(bool)
		case "array":
			_, matches = value.([]any)
		case "null":
			matches = value == nil
		default:
			return fmt.Errorf("unsupported JSON Schema type %q at %s", kind, path)
		}
		if !matches {
			return fmt.Errorf("value at %s does not match schema type %q", path, kind)
		}
	}
	// Keyword forms fail closed even when not applicable to this type.
	for _, key := range []string{"minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"} {
		if _, _, err := schemaNonNegInt(obj, key, path); err != nil {
			return err
		}
	}
	for _, key := range []string{"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"} {
		if _, _, err := schemaNumberValue(obj, key, path); err != nil {
			return err
		}
	}
	// `pattern` form is validated fail-closed (string, compilable)
	// even when the value is not a string. The engine is Go's RE2
	// (no backreferences or look-around); patterns using unsupported
	// constructs are schema errors here.
	var pattern *regexp.Regexp
	if rawPattern, present := obj["pattern"]; present {
		patternText, ok := rawPattern.(string)
		if !ok {
			return fmt.Errorf("schema pattern at %s must be a string", path)
		}
		compiled, err := regexp.Compile(patternText)
		if err != nil {
			return fmt.Errorf("schema pattern at %s is invalid: %s", path, err)
		}
		pattern = compiled
	}
	if rawItems, present := obj["items"]; present {
		if _, ok := rawItems.(map[string]any); !ok {
			return fmt.Errorf("schema items at %s must be an object", path)
		}
	}
	if rawAdditional, present := obj["additionalProperties"]; present {
		switch rawAdditional.(type) {
		case bool, map[string]any:
		default:
			return fmt.Errorf("schema additionalProperties at %s must be a boolean or object", path)
		}
	}
	if rawEnum, present := obj["enum"]; present {
		allowed, ok := rawEnum.([]any)
		if !ok || len(allowed) == 0 {
			return fmt.Errorf("schema enum at %s must be a non-empty array", path)
		}
		found := false
		for _, candidate := range allowed {
			if jsonEqual(candidate, value) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("value at %s is not one of the schema enum values", path)
		}
	}
	if expected, present := obj["const"]; present && !jsonEqual(expected, value) {
		return fmt.Errorf("value at %s does not match schema const", path)
	}
	if text, ok := value.(string); ok {
		length := int64(len([]rune(text)))
		if min, present, err := schemaNonNegInt(obj, "minLength", path); err != nil {
			return err
		} else if present && length < min {
			return fmt.Errorf("value at %s is shorter than schema minLength %d", path, min)
		}
		if max, present, err := schemaNonNegInt(obj, "maxLength", path); err != nil {
			return err
		} else if present && length > max {
			return fmt.Errorf("value at %s is longer than schema maxLength %d", path, max)
		}
		// JSON Schema `pattern` is an unanchored search.
		if pattern != nil && !pattern.MatchString(text) {
			return fmt.Errorf("value at %s does not match schema pattern", path)
		}
	}
	if number, ok := jsonNumber(value); ok {
		if min, present, err := schemaNumberValue(obj, "minimum", path); err != nil {
			return err
		} else if present && number < min {
			return fmt.Errorf("value at %s is below schema minimum %v", path, min)
		}
		if max, present, err := schemaNumberValue(obj, "maximum", path); err != nil {
			return err
		} else if present && number > max {
			return fmt.Errorf("value at %s is above schema maximum %v", path, max)
		}
		if min, present, err := schemaNumberValue(obj, "exclusiveMinimum", path); err != nil {
			return err
		} else if present && number <= min {
			return fmt.Errorf("value at %s is not above schema exclusiveMinimum %v", path, min)
		}
		if max, present, err := schemaNumberValue(obj, "exclusiveMaximum", path); err != nil {
			return err
		} else if present && number >= max {
			return fmt.Errorf("value at %s is not below schema exclusiveMaximum %v", path, max)
		}
	}
	if array, ok := value.([]any); ok {
		length := int64(len(array))
		if min, present, err := schemaNonNegInt(obj, "minItems", path); err != nil {
			return err
		} else if present && length < min {
			return fmt.Errorf("value at %s has fewer than schema minItems %d", path, min)
		}
		if max, present, err := schemaNonNegInt(obj, "maxItems", path); err != nil {
			return err
		} else if present && length > max {
			return fmt.Errorf("value at %s has more than schema maxItems %d", path, max)
		}
		if rawItems, present := obj["items"]; present {
			for i, item := range array {
				if err := validateJSONSchema(item, rawItems, fmt.Sprintf("%s[%d]", path, i), rootSchema, nil); err != nil {
					return err
				}
			}
		}
	}
	object, isObject := value.(map[string]any)
	if !isObject {
		return nil
	}
	if min, present, err := schemaNonNegInt(obj, "minProperties", path); err != nil {
		return err
	} else if present && int64(len(object)) < min {
		return fmt.Errorf("value at %s has fewer than schema minProperties %d", path, min)
	}
	if max, present, err := schemaNonNegInt(obj, "maxProperties", path); err != nil {
		return err
	} else if present && int64(len(object)) > max {
		return fmt.Errorf("value at %s has more than schema maxProperties %d", path, max)
	}
	if rawRequired, present := obj["required"]; present {
		required, ok := rawRequired.([]any)
		if !ok {
			return fmt.Errorf("schema required at %s must be an array", path)
		}
		for _, rawName := range required {
			name, ok := rawName.(string)
			if !ok {
				return fmt.Errorf("schema required entry at %s must be a string", path)
			}
			if _, exists := object[name]; !exists {
				return fmt.Errorf("value at %s is missing required property %q", path, name)
			}
		}
	}
	var declared map[string]any
	if rawProps, present := obj["properties"]; present {
		props, ok := rawProps.(map[string]any)
		if !ok {
			return fmt.Errorf("schema properties at %s must be an object", path)
		}
		declared = props
		for name, subSchema := range props {
			if subValue, exists := object[name]; exists {
				if err := validateJSONSchema(subValue, subSchema, path+"."+name, rootSchema, nil); err != nil {
					return err
				}
			}
		}
	}
	if rawAdditional, present := obj["additionalProperties"]; present {
		switch additional := rawAdditional.(type) {
		case bool:
			if !additional {
				for name := range object {
					if _, ok := declared[name]; !ok {
						return fmt.Errorf("value at %s has additional property %q not allowed by schema", path, name)
					}
				}
			}
		case map[string]any:
			for name, subValue := range object {
				if _, ok := declared[name]; !ok {
					if err := validateJSONSchema(subValue, additional, path+"."+name, rootSchema, nil); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// TransformJSONWithSchema validates the document, then protects the field.
func (c *Client) TransformJSONWithSchema(ns, key string, document map[string]any, schema map[string]any, path string, aad []byte, method TransformMethod, pseudonymKey []byte) (TransformOutput, error) {
	if err := ValidateJSONSchema(document, schema, "$"); err != nil {
		return TransformOutput{}, err
	}
	return c.TransformJSON(ns, key, document, path, aad, method, pseudonymKey)
}

type PiiKind string

const (
	PiiEmail      PiiKind = "email"
	PiiCreditCard PiiKind = "credit_card"
	PiiSSN        PiiKind = "ssn"
	PiiPhone      PiiKind = "phone"
)

var allPiiKinds = []PiiKind{PiiEmail, PiiCreditCard, PiiSSN, PiiPhone}

// PiiFinding is one detected span; Start/End are byte offsets.
type PiiFinding struct {
	Kind       PiiKind
	Start      int
	End        int
	Confidence float64
}

// PiiFieldFinding is one detected span in a JSON document.
type PiiFieldFinding struct {
	Path       string
	Kind       PiiKind
	Start      int
	End        int
	Confidence float64
}

// ClassifyFieldName classifies a field name by its words alone, as part
// of schema-based classification (DISC-001). It is advisory only: a
// suggestive name is weaker evidence than a content recognizer match,
// and name-only confidence is lower than content recognizers.
// Unresolvable or unsupported names simply do not classify.
func ClassifyFieldName(name string) (PiiKind, bool) {
	var b strings.Builder
	var prev rune
	hasPrev := false
	for _, r := range name {
		if hasPrev && unicode.IsUpper(r) && (unicode.IsLower(prev) || unicode.IsDigit(prev)) {
			b.WriteRune(' ')
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteRune(' ')
		}
		prev = r
		hasPrev = true
	}
	tokens := strings.Fields(b.String())
	compact := strings.Join(tokens, "")
	hasToken := func(w string) bool {
		for _, t := range tokens {
			if t == w {
				return true
			}
		}
		return false
	}
	switch {
	case strings.Contains(compact, "ssn") || strings.Contains(compact, "socialsecurity"):
		return PiiSSN, true
	case strings.Contains(compact, "email") || hasToken("mail"):
		return PiiEmail, true
	case strings.Contains(compact, "creditcard") || strings.Contains(compact, "cardnumber") ||
		hasToken("card") || hasToken("pan") || hasToken("cc"):
		return PiiCreditCard, true
	case strings.Contains(compact, "phone") || hasToken("phone") || hasToken("mobile") ||
		hasToken("telephone") || hasToken("tel") || hasToken("msisdn"):
		return PiiPhone, true
	default:
		return "", false
	}
}

// SchemaClassification is one field classified from a JSON Schema by
// schema-based classification (DISC-001).
type SchemaClassification struct {
	Path       string
	Kind       PiiKind
	Confidence float64
	Basis      string
}

// ClassifySchema classifies fields declared by a JSON Schema by
// schema-based classification (DISC-001). It is advisory and dry-run:
// it never inspects data values. A property is reported when its name
// classifies (confidence 0.7), its format is "email" (0.9), or both
// agree (0.95, Basis "format+name"); when name and format disagree the
// format wins at 0.9. Name-only confidence is lower than content
// recognizers. Results are sorted by Path ascending. Unresolvable or
// unsupported schema shapes are skipped, not errors, and $ref is not
// followed.
func ClassifySchema(schema any) []SchemaClassification {
	root, ok := schema.(map[string]any)
	if !ok {
		return nil
	}
	var out []SchemaClassification
	var walk func(node map[string]any, path string)
	walk = func(node map[string]any, path string) {
		if props, ok := node["properties"].(map[string]any); ok {
			for name, sub := range props {
				fieldPath := name
				if path != "" {
					fieldPath = path + "." + name
				}
				var formatKind PiiKind
				hasFormat := false
				if subMap, ok := sub.(map[string]any); ok {
					if format, ok := subMap["format"].(string); ok && format == "email" {
						formatKind = PiiEmail
						hasFormat = true
					}
				}
				nameKind, hasName := ClassifyFieldName(name)
				switch {
				case hasFormat && hasName && formatKind == nameKind:
					out = append(out, SchemaClassification{Path: fieldPath, Kind: formatKind, Confidence: 0.95, Basis: "format+name"})
				case hasFormat && hasName:
					out = append(out, SchemaClassification{Path: fieldPath, Kind: formatKind, Confidence: 0.9, Basis: "format"})
				case hasFormat:
					out = append(out, SchemaClassification{Path: fieldPath, Kind: formatKind, Confidence: 0.9, Basis: "format"})
				case hasName:
					out = append(out, SchemaClassification{Path: fieldPath, Kind: nameKind, Confidence: 0.7, Basis: "name"})
				}
				if subMap, ok := sub.(map[string]any); ok {
					walk(subMap, fieldPath)
				}
			}
		}
		if items, ok := node["items"].(map[string]any); ok {
			itemPath := "[]"
			if path != "" {
				itemPath = path + "[]"
			}
			walk(items, itemPath)
		}
	}
	walk(root, "")
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// InventoryDatabaseSchema provides DISC-002 database field inventory
// from caller-supplied metadata. The caller exports database schema
// metadata (for example from information_schema) in the shape
// {"tables":[{"name":"users","columns":[{"name":"email_address","type":"varchar"}]}]}
// and passes it here; this function reads no database and no values —
// metadata only, so it needs minimal access. Each column name is
// classified with ClassifyFieldName, and classifying columns are
// emitted as SchemaClassification{Path: table+"."+column, Kind,
// Confidence 0.7, Basis "name"}, sorted by Path. These are advisory
// name-based hints at 0.7 confidence, so verify with content scanning
// before acting. Malformed shapes (a non-map document, missing or
// non-array tables or columns, and non-string names) are skipped,
// never errors.
func InventoryDatabaseSchema(document any) []SchemaClassification {
	root, ok := document.(map[string]any)
	if !ok {
		return nil
	}
	tables, ok := root["tables"].([]any)
	if !ok {
		return nil
	}
	var out []SchemaClassification
	for _, tableRaw := range tables {
		table, ok := tableRaw.(map[string]any)
		if !ok {
			continue
		}
		tableName, ok := table["name"].(string)
		if !ok || tableName == "" {
			continue
		}
		columns, ok := table["columns"].([]any)
		if !ok {
			continue
		}
		for _, columnRaw := range columns {
			column, ok := columnRaw.(map[string]any)
			if !ok {
				continue
			}
			columnName, ok := column["name"].(string)
			if !ok || columnName == "" {
				continue
			}
			kind, ok := ClassifyFieldName(columnName)
			if !ok {
				continue
			}
			out = append(out, SchemaClassification{Path: tableName + "." + columnName, Kind: kind, Confidence: 0.7, Basis: "name"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func luhnValid(digits []byte) bool {
	if len(digits) == 0 {
		return false
	}
	sum := 0
	for i, d := range reverseBytes(digits) {
		v := int(d - '0')
		if i%2 == 1 {
			v *= 2
			if v > 9 {
				v -= 9
			}
		}
		sum += v
	}
	return sum%10 == 0
}

type scanChar struct {
	r    rune
	byte int
}

func scanChars(text string) []scanChar {
	var chars []scanChar
	for byteIdx, r := range text {
		chars = append(chars, scanChar{r: r, byte: byteIdx})
	}
	return chars
}

func scanEmails(chars []scanChar, out *[]PiiFinding) {
	isLocal := func(c rune) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
	}
	isDomain := func(c rune) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-'
	}
	for at := range chars {
		if chars[at].r != '@' {
			continue
		}
		start := at
		for start > 0 && isLocal(chars[start-1].r) {
			start--
		}
		end := at + 1
		for end < len(chars) && isDomain(chars[end].r) {
			end++
		}
		for end > at+1 && chars[end-1].r == '.' {
			end--
		}
		var local, domain strings.Builder
		for _, c := range chars[start:at] {
			local.WriteRune(c.r)
		}
		for _, c := range chars[at+1 : end] {
			domain.WriteRune(c.r)
		}
		labels := strings.Split(domain.String(), ".")
		valid := local.Len() > 0 && !strings.HasPrefix(local.String(), ".") &&
			!strings.HasSuffix(local.String(), ".") && !strings.Contains(local.String(), "..") &&
			len(labels) >= 2
		if valid {
			for _, label := range labels {
				if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
					valid = false
				}
				for _, c := range label {
					if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
						valid = false
					}
				}
			}
			tld := labels[len(labels)-1]
			if len(tld) < 2 {
				valid = false
			}
			for _, c := range tld {
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
					valid = false
				}
			}
		}
		if valid {
			endByte := 0
			if end < len(chars) {
				endByte = chars[end].byte
			} else {
				last := chars[len(chars)-1]
				endByte = last.byte + len(string(last.r))
			}
			*out = append(*out, PiiFinding{Kind: PiiEmail, Start: chars[start].byte, End: endByte, Confidence: 0.95})
		}
	}
}

func classifyDigitRun(run string, digits []byte) (PiiKind, float64, bool) {
	if len(run) == 11 && run[3] == '-' && run[6] == '-' && len(digits) == 9 {
		area := int(digits[0]-'0')*100 + int(digits[1]-'0')*10 + int(digits[2]-'0')
		if area != 0 && area != 666 && area < 900 && string(digits[3:5]) != "00" && string(digits[5:9]) != "0000" {
			return PiiSSN, 0.85, true
		}
		return "", 0, false
	}
	if len(digits) >= 13 && len(digits) <= 19 && luhnValid(digits) {
		cardChars := true
		for _, c := range run {
			if !(c >= '0' && c <= '9' || c == ' ' || c == '-') {
				cardChars = false
			}
		}
		if cardChars {
			return PiiCreditCard, 0.95, true
		}
	}
	formatted := strings.ContainsAny(run, " -().")
	if formatted && (len(digits) == 10 || len(digits) == 11 && digits[0] == '1') {
		return PiiPhone, 0.6, true
	}
	return "", 0, false
}

func scanDigitRuns(chars []scanChar) []PiiFinding {
	isRunChar := func(c rune) bool {
		return c >= '0' && c <= '9' || c == ' ' || c == '-' || c == '(' || c == ')' || c == '.'
	}
	var out []PiiFinding
	for i := 0; i < len(chars); {
		if !(chars[i].r >= '0' && chars[i].r <= '9' || chars[i].r == '(') {
			i++
			continue
		}
		j := i
		lastDigit := -1
		for j < len(chars) && isRunChar(chars[j].r) {
			if chars[j].r >= '0' && chars[j].r <= '9' {
				lastDigit = j
			}
			j++
		}
		if lastDigit >= 0 {
			first := i
			for first <= lastDigit && !(chars[first].r >= '0' && chars[first].r <= '9') {
				first++
			}
			if first <= lastDigit {
				var run strings.Builder
				var digits []byte
				for _, c := range chars[first : lastDigit+1] {
					run.WriteRune(c.r)
					if c.r >= '0' && c.r <= '9' {
						digits = append(digits, byte(c.r))
					}
				}
				if len(digits) >= 7 {
					if kind, confidence, ok := classifyDigitRun(run.String(), digits); ok {
						out = append(out, PiiFinding{Kind: kind, Start: chars[first].byte, End: chars[lastDigit].byte + 1, Confidence: confidence})
					}
				}
			}
		}
		if j > i {
			i = j
		} else {
			i++
		}
	}
	return out
}

func kindIn(kind PiiKind, kinds []PiiKind) bool {
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// ScanText scans free text with every recognizer. Dry-run only:
// findings never include matched values and nothing is transformed.
func ScanText(text string) []PiiFinding { return ScanTextKinds(text, allPiiKinds) }

// ScanTextKinds scans free text with a configured recognizer subset.
func ScanTextKinds(text string, kinds []PiiKind) []PiiFinding {
	chars := scanChars(text)
	var out []PiiFinding
	if kindIn(PiiEmail, kinds) {
		scanEmails(chars, &out)
	}
	if kindIn(PiiCreditCard, kinds) || kindIn(PiiSSN, kinds) || kindIn(PiiPhone, kinds) {
		for _, f := range scanDigitRuns(chars) {
			if kindIn(f.Kind, kinds) {
				out = append(out, f)
			}
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Start != out[b].Start {
			return out[a].Start < out[b].Start
		}
		return out[a].End < out[b].End
	})
	return out
}

// ScanJSON inventories PII-bearing string fields in a JSON document.
// Object keys are traversed in sorted order for determinism; the
// document is never modified.
func ScanJSON(value any, kinds []PiiKind) []PiiFieldFinding {
	return scanJSON(value, kinds)
}

// ScanJSONKinds is a recognizer-subset scan of a JSON document: it
// returns the same findings and paths as ScanJSON restricted to the
// given kinds. An empty kinds slice produces no findings. Object keys
// are traversed in sorted order for determinism; the document is never
// modified.
func ScanJSONKinds(document any, kinds []PiiKind) []PiiFieldFinding {
	return scanJSON(document, kinds)
}

func scanJSON(value any, kinds []PiiKind) []PiiFieldFinding {
	var out []PiiFieldFinding
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch node := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(node))
			for k := range node {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				child := k
				if path != "" {
					child = path + "." + k
				}
				walk(node[k], child)
			}
		case []any:
			for i, item := range node {
				walk(item, fmt.Sprintf("%s[%d]", path, i))
			}
		case string:
			for _, f := range ScanTextKinds(node, kinds) {
				out = append(out, PiiFieldFinding{Path: path, Kind: f.Kind, Start: f.Start, End: f.End, Confidence: f.Confidence})
			}
		}
	}
	walk(value, "")
	return out
}

// ScanCase is one labeled evaluation case; Text must be synthetic or
// authorized fixture data, never real customer data.
type ScanCase struct {
	Text     string
	Expected []PiiKind
}

// ScanEvaluation aggregates per-kind multiset counts over ScanCases.
// Precision and recall are vacuously 1.0 when their denominator is 0.
type ScanEvaluation struct {
	Cases          int
	TruePositives  int
	FalsePositives int
	FalseNegatives int
	Precision      float64
	Recall         float64
}

// EvaluateScan measures ScanText against labeled cases. It reports how
// the shipped recognizers do on the caller's fixtures; it is not a
// general detection-quality claim.
func EvaluateScan(cases []ScanCase) ScanEvaluation {
	tp, fp, fn := 0, 0, 0
	for _, c := range cases {
		detected := ScanText(c.Text)
		for _, kind := range allPiiKinds {
			detectedCount, expectedCount := 0, 0
			for _, f := range detected {
				if f.Kind == kind {
					detectedCount++
				}
			}
			for _, k := range c.Expected {
				if k == kind {
					expectedCount++
				}
			}
			if detectedCount < expectedCount {
				tp += detectedCount
				fn += expectedCount - detectedCount
			} else {
				tp += expectedCount
				fp += detectedCount - expectedCount
			}
		}
	}
	precision := 1.0
	if tp+fp > 0 {
		precision = float64(tp) / float64(tp+fp)
	}
	recall := 1.0
	if tp+fn > 0 {
		recall = float64(tp) / float64(tp+fn)
	}
	return ScanEvaluation{
		Cases: len(cases), TruePositives: tp, FalsePositives: fp,
		FalseNegatives: fn, Precision: precision, Recall: recall,
	}
}

var protectedPrefixes = []string{
	"tc:v1:", LocalEnvelopePrefix, TokenPrefix, ExpiringTokenPrefix,
	PseudonymPrefix, BlindIndexPrefix,
}

func isProtectedValue(text string) bool {
	for _, prefix := range protectedPrefixes {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}

// PostureReport is a data-posture summary over a caller-supplied JSON
// document: string field count, already-protected count, and plaintext
// PII findings (paths and kinds only, never values). Server-side
// key/policy posture is out of scope here.
type PostureReport struct {
	StringFields    int
	ProtectedFields int
	UnprotectedPII  []PiiFieldFinding
}

// ProtectedRatio is the fraction of string fields already protected;
// 1 when the document has no string fields.
func (r PostureReport) ProtectedRatio() float64 {
	if r.StringFields == 0 {
		return 1
	}
	return float64(r.ProtectedFields) / float64(r.StringFields)
}

// PostureJSON builds a PostureReport. Protected-form fields are not
// scanned, so ciphertext is never mistaken for plaintext PII.
func PostureJSON(value any) PostureReport {
	var report PostureReport
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch node := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(node))
			for k := range node {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				child := k
				if path != "" {
					child = path + "." + k
				}
				walk(node[k], child)
			}
		case []any:
			for i, item := range node {
				walk(item, fmt.Sprintf("%s[%d]", path, i))
			}
		case string:
			report.StringFields++
			if isProtectedValue(node) {
				report.ProtectedFields++
			} else {
				for _, f := range ScanText(node) {
					report.UnprotectedPII = append(report.UnprotectedPII, PiiFieldFinding{
						Path: path, Kind: f.Kind, Start: f.Start, End: f.End, Confidence: f.Confidence,
					})
				}
			}
		}
	}
	walk(value, "")
	return report
}

// RemediationAction is one recommended remediation for an unprotected
// PII field: path, kind, and transform name only, never the value.
type RemediationAction struct {
	Path       string
	Kind       PiiKind
	Action     string
	Reversible bool
}

func recommendedAction(kind PiiKind) (string, bool) {
	switch kind {
	case PiiCreditCard:
		return "tokenize", true
	case PiiSSN:
		return "encrypt", true
	case PiiEmail:
		return "pseudonymize", false
	case PiiPhone:
		return "mask", false
	}
	return "", false
}

// RemediationPlan builds an auditable plan from a document's posture.
// Recommended defaults: cards tokenized, SSNs encrypted, emails
// pseudonymized, phones masked. Callers own the final policy decision;
// this is a plan, never an applied change.
func RemediationPlan(value any) []RemediationAction {
	var plan []RemediationAction
	for _, finding := range PostureJSON(value).UnprotectedPII {
		action, reversible := recommendedAction(finding.Kind)
		plan = append(plan, RemediationAction{
			Path: finding.Path, Kind: finding.Kind, Action: action, Reversible: reversible,
		})
	}
	return plan
}

// LineageEntry is one data-lineage entry (POST-002): a PII-bearing
// field path, its kind, the evidence basis, and the recommended
// transform. Carries paths, kinds and action names only — never values.
type LineageEntry struct {
	Path       string
	Kind       PiiKind
	Basis      string
	Action     string
	Reversible bool
}

func lineageLeafName(path string) string {
	leaf := path
	if idx := strings.LastIndex(leaf, "."); idx >= 0 {
		leaf = leaf[idx+1:]
	}
	if idx := strings.Index(leaf, "["); idx >= 0 {
		leaf = leaf[:idx]
	}
	return leaf
}

// DataLineage builds a data-lineage / field-policy map for a document
// (POST-002) from non-sensitive metadata. Content findings outrank
// field-name hints: a path with content kinds gets no name entry, and
// already-protected string fields are omitted entirely. Fields with
// neither content nor name evidence are omitted. Entries are sorted
// by path, then kind. Server-side field-policy mapping is out of
// scope for this SDK helper.
func DataLineage(document any) []LineageEntry {
	content := make(map[string][]PiiKind)
	for _, finding := range PostureJSON(document).UnprotectedPII {
		kinds := content[finding.Path]
		found := false
		for _, k := range kinds {
			if k == finding.Kind {
				found = true
				break
			}
		}
		if !found {
			content[finding.Path] = append(kinds, finding.Kind)
		}
	}
	var out []LineageEntry
	for path, kinds := range content {
		for _, kind := range kinds {
			action, reversible := recommendedAction(kind)
			out = append(out, LineageEntry{
				Path: path, Kind: kind, Basis: "content", Action: action, Reversible: reversible,
			})
		}
	}
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch node := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(node))
			for k := range node {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				child := k
				if path != "" {
					child = path + "." + k
				}
				walk(node[k], child)
			}
		case []any:
			for i, item := range node {
				walk(item, fmt.Sprintf("%s[%d]", path, i))
			}
		case string:
			if isProtectedValue(node) {
				return
			}
			if _, hasContent := content[path]; hasContent {
				return
			}
			if kind, ok := ClassifyFieldName(lineageLeafName(path)); ok {
				action, reversible := recommendedAction(kind)
				out = append(out, LineageEntry{
					Path: path, Kind: kind, Basis: "name", Action: action, Reversible: reversible,
				})
			}
		default:
			if path == "" {
				return
			}
			if _, hasContent := content[path]; hasContent {
				return
			}
			if kind, ok := ClassifyFieldName(lineageLeafName(path)); ok {
				action, reversible := recommendedAction(kind)
				out = append(out, LineageEntry{
					Path: path, Kind: kind, Basis: "name", Action: action, Reversible: reversible,
				})
			}
		}
	}
	walk(document, "")
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return string(out[i].Kind) < string(out[j].Kind)
	})
	return out
}

// ReviewDecision is one human reviewer's decision on a scan finding
// (DISC-003).
type ReviewDecision int

const (
	ReviewConfirm ReviewDecision = iota
	ReviewReject
	ReviewPending
)

// ScanReview is the outcome of applying human review to scan findings:
// the confirmed findings, plus counts of the rejected and pending ones.
type ScanReview struct {
	Confirmed []PiiFieldFinding
	Rejected  int
	Pending   int
}

// ReviewScanFindings applies human review decisions to scan findings
// (DISC-003 human review). A human supplies one decision per finding:
// decisions is parallel to findings, so decision i applies to finding
// i, and a length mismatch is an error, as is any decision value
// outside ReviewConfirm, ReviewReject, and ReviewPending. Only
// confirmed findings should flow into remediation (e.g. a
// RemediationPlan-style follow-up); they are returned in their
// original order, while rejected and pending findings are reported as
// counts only. This records and applies decisions — it does not make
// them, and nothing is transformed automatically. It is a pure
// function and does not mutate its inputs.
func ReviewScanFindings(findings []PiiFieldFinding, decisions []ReviewDecision) (ScanReview, error) {
	if len(findings) != len(decisions) {
		return ScanReview{}, fmt.Errorf("review decisions (%d) must match findings (%d) one-to-one", len(decisions), len(findings))
	}
	review := ScanReview{Confirmed: make([]PiiFieldFinding, 0, len(findings))}
	for i, decision := range decisions {
		switch decision {
		case ReviewConfirm:
			review.Confirmed = append(review.Confirmed, findings[i])
		case ReviewReject:
			review.Rejected++
		case ReviewPending:
			review.Pending++
		default:
			return ScanReview{}, fmt.Errorf("invalid review decision %d at index %d", int(decision), i)
		}
	}
	return review, nil
}

type PromptAction string

const (
	PromptLeave        PromptAction = "leave"
	PromptRedact       PromptAction = "redact"
	PromptMask         PromptAction = "mask"
	PromptPseudonymize PromptAction = "pseudonymize"
)

// PromptPolicy is the per-kind prompt protection policy.
type PromptPolicy struct {
	Email      PromptAction
	CreditCard PromptAction
	SSN        PromptAction
	Phone      PromptAction
}

// DefaultPromptPolicy pseudonymizes emails, redacts cards and SSNs,
// and masks phones.
func DefaultPromptPolicy() PromptPolicy {
	return PromptPolicy{
		Email: PromptPseudonymize, CreditCard: PromptRedact,
		SSN: PromptRedact, Phone: PromptMask,
	}
}

func (p PromptPolicy) actionFor(kind PiiKind) PromptAction {
	switch kind {
	case PiiEmail:
		return p.Email
	case PiiCreditCard:
		return p.CreditCard
	case PiiSSN:
		return p.SSN
	case PiiPhone:
		return p.Phone
	}
	return PromptLeave
}

// ProtectedText is the result of ProtectText: transformed text plus
// findings whose spans refer to the original text.
type ProtectedText struct {
	Text     string
	Findings []PiiFinding
}

// ProtectText inspects prompt text and applies policy transformations.
// Pseudonyms are scoped "{context}:{kind}", so a conversation ID as
// context yields conversation-scoped pseudonyms. This reduces
// exposure but cannot guarantee a prompt is free of sensitive data:
// recognizers miss unformatted values and free-form secrets.
func ProtectText(text string, policy PromptPolicy, pseudonymKey []byte, context string) (ProtectedText, error) {
	findings := ScanText(text)
	output := text
	appliedFrom := len(text) + 1
	for i := len(findings) - 1; i >= 0; i-- {
		finding := findings[i]
		if finding.End > appliedFrom {
			continue
		}
		span := text[finding.Start:finding.End]
		var replacement string
		switch policy.actionFor(finding.Kind) {
		case PromptLeave:
			continue
		case PromptRedact:
			replacement = Redact(span)
		case PromptMask:
			replacement = MaskLast(span, 4)
		case PromptPseudonymize:
			if pseudonymKey == nil {
				return ProtectedText{}, fmt.Errorf("pseudonymize prompt action requires a dedicated pseudonym key")
			}
			value, err := Pseudonymize(pseudonymKey, context+":"+string(finding.Kind), span)
			if err != nil {
				return ProtectedText{}, err
			}
			replacement = value
		default:
			return ProtectedText{}, fmt.Errorf("unknown prompt action %q", policy.actionFor(finding.Kind))
		}
		output = output[:finding.Start] + replacement + output[finding.End:]
		appliedFrom = finding.Start
	}
	return ProtectedText{Text: output, Findings: findings}, nil
}

// ProtectionEvaluation aggregates missed and left-exposed counts over
// ScanCases run through ProtectText.
type ProtectionEvaluation struct {
	Cases       int
	Expected    int
	Missed      int
	LeftExposed int
	Recall      float64
}

// EvaluateProtection is the AI-007 evaluation of missed entities
// against caller-labeled synthetic fixtures: it runs ProtectText on
// each case and compares the findings per kind against the expected
// kinds. Expected counts every expected entity, Missed counts, per
// kind, how many expected entities the recognizers did not detect,
// and LeftExposed counts findings whose policy action is Leave.
// Recall is 1.0 when Expected is 0, otherwise
// (Expected-Missed)/Expected. This measures these recognizers and
// this policy only; it is not a general privacy claim. A shipped
// adversarial corpus (malicious prompts and documents,
// compromised-agent output, and model-generated text) is asserted
// through this helper by every SDK's conformance suite; see
// docs/protection-benchmark.md.
func EvaluateProtection(cases []ScanCase, policy PromptPolicy, pseudonymKey []byte, context string) (ProtectionEvaluation, error) {
	evaluation := ProtectionEvaluation{Cases: len(cases), Recall: 1.0}
	for _, c := range cases {
		protected, err := ProtectText(c.Text, policy, pseudonymKey, context)
		if err != nil {
			return ProtectionEvaluation{}, err
		}
		evaluation.Expected += len(c.Expected)
		for _, kind := range allPiiKinds {
			expectedCount, detectedCount := 0, 0
			for _, k := range c.Expected {
				if k == kind {
					expectedCount++
				}
			}
			for _, f := range protected.Findings {
				if f.Kind == kind {
					detectedCount++
				}
			}
			if expectedCount > detectedCount {
				evaluation.Missed += expectedCount - detectedCount
			}
		}
		for _, f := range protected.Findings {
			if policy.actionFor(f.Kind) == PromptLeave {
				evaluation.LeftExposed++
			}
		}
	}
	if evaluation.Expected > 0 {
		evaluation.Recall = float64(evaluation.Expected-evaluation.Missed) / float64(evaluation.Expected)
	}
	return evaluation, nil
}

// ProtectionEvent is one redacted protection event (AI-007): how many
// findings of one kind a policy action was applied to. Counts only —
// an event never carries a value, span, path, or text, so event
// summaries are safe to log and export where the protected content
// itself is not.
type ProtectionEvent struct {
	Kind   PiiKind
	Action PromptAction
	Count  int
}

// ProtectionEvents summarizes findings as redacted protection events
// (AI-007 event tracking): one entry per kind present in kinds, in
// canonical kind order, with the policy's action for that kind and
// the count. Callers pass the kinds of their ProtectText or
// ProtectJSONDataset findings; nothing about the findings beyond kind
// is read, so no value can leak into the summary. This tracks what
// the policy did; it does not evaluate detection quality (see
// EvaluateProtection).
func ProtectionEvents(kinds []PiiKind, policy PromptPolicy) []ProtectionEvent {
	var events []ProtectionEvent
	for _, kind := range allPiiKinds {
		count := 0
		for _, k := range kinds {
			if k == kind {
				count++
			}
		}
		if count == 0 {
			continue
		}
		events = append(events, ProtectionEvent{
			Kind:   kind,
			Action: policy.actionFor(kind),
			Count:  count,
		})
	}
	return events
}

// ProtectedDataset is the result of ProtectJSONDataset: the transformed
// document plus every finding, whose paths and spans mirror ScanJSON.
type ProtectedDataset struct {
	Document any
	Findings []PiiFieldFinding
}

// ProtectJSONDataset applies training-dataset masking/pseudonymization
// (AI-006) to a JSON document: it deep-copies the document and runs
// ProtectText on every string value in the copy, so the input document
// is never mutated. One context covers the whole dataset, so passing
// the same context for a dataset gives consistent pseudonyms for the
// same value across records. Object keys are walked in sorted order,
// matching ScanJSON, so findings are deterministic; each finding's
// Path is the dotted path ScanJSON would report ("a.b", "a[0].b") and
// its span and confidence are relative to the string it was found in.
// Detection cannot guarantee complete privacy: recognizers miss
// values (for example unformatted phone numbers and free-form
// secrets), so findings are not proof the output is free of sensitive
// data. This transforms data; it does not approve any export or other
// use of the protected dataset.
func ProtectJSONDataset(document any, policy PromptPolicy, pseudonymKey []byte, context string) (ProtectedDataset, error) {
	var findings []PiiFieldFinding
	var walk func(v any, path string) (any, error)
	walk = func(v any, path string) (any, error) {
		switch node := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(node))
			for k := range node {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			out := make(map[string]any, len(node))
			for _, k := range keys {
				child := k
				if path != "" {
					child = path + "." + k
				}
				sub, err := walk(node[k], child)
				if err != nil {
					return nil, err
				}
				out[k] = sub
			}
			return out, nil
		case []any:
			out := make([]any, len(node))
			for i, item := range node {
				sub, err := walk(item, fmt.Sprintf("%s[%d]", path, i))
				if err != nil {
					return nil, err
				}
				out[i] = sub
			}
			return out, nil
		case string:
			protected, err := ProtectText(node, policy, pseudonymKey, context)
			if err != nil {
				return nil, err
			}
			for _, f := range protected.Findings {
				findings = append(findings, PiiFieldFinding{
					Path: path, Kind: f.Kind, Start: f.Start, End: f.End, Confidence: f.Confidence,
				})
			}
			return protected.Text, nil
		default:
			return v, nil
		}
	}
	transformed, err := walk(document, "")
	if err != nil {
		return ProtectedDataset{}, err
	}
	return ProtectedDataset{Document: transformed, Findings: findings}, nil
}

// ProtectToolCalls protects tool-call inputs and outputs (AI-004):
// applies the ProtectJSONDataset policy pipeline to a tool-call
// payload, whose inputs and outputs mix structured JSON (for
// example Anthropic-style input) with JSON-encoded argument strings
// (for example OpenAI-style arguments) and plain-text results.
// Stringified arguments are protected as text: every replacement
// the policy produces (pseudonym tokens, masks, redactions) is
// free of characters that would need JSON escaping, so the string
// stays valid JSON and every byte outside the replaced spans —
// including numeric literals — is preserved exactly. Findings for
// a stringified field are reported at the field's path with spans
// in the raw string. The input is never mutated. This transforms
// data in the client; it does not enforce anything at a gateway,
// and recognizers miss values (unformatted phone numbers,
// free-form secrets), so review findings before use.
func ProtectToolCalls(document any, policy PromptPolicy, pseudonymKey []byte, context string) (ProtectedDataset, error) {
	return ProtectJSONDataset(document, policy, pseudonymKey, context)
}

// TransformJSON protects one selected string field in a JSON document.
// The dotted selector traverses objects only and rejects wildcards,
// indexes, empty segments, and control characters.
func (c *Client) TransformJSON(ns, key string, document map[string]any, path string, aad []byte, method TransformMethod, pseudonymKey []byte) (TransformOutput, error) {
	segments := strings.Split(path, ".")
	if len(segments) == 0 || len(segments) > 16 {
		return TransformOutput{}, fmt.Errorf("JSON selector must contain 1 to 16 segments")
	}
	for _, segment := range segments {
		if segment == "" || strings.ContainsAny(segment, "*[]$") || strings.IndexFunc(segment, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return TransformOutput{}, fmt.Errorf("unsafe JSON selector segment %q", segment)
		}
	}
	current := document
	for _, segment := range segments[:len(segments)-1] {
		next, ok := current[segment].(map[string]any)
		if !ok {
			return TransformOutput{}, fmt.Errorf("JSON selector segment %q does not select an object field", segment)
		}
		current = next
	}
	leaf := segments[len(segments)-1]
	raw, ok := current[leaf]
	if !ok {
		return TransformOutput{}, fmt.Errorf("JSON selector field %q not found", leaf)
	}
	text, ok := raw.(string)
	if !ok {
		return TransformOutput{}, fmt.Errorf("JSON selector field %q is not a string", leaf)
	}
	output, err := c.Transform(ns, key, []byte(text), aad, method, pseudonymKey)
	if err != nil {
		return TransformOutput{}, err
	}
	current[leaf] = output.Value
	return output, nil
}

// SyntheticData is a deterministic fixture generator for non-production
// tests. It uses reserved example ranges only.
type SyntheticData struct{ state uint64 }

var syntheticFirst = []string{"Ada", "Alan", "Grace", "Edsger", "Radia", "Donald", "Barbara", "Linus"}
var syntheticLast = []string{"Lovelace", "Turing", "Hopper", "Dijkstra", "Perlman", "Knuth", "Liskov", "Torvalds"}

func NewSyntheticData(seed uint64) *SyntheticData {
	return &SyntheticData{state: seed ^ 0x9e3779b97f4a7c15}
}

var productionEnvTokens = map[string]bool{"live": true, "prd": true, "prod": true, "production": true}

// NewSyntheticDataForEnvironment creates a generator only for a declared
// non-production environment. The name is lowercased and split on
// non-alphanumeric characters; any prod/production/live/prd token is
// rejected, so `prod-eu-1` fails while `nonprod` passes.
func NewSyntheticDataForEnvironment(seed uint64, environment string) (*SyntheticData, error) {
	if strings.TrimSpace(environment) == "" {
		return nil, fmt.Errorf("environment must be declared for synthetic data")
	}
	tokens := strings.FieldsFunc(strings.ToLower(environment), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	for _, token := range tokens {
		if productionEnvTokens[token] {
			return nil, fmt.Errorf("synthetic data is not allowed in production environments")
		}
	}
	return NewSyntheticData(seed), nil
}

func (g *SyntheticData) next() uint64 {
	g.state += 0x9e3779b97f4a7c15
	z := g.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (g *SyntheticData) Email() string {
	return fmt.Sprintf("user%d@example.invalid", g.next()%1_000_000)
}

func (g *SyntheticData) PersonName() string {
	return syntheticFirst[g.next()%8] + " " + syntheticLast[g.next()%8]
}

func (g *SyntheticData) TestCard() string {
	digits := []byte("411111")
	for i := 0; i < 9; i++ {
		digits = append(digits, byte('0'+g.next()%10))
	}
	sum := 0
	for i, d := range reverseBytes(digits) {
		v := int(d - '0')
		if i%2 == 0 {
			v *= 2
			if v > 9 {
				v -= 9
			}
		}
		sum += v
	}
	return string(append(digits, byte('0'+(10-sum%10)%10)))
}

func reverseBytes(in []byte) []byte {
	out := append([]byte(nil), in...)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (g *SyntheticData) Token() string { return fmt.Sprintf("%016x%016x", g.next(), g.next()) }

func (g *SyntheticData) Record() map[string]string {
	return map[string]string{
		"name":  g.PersonName(),
		"email": g.Email(),
		"card":  g.TestCard(),
		"token": g.Token(),
	}
}

// Encrypt performs a remote encrypt; ciphertext is the opaque tc:v1: text.
func (c *Client) Encrypt(ns, key string, plaintext, aad []byte) (string, uint32, error) {
	var out struct {
		Ciphertext string `json:"ciphertext"`
		KeyVersion uint32 `json:"key_version"`
	}
	body := map[string]any{"plaintext": b64(plaintext), "aad": optB64(aad)}
	if err := c.post(nsKey(ns, key, "/encrypt"), body, &out); err != nil {
		return "", 0, err
	}
	return out.Ciphertext, out.KeyVersion, nil
}

// Decrypt performs a remote decrypt of a tc:v1: ciphertext.
func (c *Client) Decrypt(ns, key, ciphertext string, aad []byte, keyVersion *uint32) ([]byte, error) {
	var out struct {
		Plaintext string `json:"plaintext"`
	}
	body := map[string]any{"ciphertext": ciphertext, "aad": optB64(aad), "key_version": keyVersion}
	if err := c.post(nsKey(ns, key, "/decrypt"), body, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Plaintext)
}

func cacheID(ns, key string, aad []byte) string {
	return ns + "\x00" + key + "\x00" + b64(aad)
}

func (c *Client) cacheGet(id string) (cachedDEK, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.cache[id]
	if !ok {
		return cachedDEK{}, false
	}
	if time.Now().After(e.expiresAt) {
		for i := range e.plaintext {
			e.plaintext[i] = 0
		}
		delete(c.cache, id)
		return cachedDEK{}, false
	}
	cp := cachedDEK{version: e.version, wrapped: e.wrapped, expiresAt: e.expiresAt}
	cp.plaintext = append([]byte(nil), e.plaintext...)
	return cp, true
}

func (c *Client) cachePut(id string, e cachedDEK) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cache) >= c.max {
		if _, exists := c.cache[id]; !exists {
			var oldestK string
			var oldest time.Time
			first := true
			for k, v := range c.cache {
				if first || v.expiresAt.Before(oldest) {
					oldestK, oldest, first = k, v.expiresAt, false
				}
			}
			if old := c.cache[oldestK]; old.plaintext != nil {
				for i := range old.plaintext {
					old.plaintext[i] = 0
				}
			}
			delete(c.cache, oldestK)
		}
	}
	c.cache[id] = e
}

func (c *Client) dataKey(ns, key string, aad []byte) (cachedDEK, error) {
	id := cacheID(ns, key, aad)
	if hit, ok := c.cacheGet(id); ok {
		return hit, nil
	}
	var out struct {
		PlaintextKey *string `json:"plaintext_key"`
		WrappedKey   string  `json:"wrapped_key"`
		KeyVersion   uint32  `json:"key_version"`
	}
	body := map[string]any{"key_bits": 256, "aad": optB64(aad), "return_plaintext": true}
	if err := c.post(nsKey(ns, key, "/datakey"), body, &out); err != nil {
		return cachedDEK{}, err
	}
	if out.PlaintextKey == nil {
		return cachedDEK{}, fmt.Errorf("vault withheld plaintext data key")
	}
	raw, err := base64.StdEncoding.DecodeString(*out.PlaintextKey)
	if err != nil {
		return cachedDEK{}, err
	}
	if len(raw) != 32 {
		return cachedDEK{}, fmt.Errorf("data key is not 32 bytes")
	}
	e := cachedDEK{plaintext: raw, wrapped: out.WrappedKey, version: out.KeyVersion, expiresAt: time.Now().Add(c.ttl)}
	c.cachePut(id, e)
	return e, nil
}

func (c *Client) unwrap(ns, key, wrapped string, aad []byte, version uint32) ([]byte, error) {
	var out struct {
		PlaintextKey string `json:"plaintext_key"`
	}
	body := map[string]any{"wrapped_key": wrapped, "aad": optB64(aad), "key_version": version}
	if err := c.post(nsKey(ns, key, "/datakey/decrypt"), body, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.PlaintextKey)
}

func localAAD(ns, key string, aad []byte) []byte {
	var v []byte
	v = append(v, localAADDomain...)
	v = append(v, 0)
	v = append(v, ns...)
	v = append(v, 0)
	v = append(v, key...)
	v = append(v, 0)
	v = append(v, aad...)
	return v
}

func sealLocal(dek []byte, ns, key string, plaintext, aad []byte, wrapped string, version uint32) (string, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, localAAD(ns, key, aad))
	return LocalEnvelopePrefix + strconv.Itoa(int(version)) + ":" +
		base64.RawURLEncoding.EncodeToString([]byte(wrapped)) + ":" +
		base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openLocal(dek []byte, ns, key string, sealed, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nsLen := gcm.NonceSize()
	if len(sealed) < nsLen+16 {
		return nil, fmt.Errorf("sealed payload too short")
	}
	return gcm.Open(nil, sealed[:nsLen], sealed[nsLen:], localAAD(ns, key, aad))
}

func envelopeToToken(envelope string) (string, error) {
	rest, ok := strings.CutPrefix(envelope, LocalEnvelopePrefix)
	if !ok {
		return "", fmt.Errorf("not a tcsdk:v1 envelope")
	}
	return TokenPrefix + rest, nil
}

func envelopeToExpiringToken(envelope string) (string, error) {
	rest, ok := strings.CutPrefix(envelope, LocalEnvelopePrefix)
	if !ok {
		return "", fmt.Errorf("not a tcsdk:v1 envelope")
	}
	return ExpiringTokenPrefix + rest, nil
}

func tokenToEnvelope(token string) (string, error) {
	rest, ok := strings.CutPrefix(token, TokenPrefix)
	if !ok {
		rest, ok = strings.CutPrefix(token, ExpiringTokenPrefix)
	}
	if !ok {
		return "", fmt.Errorf("not a tctok:v1 token")
	}
	return LocalEnvelopePrefix + rest, nil
}

// TokenInfo is metadata parsed from a token without decrypting it.
type TokenInfo struct {
	KeyVersion uint32
	Expiring   bool
}

// ParseToken validates a tctok:v1: or tctokexp:v1: token's structure.
// The expiry instant is inside the authenticated payload, so this
// only reports whether the token carries one.
func ParseToken(token string) (TokenInfo, error) {
	rest, expiring := "", false
	if r, ok := strings.CutPrefix(token, ExpiringTokenPrefix); ok {
		rest, expiring = r, true
	} else if r, ok := strings.CutPrefix(token, TokenPrefix); ok {
		rest = r
	} else {
		return TokenInfo{}, fmt.Errorf("not a tctok:v1 token")
	}
	parts := strings.Split(rest, ":")
	if len(parts) != 3 {
		return TokenInfo{}, fmt.Errorf("malformed tctok:v1 token")
	}
	version, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return TokenInfo{}, fmt.Errorf("bad key_version in token")
	}
	for _, segment := range parts[1:] {
		decoded, err := base64.RawURLEncoding.DecodeString(segment)
		if segment == "" || err != nil || len(decoded) == 0 {
			return TokenInfo{}, fmt.Errorf("malformed segment in token")
		}
	}
	return TokenInfo{KeyVersion: uint32(version), Expiring: expiring}, nil
}

func expiryPayload(expiresAtUnix uint64, value string) string {
	return fmt.Sprintf("exp:%d\n%s", expiresAtUnix, value)
}

func parseExpiryInstant(payload string) (uint64, error) {
	header, _, ok := strings.Cut(payload, "\n")
	if !ok {
		return 0, fmt.Errorf("malformed expiring token")
	}
	digits, ok := strings.CutPrefix(header, "exp:")
	if !ok {
		return 0, fmt.Errorf("malformed expiring token")
	}
	expires, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("malformed expiring token")
	}
	return expires, nil
}

func checkExpiryPayload(payload string, nowUnix uint64) (string, error) {
	expires, err := parseExpiryInstant(payload)
	if err != nil {
		return "", err
	}
	if nowUnix > expires {
		return "", fmt.Errorf("token has expired")
	}
	_, value, _ := strings.Cut(payload, "\n")
	return value, nil
}

// Tokenize returns a tctok:v1: token backed by local envelope encryption.
// Random nonces make repeated tokenization of the same value distinct.
func (c *Client) Tokenize(ns, key, value string, aad []byte) (string, error) {
	envelope, err := c.EncryptLocal(ns, key, []byte(value), aad)
	if err != nil {
		return "", err
	}
	return envelopeToToken(envelope)
}

// TokenizeWithExpiry tokenizes with an authenticated expiry (Unix
// seconds) inside the encrypted payload, so it cannot be extended by
// tampering with the token text.
func (c *Client) TokenizeWithExpiry(ns, key, value string, aad []byte, expiresAtUnix uint64) (string, error) {
	envelope, err := c.EncryptLocal(ns, key, []byte(expiryPayload(expiresAtUnix, value)), aad)
	if err != nil {
		return "", err
	}
	return envelopeToExpiringToken(envelope)
}

// Detokenize reverses Tokenize and TokenizeWithExpiry; expiring
// tokens are rejected after their authenticated expiry. Gate it with
// the same vault policy discipline as decrypt; tokens are not anonymous.
func (c *Client) Detokenize(ns, key, token string, aad []byte) (string, error) {
	info, err := ParseToken(token)
	if err != nil {
		return "", err
	}
	envelope, err := tokenToEnvelope(token)
	if err != nil {
		return "", err
	}
	plaintext, err := c.DecryptLocal(ns, key, envelope, aad)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(plaintext) {
		return "", fmt.Errorf("detokenized value is not valid UTF-8")
	}
	if info.Expiring {
		return checkExpiryPayload(string(plaintext), uint64(time.Now().Unix()))
	}
	return string(plaintext), nil
}

// TokenInspection is an expiry-aware view of a token (TOK-002
// expiry-aware listing/inspection). It never carries the token's
// value. ExpiresAtUnix is nil for non-expiring tokens.
type TokenInspection struct {
	KeyVersion    uint32
	Expiring      bool
	ExpiresAtUnix *uint64
	Expired       bool
}

// InspectToken inspects a token's version and expiry without
// returning its value (TOK-002 expiry-aware listing/inspection).
// Inspection never returns the token's value; expired tokens are
// reported with Expired=true, not rejected. KeyVersion and Expiring
// come from ParseToken without decryption, so non-expiring tokens
// are not decrypted. Only expiring tokens are decrypted, to read
// the authenticated expiry header; unlike Detokenize, an expired
// token does not cause an error.
func (c *Client) InspectToken(ns, key, token string, aad []byte) (TokenInspection, error) {
	info, err := ParseToken(token)
	if err != nil {
		return TokenInspection{}, err
	}
	if !info.Expiring {
		return TokenInspection{KeyVersion: info.KeyVersion, Expiring: false, Expired: false}, nil
	}
	envelope, err := tokenToEnvelope(token)
	if err != nil {
		return TokenInspection{}, err
	}
	plaintext, err := c.DecryptLocal(ns, key, envelope, aad)
	if err != nil {
		return TokenInspection{}, err
	}
	if !utf8.Valid(plaintext) {
		return TokenInspection{}, fmt.Errorf("detokenized value is not valid UTF-8")
	}
	expiresAtUnix, err := parseExpiryInstant(string(plaintext))
	if err != nil {
		return TokenInspection{}, err
	}
	return TokenInspection{
		KeyVersion:    info.KeyVersion,
		Expiring:      true,
		ExpiresAtUnix: &expiresAtUnix,
		Expired:       uint64(time.Now().Unix()) > expiresAtUnix,
	}, nil
}

// InspectTokens inspects each token in order (TOK-002 expiry-aware
// listing/inspection) and returns one TokenInspection per token.
// The first inspection error aborts the listing.
func (c *Client) InspectTokens(ns, key string, tokens []string, aad []byte) ([]TokenInspection, error) {
	out := make([]TokenInspection, 0, len(tokens))
	for _, token := range tokens {
		inspection, err := c.InspectToken(ns, key, token, aad)
		if err != nil {
			return nil, err
		}
		out = append(out, inspection)
	}
	return out, nil
}

// EncryptLocal encrypts locally under a cached vault data key.
func (c *Client) EncryptLocal(ns, key string, plaintext, aad []byte) (string, error) {
	dek, err := c.dataKey(ns, key, aad)
	if err != nil {
		return "", err
	}
	return sealLocal(dek.plaintext, ns, key, plaintext, aad, dek.wrapped, dek.version)
}

// DecryptLocal decrypts a tcsdk:v1: envelope, unwrapping its DEK if uncached.
func (c *Client) DecryptLocal(ns, key, envelope string, aad []byte) ([]byte, error) {
	rest, ok := strings.CutPrefix(envelope, LocalEnvelopePrefix)
	if !ok {
		return nil, fmt.Errorf("not a tcsdk:v1 envelope")
	}
	parts := strings.Split(rest, ":")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed tcsdk:v1 envelope")
	}
	version64, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return nil, fmt.Errorf("bad key_version in envelope")
	}
	wrappedRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	wrapped := string(wrappedRaw)
	sealed, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	id := cacheID(ns, key, aad)
	if hit, ok := c.cacheGet(id); ok && hit.wrapped == wrapped {
		return openLocal(hit.plaintext, ns, key, sealed, aad)
	}
	dek, err := c.unwrap(ns, key, wrapped, aad, uint32(version64))
	if err != nil {
		return nil, err
	}
	if len(dek) != 32 {
		return nil, fmt.Errorf("unwrapped key is not 32 bytes")
	}
	c.cachePut(id, cachedDEK{plaintext: append([]byte(nil), dek...), wrapped: wrapped, version: uint32(version64), expiresAt: time.Now().Add(c.ttl)})
	return openLocal(dek, ns, key, sealed, aad)
}
