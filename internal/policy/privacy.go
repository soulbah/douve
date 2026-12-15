package policy

import (
	"encoding/base64"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

const pseudonymKeyEnv = "DOUVE_PSEUDONYM_KEY"

var privacyField = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,127}$`)

func sameEnvName(a, b string) bool {
	return a == b || runtime.GOOS == "windows" && strings.EqualFold(a, b)
}

// PseudonymKeyConflicts prevents the dedicated host key or its copies from
// being used as another host-provided credential, even without a privacy policy.
func PseudonymKeyConflicts(name, credential string, host []string) bool {
	if sameEnvName(name, pseudonymKeyEnv) {
		return true
	}
	if credential == "" {
		return false
	}
	for _, entry := range host {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || !sameEnvName(key, pseudonymKeyEnv) || value == "" {
			continue
		}
		if strings.Contains(credential, value) {
			return true
		}
		if raw, err := base64.StdEncoding.Strict().DecodeString(value); err == nil && len(raw) == 32 &&
			strings.Contains(credential, string(raw)) {
			return true
		}
	}
	return false
}

// Privacy describes optional, exact-name protections for every tool result.
type Privacy struct {
	AllowFields     []string
	MaskFields      []string
	PseudonymFields []string
	PseudonymKey    []byte
	Project         bool
}

func (c *Config) parsePrivacy(value any) bool {
	if value == nil {
		return true
	}
	m, ok := object(value, "allow_fields", "mask_fields", "pseudonym_fields")
	if !ok || len(m) == 0 {
		return false
	}
	for _, item := range []struct {
		name string
		dst  *[]string
	}{
		{"allow_fields", &c.privacy.AllowFields},
		{"mask_fields", &c.privacy.MaskFields},
		{"pseudonym_fields", &c.privacy.PseudonymFields},
	} {
		if raw, present := m[item.name]; present {
			*item.dst, ok = stringList(raw, privacyField.MatchString)
			if !ok || len(*item.dst) == 0 || len(*item.dst) > 64 {
				return false
			}
			if item.name == "allow_fields" {
				c.privacy.Project = true
			}
		}
	}
	normalize := func(name string) string {
		return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
	}
	for _, fields := range [][]string{c.privacy.AllowFields, append(slices.Clone(c.privacy.MaskFields), c.privacy.PseudonymFields...)} {
		seen := map[string]bool{}
		for _, name := range fields {
			key := normalize(name)
			if seen[key] {
				return false
			}
			seen[key] = true
		}
	}
	if c.privacy.Project {
		for _, name := range append(slices.Clone(c.privacy.MaskFields), c.privacy.PseudonymFields...) {
			if !slices.Contains(c.privacy.AllowFields, name) {
				return false
			}
		}
	}
	if len(c.privacy.PseudonymFields) != 0 {
		for _, name := range c.passEnv {
			if sameEnvName(name, pseudonymKeyEnv) {
				return false
			}
		}
	}
	return true
}

// PrivacySettings obtains the dedicated key only from the trusted host snapshot.
func (c *Config) PrivacySettings(host []string) (Privacy, error) {
	if c == nil {
		return Privacy{}, nil
	}
	if !c.loaded {
		return Privacy{}, ErrConfig
	}
	result := c.privacy
	result.AllowFields = slices.Clone(result.AllowFields)
	result.MaskFields = slices.Clone(result.MaskFields)
	result.PseudonymFields = slices.Clone(result.PseudonymFields)
	if len(result.PseudonymFields) == 0 {
		return result, nil
	}
	var encoded string
	found := false
	for _, entry := range host {
		name, value, ok := strings.Cut(entry, "=")
		if ok && sameEnvName(name, pseudonymKeyEnv) {
			if found {
				return Privacy{}, ErrConfig
			}
			found = true
			encoded = value
		}
	}
	key, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != encoded {
		return Privacy{}, ErrConfig
	}
	if strings.Contains(c.redaction.Replacement, encoded) || strings.Contains(c.redaction.Replacement, string(key)) {
		return Privacy{}, ErrConfig
	}
	result.PseudonymKey = key
	return result, nil
}
