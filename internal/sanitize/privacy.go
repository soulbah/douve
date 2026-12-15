package sanitize

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

type privacyRules struct {
	project   bool
	allowed   map[string]bool
	mask      map[string]bool
	pseudonym map[string]bool
	names     map[string]string
	key       []byte
}

func newPrivacyRules(cfg Config) (privacyRules, error) {
	rules := privacyRules{
		project: cfg.ProjectFields, allowed: map[string]bool{}, mask: map[string]bool{},
		pseudonym: map[string]bool{}, names: map[string]string{},
	}
	if cfg.ProjectFields != (len(cfg.AllowedFields) != 0) ||
		(len(cfg.PseudonymFields) == 0 && len(cfg.PseudonymKey) != 0) ||
		(len(cfg.PseudonymFields) != 0 && len(cfg.PseudonymKey) != 32) {
		return privacyRules{}, ErrConfig
	}
	for _, group := range []struct {
		fields []string
		dst    map[string]bool
	}{
		{cfg.AllowedFields, rules.allowed},
		{cfg.MaskFields, rules.mask},
		{cfg.PseudonymFields, rules.pseudonym},
	} {
		if len(group.fields) > 64 {
			return privacyRules{}, ErrConfig
		}
		for _, name := range group.fields {
			if len(name) > 128 || !fieldNamePattern.MatchString(name) || group.dst[name] {
				return privacyRules{}, ErrConfig
			}
			normalized := normalizeField(name)
			if existing, ok := rules.names[normalized]; ok && existing != name {
				return privacyRules{}, ErrConfig
			}
			rules.names[normalized] = name
			group.dst[name] = true
		}
	}
	for name := range rules.mask {
		if rules.pseudonym[name] || rules.project && !rules.allowed[name] {
			return privacyRules{}, ErrConfig
		}
	}
	for name := range rules.pseudonym {
		if rules.project && !rules.allowed[name] {
			return privacyRules{}, ErrConfig
		}
	}
	rules.key = append([]byte(nil), cfg.PseudonymKey...)
	return rules, nil
}

type businessValues struct {
	values   map[string]string
	limit    int
	short    map[string]string
	replacer *strings.Replacer
}

func newBusinessValues(limit int) *businessValues {
	return &businessValues{values: make(map[string]string), limit: limit}
}

func (b *businessValues) add(value, alias string) error {
	if value == "" || alias == "" {
		return ErrRejected
	}
	if existing, found := b.values[alias]; found {
		if existing != value {
			return ErrRejected
		}
		return nil
	}
	if len(b.values) >= b.limit {
		return ErrRejected
	}
	b.values[alias] = value
	return nil
}

func (s *Sanitizer) collectBusiness(value any, project bool, depth int, secrets *secretSet, business *businessValues) error {
	if len(s.privacy.names) == 0 {
		return nil
	}
	if depth > s.maxDepth {
		return ErrRejected
	}
	switch current := value.(type) {
	case map[string]any:
		for name, child := range current {
			if expected, ok := s.privacy.names[normalizeField(name)]; ok && expected != name {
				return ErrRejected
			}
			if project && s.privacy.project && !s.privacy.allowed[name] || s.privacy.mask[name] {
				if err := s.collectSecrets(child, true, depth+1, secrets); err != nil {
					return err
				}
				continue
			}
			if s.privacy.pseudonym[name] {
				if child == nil {
					continue
				}
				text, ok := child.(string)
				if !ok || business.add(text, text) != nil {
					return ErrRejected
				}
				continue
			}
			if err := s.collectBusiness(child, project, depth+1, secrets, business); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range current {
			if err := s.collectBusiness(child, project, depth+1, secrets, business); err != nil {
				return err
			}
		}
	case string:
		if project && s.privacy.project {
			trimmed := strings.TrimSpace(current)
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || looksLikeYAML(current) {
				return ErrRejected
			}
		}
		return s.collectBusinessText(current, secrets, business)
	}
	return nil
}

func (s *Sanitizer) collectBusinessText(input string, secrets *secretSet, business *businessValues) error {
	if len(s.privacy.mask) == 0 && len(s.privacy.pseudonym) == 0 {
		return nil
	}
	assignments, err := s.findAssignmentsFor(input, func(name string) bool {
		_, found := s.privacy.names[normalizeField(name)]
		return found
	})
	if err != nil {
		return err
	}
	for _, item := range assignments {
		if expected := s.privacy.names[normalizeField(item.key)]; expected != item.key {
			return ErrRejected
		}
		raw := input[item.start:item.end]
		if s.privacy.mask[item.key] {
			if item.value == "" {
				return ErrRejected
			}
			secrets.add(item.value)
			secrets.add(raw)
		}
		if s.privacy.pseudonym[item.key] {
			if business.add(item.value, item.value) != nil || business.add(item.value, raw) != nil {
				return ErrRejected
			}
		}
	}
	return nil
}

func (s *Sanitizer) prepareBusiness(business *businessValues, secrets *secretSet) error {
	pending := make([]string, 0)
	for alias, value := range business.values {
		for _, input := range []string{alias, value} {
			safe, err := s.sanitizeString(input, secrets)
			if err != nil {
				return err
			}
			if safe != input {
				pending = append(pending, alias, value)
			}
		}
	}
	for _, value := range pending {
		secrets.add(value)
	}
	if err := secrets.prepare(s.replacement); err != nil {
		return err
	}
	aliases := make([]string, 0, len(business.values))
	for alias := range business.values {
		aliases = append(aliases, alias)
	}
	sort.Slice(aliases, func(i, j int) bool {
		if len(aliases[i]) == len(aliases[j]) {
			return aliases[i] < aliases[j]
		}
		return len(aliases[i]) > len(aliases[j])
	})
	business.short = make(map[string]string)
	pairs := make([]string, 0, len(aliases)*2)
	for _, alias := range aliases {
		value := business.values[alias]
		safe, err := s.sanitizeString(alias, secrets)
		if err != nil {
			return err
		}
		if safe != alias {
			continue
		}
		if strings.Contains(s.replacement, alias) {
			return ErrRejected
		}
		mac := hmac.New(sha256.New, s.privacy.key)
		_, _ = mac.Write([]byte("douve/pseudonym/v1\x00"))
		_, _ = mac.Write([]byte(value))
		token := "pseudonym:" + hex.EncodeToString(mac.Sum(nil))
		if secrets.containsIn(token) {
			return ErrRejected
		}
		for _, secret := range secrets.short {
			if strings.Contains(token, secret) {
				return ErrRejected
			}
		}
		for _, original := range aliases {
			if strings.Contains(token, original) {
				return ErrRejected
			}
		}
		if len(alias) < 4 {
			business.short[alias] = token
		} else {
			pairs = append(pairs, alias, token)
		}
	}
	if len(pairs) > 0 {
		business.replacer = strings.NewReplacer(pairs...)
	}
	secrets.business = business
	return nil
}

func (s *Sanitizer) privacyProtectsSchemaProperty(name string) bool {
	if len(s.privacy.names) == 0 {
		return false
	}
	expected := s.privacy.names[normalizeField(name)]
	return name == "" || s.privacy.mask[expected] || s.privacy.pseudonym[expected] ||
		s.privacy.project && !s.privacy.allowed[name]
}

func (b *businessValues) replace(input string, maxBytes int) (string, error) {
	for value, token := range b.short {
		if input == value {
			if len(token) > maxBytes {
				return "", ErrRejected
			}
			return token, nil
		}
		if strings.Contains(input, value) {
			return "", ErrRejected
		}
	}
	if b.replacer == nil {
		return input, nil
	}
	var output strings.Builder
	output.Grow(min(len(input), maxBytes))
	writer := boundedStringWriter{builder: &output, limit: maxBytes}
	if _, err := b.replacer.WriteString(&writer, input); err != nil {
		return "", ErrRejected
	}
	return output.String(), nil
}
