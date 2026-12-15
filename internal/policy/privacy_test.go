package policy

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestPrivacyPolicyValidation(t *testing.T) {
	tests := map[string]string{
		"empty":              "privacy: {}",
		"null":               "privacy: null",
		"unknown":            "privacy: {fields: [email]}",
		"empty selection":    "privacy: {mask_fields: []}",
		"wrong type":         "privacy: {mask_fields: email}",
		"invalid name":       "privacy: {mask_fields: [customer.email]}",
		"duplicate":          "privacy: {mask_fields: [email, email]}",
		"ambiguous spelling": "privacy: {mask_fields: [customer_id, customerId]}",
		"conflicting action": "privacy: {mask_fields: [email], pseudonym_fields: [email]}",
		"excluded action":    "privacy: {allow_fields: [status], mask_fields: [email]}",
		"key forwarded":      "upstream: {pass_env: [DOUVE_PSEUDONYM_KEY]}\nprivacy: {pseudonym_fields: [email]}",
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(strings.NewReader("version: 1\n" + input + "\n")); !errors.Is(err, ErrConfig) {
				t.Fatal("invalid privacy policy accepted")
			}
		})
	}
}

func TestPrivacyKeyComesOnlyFromHost(t *testing.T) {
	config := loadTestPolicy(t, "version: 1\nprivacy: {pseudonym_fields: [email]}\n")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(key)
	host := []string{"PATH=/bin", pseudonymKeyEnv + "=" + encoded}
	settings, err := config.PrivacySettings(host)
	if err != nil || !slices.Equal(settings.PseudonymKey, key) {
		t.Fatal("valid host key rejected")
	}
	child, err := config.Environment(host)
	if err != nil || slices.Contains(child, pseudonymKeyEnv+"="+encoded) {
		t.Fatal("key reached the upstream environment")
	}
	if _, err := config.Environment(append(slices.Clone(host), "LC_SYNTHETIC=prefix"+encoded)); !errors.Is(err, ErrConfig) {
		t.Fatal("key copy in the forwarded environment was accepted")
	}
	if _, err := config.Environment(append(slices.Clone(host), "LC_SYNTHETIC=prefix"+string(key))); !errors.Is(err, ErrConfig) {
		t.Fatal("decoded key copy in the forwarded environment was accepted")
	}
	settings.PseudonymFields[0] = "changed"
	again, err := config.PrivacySettings(host)
	if err != nil || again.PseudonymFields[0] != "email" {
		t.Fatal("privacy settings expose mutable policy state")
	}
	for _, invalid := range [][]string{
		nil,
		{pseudonymKeyEnv + "=invalid"},
		{pseudonymKeyEnv + "=" + base64.StdEncoding.EncodeToString(key[:31])},
		{pseudonymKeyEnv + "=" + encoded, pseudonymKeyEnv + "=" + encoded},
		{pseudonymKeyEnv + "=", pseudonymKeyEnv + "=" + encoded},
	} {
		if _, err := config.PrivacySettings(invalid); !errors.Is(err, ErrConfig) {
			t.Fatal("missing, invalid or ambiguous key accepted")
		}
	}
	configWithKeyReplacement := loadTestPolicy(t, "version: 1\nredaction: {replacement: '"+encoded+"'}\nprivacy: {pseudonym_fields: [email]}\n")
	if _, err := configWithKeyReplacement.PrivacySettings(host); !errors.Is(err, ErrConfig) {
		t.Fatal("key used as redaction replacement was accepted")
	}
}
