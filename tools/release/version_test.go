package main

import (
	"testing"
	"time"
)

func TestNextTag(t *testing.T) {
	now := time.Date(2026, 12, 15, 23, 30, 0, 0, time.FixedZone("west", -2*60*60))
	first, err := nextTag(now, nil)
	if err != nil || first != "v2026.1216.1" {
		t.Fatalf("UTC rollover: %q, %v", first, err)
	}
	previous, err := parseTag("v2026.1216.2")
	if err != nil {
		t.Fatal(err)
	}
	next, err := nextTag(now, &previous)
	if err != nil || next != "v2026.1216.3" {
		t.Fatalf("same day: %q, %v", next, err)
	}
	next, err = nextTag(time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC), &previous)
	if err != nil || next != "v2027.105.1" {
		t.Fatalf("new year: %q, %v", next, err)
	}
	if _, err := nextTag(time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC), &previous); err == nil {
		t.Fatal("future previous release accepted")
	}
}

func TestParseTagRejectsInvalidDates(t *testing.T) {
	for _, tag := range []string{"v2026.229.1", "v2026.431.1", "v2026.1200.1", "v2026.1215.0", "v2026.01215.1"} {
		if _, err := parseTag(tag); err == nil {
			t.Errorf("accepted %q", tag)
		}
	}
	if _, err := parseTag("v2028.229.1"); err != nil {
		t.Fatal(err)
	}
}
