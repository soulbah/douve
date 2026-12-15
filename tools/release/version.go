package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

var tagPattern = regexp.MustCompile(`^v([1-9][0-9]{3})\.(1[0-2]|[1-9])(0[1-9]|[12][0-9]|3[01])\.([1-9][0-9]*)$`)

type releaseTag struct {
	name     string
	date     time.Time
	revision uint64
}

func parseTag(name string) (releaseTag, error) {
	m := tagPattern.FindStringSubmatch(name)
	if m == nil {
		return releaseTag{}, errors.New("invalid release tag")
	}
	year, _ := strconv.Atoi(m[1])
	month, _ := strconv.Atoi(m[2])
	day, _ := strconv.Atoi(m[3])
	revision, err := strconv.ParseUint(m[4], 10, 64)
	if err != nil {
		return releaseTag{}, errors.New("invalid release revision")
	}
	date := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	if date.Year() != year || int(date.Month()) != month || date.Day() != day {
		return releaseTag{}, errors.New("invalid release date")
	}
	return releaseTag{name: name, date: date, revision: revision}, nil
}

func nextTag(now time.Time, previous *releaseTag) (string, error) {
	now = now.UTC()
	date := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	revision := uint64(1)
	if previous != nil {
		if previous.date.After(date) {
			return "", errors.New("latest release is in the future")
		}
		if previous.date.Equal(date) {
			if previous.revision == ^uint64(0) {
				return "", errors.New("release revision overflow")
			}
			revision = previous.revision + 1
		}
	}
	return fmt.Sprintf("v%04d.%d%02d.%d", date.Year(), date.Month(), date.Day(), revision), nil
}
