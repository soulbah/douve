package sanitize

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/sources"
	"go.yaml.in/yaml/v3"
)

type textKind uint8

const (
	textPlain textKind = iota
	textJSON
	textYAML
)

type textPayload struct {
	raw           string
	kind          textKind
	value         any
	customSecrets []string
}

type byteRange struct {
	start int
	end   int
}

type assignment struct {
	key   string
	start int
	end   int
	value string
}

type secretSet struct {
	values   []string
	seen     map[string]struct{}
	limit    int
	overflow bool
	prepared bool
	short    []string
	replacer *strings.Replacer
	business *businessValues
}

var (
	assignmentPrefix = regexp.MustCompile(`(?i)(?:"([A-Za-z][A-Za-z0-9_.-]*)"|'([A-Za-z][A-Za-z0-9_.-]*)'|([A-Za-z][A-Za-z0-9_.-]*))[ \t]*[:=][ \t]*`)
	urlPattern       = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
	yamlKeyPrefix    = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_.-]*|'[^'\r\n]+'|"[^"\r\n]+")[ \t]*:`)
)

func newSecretSet(limit int) *secretSet {
	return &secretSet{seen: make(map[string]struct{}), limit: limit}
}

func (s *secretSet) add(value string) {
	if s == nil || value == "" {
		return
	}
	if s.seen == nil {
		s.seen = make(map[string]struct{})
	}
	if _, exists := s.seen[value]; exists {
		return
	}
	if len(s.values) >= s.limit {
		s.overflow = true
		return
	}
	s.seen[value] = struct{}{}
	s.values = append(s.values, value)
	s.prepared = false
	s.short = nil
	s.replacer = nil
}

func (s *secretSet) prepare(replacement string) error {
	if s == nil || s.overflow {
		return ErrRejected
	}
	sort.Slice(s.values, func(i, j int) bool {
		if len(s.values[i]) == len(s.values[j]) {
			return s.values[i] < s.values[j]
		}
		return len(s.values[i]) > len(s.values[j])
	})
	pairs := make([]string, 0, len(s.values)*2)
	s.short = make([]string, 0)
	for _, secret := range s.values {
		if strings.Contains(replacement, secret) {
			return ErrRejected
		}
		if len(secret) < 4 {
			s.short = append(s.short, secret)
			continue
		}
		pairs = append(pairs, secret, replacement)
	}
	if len(pairs) != 0 {
		s.replacer = strings.NewReplacer(pairs...)
	}
	s.prepared = true
	return nil
}

func (s *secretSet) containsIn(value string) bool {
	if s == nil {
		return false
	}
	for _, secret := range s.values {
		if len(secret) < 4 {
			if value == secret {
				return true
			}
			continue
		}
		if strings.Contains(value, secret) {
			return true
		}
	}
	return false
}

func (s *Sanitizer) prepareText(input string) (textPayload, error) {
	if !utf8.ValidString(input) || len(input) > s.maxResponseBytes {
		return textPayload{}, ErrRejected
	}
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return textPayload{raw: input, kind: textPlain}, nil
	}

	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		value, err := parseJSON(trimmed, s.maxDepth, s.maxResponseBytes)
		if err == nil {
			customSecrets, err := s.checkStructuredTextRules(input, true)
			if err != nil {
				return textPayload{}, ErrRejected
			}
			return textPayload{raw: input, kind: textJSON, value: value, customSecrets: customSecrets}, nil
		}
		if !looksLikeYAML(trimmed) {
			return textPayload{}, ErrRejected
		}
		value, err = parseYAML(input, s.maxDepth, s.maxResponseBytes)
		if err != nil {
			return textPayload{}, ErrRejected
		}
		customSecrets, err := s.checkStructuredTextRules(input, false)
		if err != nil {
			return textPayload{}, ErrRejected
		}
		return textPayload{raw: input, kind: textYAML, value: value, customSecrets: customSecrets}, nil
	}

	if looksLikeYAML(input) {
		value, err := parseYAML(input, s.maxDepth, s.maxResponseBytes)
		if err != nil {
			return textPayload{}, ErrRejected
		}
		customSecrets, err := s.checkStructuredTextRules(input, false)
		if err != nil {
			return textPayload{}, ErrRejected
		}
		return textPayload{raw: input, kind: textYAML, value: value, customSecrets: customSecrets}, nil
	}
	return textPayload{raw: input, kind: textPlain}, nil
}

func (s *Sanitizer) checkStructuredTextRules(input string, isJSON bool) ([]string, error) {
	if s.additionalScanner == nil {
		return nil, nil
	}
	matches, err := s.additionalScanner.ScanSpanValues(context.Background(), sources.Fragment{Raw: input})
	if err != nil {
		return nil, ErrRejected
	}
	if len(matches) == 0 {
		return nil, nil
	}
	if !isJSON {
		if strings.Contains(input, `\`) {
			return nil, ErrRejected
		}
		secrets := make([]string, 0, len(matches)*2)
		for _, match := range matches {
			if match.Start < 0 || match.End > len(input) || match.Start >= match.End {
				return nil, ErrRejected
			}
			raw := input[match.Start:match.End]
			if strings.ContainsAny(raw, "\r\n:{}[],#\\\"'") {
				return nil, ErrRejected
			}
			secrets = append(secrets, raw, match.Value)
		}
		return secrets, nil
	}
	var stringsInJSON []byteRange
	for i := 0; i < len(input); i++ {
		if input[i] != '"' {
			continue
		}
		start := i + 1
		for i++; i < len(input); i++ {
			if input[i] == '\\' {
				i++
			} else if input[i] == '"' {
				break
			}
		}
		if i >= len(input) {
			return nil, ErrRejected
		}
		stringsInJSON = append(stringsInJSON, byteRange{start: start, end: i})
	}
	secrets := make([]string, 0, len(matches)*2)
	for _, match := range matches {
		index := sort.Search(len(stringsInJSON), func(i int) bool {
			return stringsInJSON[i].end >= match.End
		})
		if index == len(stringsInJSON) || match.Start < stringsInJSON[index].start || match.Start >= match.End {
			return nil, ErrRejected
		}
		var decoded string
		if err := json.Unmarshal([]byte(`"`+input[match.Start:match.End]+`"`), &decoded); err != nil {
			return nil, ErrRejected
		}
		secrets = append(secrets, decoded, match.Value)
	}
	return secrets, nil
}

func (s *Sanitizer) transformText(payload textPayload, secrets *secretSet) (string, error) {
	if payload.kind == textPlain {
		return s.sanitizeString(payload.raw, secrets)
	}
	value, err := s.transformValue(payload.value, false, 1, secrets)
	if err != nil {
		return "", ErrRejected
	}
	switch payload.kind {
	case textJSON:
		output, err := json.Marshal(value)
		if err != nil || len(output) > s.maxResponseBytes {
			return "", ErrRejected
		}
		return string(output), nil
	case textYAML:
		output, err := yaml.Marshal(value)
		if err != nil || len(output) > s.maxResponseBytes {
			return "", ErrRejected
		}
		return string(output), nil
	default:
		return "", ErrRejected
	}
}

func looksLikeYAML(input string) bool {
	for lineStart := 0; lineStart < len(input); {
		lineEnd := strings.IndexByte(input[lineStart:], '\n')
		if lineEnd < 0 {
			lineEnd = len(input)
		} else {
			lineEnd += lineStart
		}
		line := input[lineStart:lineEnd]
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			if trimmed == "---" || trimmed == "..." || strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "? ") {
				return true
			}
			return yamlKeyPrefix.MatchString(trimmed)
		}
		if lineEnd == len(input) {
			break
		}
		lineStart = lineEnd + 1
	}
	return false
}

func (s *Sanitizer) collectStringSecrets(input string, secrets *secretSet) error {
	if !utf8.ValidString(input) {
		return ErrRejected
	}
	if s.additionalScanner != nil {
		matches, err := s.additionalScanner.ScanSpanValues(context.Background(), sources.Fragment{Raw: input})
		if err != nil {
			return ErrRejected
		}
		for _, match := range matches {
			if match.Start < 0 || match.End > len(input) || match.Start >= match.End {
				return ErrRejected
			}
			secrets.add(match.Value)
			secrets.add(input[match.Start:match.End])
		}
	}
	assignments, err := s.findAssignments(input)
	if err != nil {
		return err
	}
	for _, item := range assignments {
		if s.isSensitiveField(item.key) || s.isSensitiveURLField(item.key) {
			if item.value == "" {
				return ErrRejected
			}
			secrets.add(item.value)
			secrets.add(input[item.start:item.end])
		}
	}
	urls := urlPattern.FindAllString(input, s.maxSpanMatches+1)
	if len(urls) > s.maxSpanMatches {
		return ErrRejected
	}
	for _, item := range urls {
		raw := trimURLPunctuation(item)
		if raw == "" {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil {
			return ErrRejected
		}
		capability, err := s.collectCapabilityQuerySecrets(parsed, secrets)
		if err != nil {
			return err
		}
		if capability {
			secrets.add(raw)
		}
		if parsed.User != nil {
			username := parsed.User.Username()
			secrets.add(username)
			if password, ok := parsed.User.Password(); ok {
				secrets.add(password)
			}
		}
	}
	if secrets.overflow {
		return ErrRejected
	}
	return nil
}

func (s *Sanitizer) findAssignments(input string) ([]assignment, error) {
	return s.findAssignmentsFor(input, func(key string) bool {
		return s.isSensitiveField(key) || s.isSensitiveURLField(key)
	})
}

func (s *Sanitizer) findAssignmentsFor(input string, selected func(string) bool) ([]assignment, error) {
	result := make([]assignment, 0)
	totalMatches := 0
	lineStart := 0
	for lineStart < len(input) {
		lineEnd := strings.IndexByte(input[lineStart:], '\n')
		if lineEnd < 0 {
			lineEnd = len(input)
		} else {
			lineEnd += lineStart
		}
		line := input[lineStart:lineEnd]
		remaining := s.maxSpanMatches - totalMatches
		matches := assignmentPrefix.FindAllStringSubmatchIndex(line, remaining+1)
		if len(matches) > remaining {
			return nil, ErrRejected
		}
		totalMatches += len(matches)
		nextBoundary := assignmentBoundaries(line, matches)
		for i, match := range matches {
			key := ""
			for group := 2; group < len(match); group += 2 {
				if match[group] >= 0 {
					key = line[match[group]:match[group+1]]
					break
				}
			}
			if key == "" {
				return nil, ErrRejected
			}
			if !selected(key) {
				continue
			}
			valueStart := match[1]
			if valueStart >= len(line) {
				return nil, ErrRejected
			}
			first := line[valueStart]
			if first == '"' || first == '\'' {
				valueEnd, closed := quotedValueEnd(line, valueStart)
				if !closed {
					return nil, ErrRejected
				}
				value, err := unquoteAssignmentValue(line[valueStart : valueEnd+1])
				if err != nil {
					return nil, ErrRejected
				}
				result = append(result, assignment{
					key:   key,
					start: lineStart + valueStart + 1,
					end:   lineStart + valueEnd,
					value: value,
				})
				continue
			}

			valueEnd, consumeRest := unquotedValueEnd(line, valueStart, matches, nextBoundary[i], i, s.isSensitiveURLField(key))
			value := strings.TrimSpace(line[valueStart:valueEnd])
			if value == "" {
				return nil, ErrRejected
			}
			leading := len(line[valueStart:valueEnd]) - len(strings.TrimLeft(line[valueStart:valueEnd], " \t"))
			trailing := len(line[valueStart:valueEnd]) - len(strings.TrimRight(line[valueStart:valueEnd], " \t"))
			start := valueStart + leading
			end := valueEnd - trailing
			result = append(result, assignment{
				key:   key,
				start: lineStart + start,
				end:   lineStart + end,
				value: line[start:end],
			})
			if consumeRest {
				break
			}
		}
		if lineEnd == len(input) {
			break
		}
		lineStart = lineEnd + 1
	}
	return result, nil
}

func (s *Sanitizer) maskAssignments(input string) (string, error) {
	assignments, err := s.findAssignments(input)
	if err != nil {
		return "", err
	}
	ranges := make([]byteRange, 0, len(assignments))
	for _, item := range assignments {
		if s.isSensitiveField(item.key) || s.isSensitiveURLField(item.key) {
			if item.start >= item.end {
				return "", ErrRejected
			}
			ranges = append(ranges, byteRange{start: item.start, end: item.end})
		}
	}
	if len(ranges) == 0 {
		return input, nil
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start == ranges[j].start {
			return ranges[i].end < ranges[j].end
		}
		return ranges[i].start < ranges[j].start
	})

	var output strings.Builder
	output.Grow(len(input))
	cursor := 0
	for _, current := range ranges {
		if current.start < cursor {
			if current.end <= cursor {
				continue
			}
			current.start = cursor
		}
		output.WriteString(input[cursor:current.start])
		output.WriteString(s.replacement)
		cursor = current.end
	}
	output.WriteString(input[cursor:])
	return output.String(), nil
}

func assignmentBoundaries(line string, matches [][]int) []int {
	boundaries := make([]int, len(matches))
	next := -1
	for i := len(matches) - 1; i >= 0; i-- {
		boundaries[i] = next
		start := matches[i][0]
		boundary := start
		for boundary > 0 && (line[boundary-1] == ' ' || line[boundary-1] == '\t') {
			boundary--
		}
		if boundary < start {
			next = boundary
		}
	}
	return boundaries
}

func unquotedValueEnd(line string, start int, matches [][]int, boundary, current int, fullURL bool) (int, bool) {
	limit := len(line)
	if boundary >= start {
		limit = boundary
	} else if current+1 < len(matches) {
		next := matches[current+1][0]
		if next >= start {
			if relative := strings.IndexAny(line[start:next], ",;"); relative >= 0 {
				return start + relative, false
			}
			if !fullURL {
				if relative := strings.IndexByte(line[start:next], '&'); relative >= 0 {
					return start + relative, false
				}
			}
			return len(line), true
		}
	}

	delimiters := ",;"
	if !fullURL {
		delimiters += "&"
	}
	if relative := strings.IndexAny(line[start:limit], delimiters); relative >= 0 {
		return start + relative, false
	}
	return limit, false
}

func quotedValueEnd(line string, quoteStart int) (int, bool) {
	quote := line[quoteStart]
	escaped := false
	for i := quoteStart + 1; i < len(line); i++ {
		if quote == '"' && escaped {
			escaped = false
			continue
		}
		if quote == '"' && line[i] == '\\' {
			escaped = true
			continue
		}
		if line[i] == quote {
			if quote == '\'' && i+1 < len(line) && line[i+1] == '\'' {
				i++
				continue
			}
			return i, true
		}
	}
	return len(line), false
}

func unquoteAssignmentValue(value string) (string, error) {
	if len(value) < 2 {
		return value, nil
	}
	if value[0] == '"' && value[len(value)-1] == '"' {
		return strconv.Unquote(value)
	}
	if value[0] == '\'' && value[len(value)-1] == '\'' {
		return strings.ReplaceAll(value[1:len(value)-1], "''", "'"), nil
	}
	return value, nil
}

func (s *Sanitizer) maskCapabilityURLs(input string, secrets *secretSet) (string, error) {
	matches := urlPattern.FindAllStringIndex(input, s.maxSpanMatches+1)
	if len(matches) > s.maxSpanMatches {
		return "", ErrRejected
	}
	if len(matches) == 0 {
		return input, nil
	}
	type replacement struct {
		start int
		end   int
		value string
	}
	replacements := make([]replacement, 0, len(matches))
	for _, match := range matches {
		raw := trimURLPunctuation(input[match[0]:match[1]])
		end := match[0] + len(raw)
		if raw == "" {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil {
			return "", ErrRejected
		}
		capability, err := s.collectCapabilityQuerySecrets(parsed, secrets)
		if err != nil {
			return "", err
		}
		if capability {
			secrets.add(raw)
			replacements = append(replacements, replacement{start: match[0], end: end, value: s.replacement})
			continue
		}
		if parsed.User != nil {
			username := parsed.User.Username()
			secrets.add(username)
			if password, ok := parsed.User.Password(); ok {
				secrets.add(password)
			}
			parsed.User = nil
			replacements = append(replacements, replacement{start: match[0], end: end, value: parsed.String()})
		}
	}
	if len(replacements) == 0 {
		return input, nil
	}
	var output strings.Builder
	output.Grow(len(input))
	cursor := 0
	for _, current := range replacements {
		if current.start < cursor {
			continue
		}
		output.WriteString(input[cursor:current.start])
		output.WriteString(current.value)
		cursor = current.end
	}
	output.WriteString(input[cursor:])
	return output.String(), nil
}

func trimURLPunctuation(value string) string {
	return strings.TrimRight(value, ".,;!?)\\]}")
}

func (s *Sanitizer) collectCapabilityQuerySecrets(parsed *url.URL, secrets *secretSet) (bool, error) {
	if parsed == nil || parsed.RawQuery == "" {
		return false, nil
	}
	if strings.Count(parsed.RawQuery, "&")+1 > s.maxSpanMatches {
		return false, ErrRejected
	}
	values, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return false, ErrRejected
	}
	capability := false
	for key := range values {
		if !isCapabilityParameter(key) && !s.isSensitiveField(key) {
			continue
		}
		capability = true
		for _, value := range values[key] {
			secrets.add(value)
		}
	}
	for start := 0; start < len(parsed.RawQuery); {
		end := strings.IndexByte(parsed.RawQuery[start:], '&')
		if end < 0 {
			end = len(parsed.RawQuery)
		} else {
			end += start
		}
		key, value, hasValue := strings.Cut(parsed.RawQuery[start:end], "=")
		if hasValue {
			decodedKey, err := url.QueryUnescape(key)
			if err != nil {
				return false, ErrRejected
			}
			if isCapabilityParameter(decodedKey) || s.isSensitiveField(decodedKey) {
				secrets.add(value)
			}
		}
		if end == len(parsed.RawQuery) {
			break
		}
		start = end + 1
	}
	return capability, nil
}

func isCapabilityParameter(key string) bool {
	switch normalizeField(key) {
	case "token", "accesstoken", "authtoken", "apikey", "signature", "sig",
		"key", "accesskey", "auth", "awsaccesskeyid", "googleaccessid", "xamzcredential", "xamzsignature",
		"xamzsecuritytoken", "xgoogcredential", "xgoogsignature", "keypairid",
		"policy":
		return true
	default:
		return false
	}
}

func replaceKnownSecrets(input string, secrets *secretSet, replacement string, maxBytes int) (string, error) {
	if secrets == nil {
		return input, nil
	}
	if secrets.overflow || !secrets.prepared || len(replacement) > maxBytes {
		return "", ErrRejected
	}
	for _, secret := range secrets.short {
		if input == secret {
			return replacement, nil
		}
		if strings.Contains(input, secret) {
			return "", ErrRejected
		}
	}
	if secrets.replacer == nil {
		return input, nil
	}
	var output strings.Builder
	output.Grow(min(len(input), maxBytes))
	writer := boundedStringWriter{builder: &output, limit: maxBytes}
	if _, err := secrets.replacer.WriteString(&writer, input); err != nil {
		return "", ErrRejected
	}
	return output.String(), nil
}

type boundedStringWriter struct {
	builder *strings.Builder
	limit   int
}

func (w *boundedStringWriter) Write(value []byte) (int, error) {
	if len(value) > w.limit-w.builder.Len() {
		return 0, ErrRejected
	}
	return w.builder.Write(value)
}

func normalizeField(value string) string {
	var normalized strings.Builder
	normalized.Grow(len(value))
	for _, char := range value {
		if char == '_' || char == '-' || unicode.IsSpace(char) {
			continue
		}
		normalized.WriteRune(unicode.ToLower(char))
	}
	return normalized.String()
}

func sensitiveField(name string, fields map[string]struct{}) bool {
	normalized := normalizeField(name)
	if _, ok := fields[normalized]; ok {
		return true
	}
	for suffix := range fields {
		if len(normalized) > len(suffix) && strings.HasSuffix(normalized, suffix) {
			return true
		}
	}
	return false
}
