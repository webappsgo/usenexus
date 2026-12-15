// Package peering provides bounded helpers for NNTP peer feeds.
package peering

const maxWildmatLength = 2048

type wildTokenKind uint8

const (
	wildLiteral wildTokenKind = iota
	wildAny
	wildStar
	wildClass
)

type wildToken struct {
	kind     wildTokenKind
	literal  byte
	negated  bool
	contains [256]bool
}

type wildPattern struct {
	exclude bool
	tokens  []wildToken
}

// MatchWildmat reports whether value matches the INN-style comma-separated
// filter. `*` matches any byte sequence, `?` matches one byte, and bracket
// classes support literals, ranges, `!`/`^` negation, and backslash escapes.
// A leading unescaped `!` excludes a pattern. Exclusions always win; when a
// filter contains only exclusions, values are included unless excluded.
// Invalid or oversized filters and values never match.
func MatchWildmat(filter, value string) bool {
	if len(filter) == 0 || len(filter) > maxWildmatLength || len(value) > maxWildmatLength {
		return false
	}
	patterns, valid := parseWildmat(filter)
	if !valid || len(patterns) == 0 {
		return false
	}
	hasInclude := false
	for _, pattern := range patterns {
		if !pattern.exclude {
			hasInclude = true
			break
		}
	}
	matched := !hasInclude
	for _, pattern := range patterns {
		if matchPattern(pattern.tokens, value) {
			if pattern.exclude {
				return false
			}
			matched = true
		}
	}
	return matched
}

func parseWildmat(filter string) ([]wildPattern, bool) {
	patterns := make([]wildPattern, 0, 1)
	start, escaped, inClass := 0, false, false
	for i := 0; i <= len(filter); i++ {
		if i < len(filter) {
			c := filter[i]
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			switch c {
			case '[':
				inClass = true
			case ']':
				inClass = false
			}
			if c != ',' || inClass {
				continue
			}
		}
		part := filter[start:i]
		if len(part) == 0 {
			return nil, false
		}
		pattern := wildPattern{}
		if part[0] == '!' {
			pattern.exclude = true
			part = part[1:]
			if len(part) == 0 {
				return nil, false
			}
		}
		tokens, ok := parseTokens(part)
		if !ok {
			return nil, false
		}
		pattern.tokens = tokens
		patterns = append(patterns, pattern)
		start = i + 1
	}
	if escaped || inClass {
		return nil, false
	}
	return patterns, true
}

func parseTokens(pattern string) ([]wildToken, bool) {
	tokens := make([]wildToken, 0, len(pattern))
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
			if i >= len(pattern) {
				return nil, false
			}
			tokens = append(tokens, wildToken{kind: wildLiteral, literal: pattern[i]})
		case '*':
			if len(tokens) == 0 || tokens[len(tokens)-1].kind != wildStar {
				tokens = append(tokens, wildToken{kind: wildStar})
			}
		case '?':
			tokens = append(tokens, wildToken{kind: wildAny})
		case '[':
			token, next, ok := parseClass(pattern, i)
			if !ok {
				return nil, false
			}
			tokens = append(tokens, token)
			i = next
		default:
			tokens = append(tokens, wildToken{kind: wildLiteral, literal: pattern[i]})
		}
	}
	return tokens, true
}

func parseClass(pattern string, start int) (wildToken, int, bool) {
	token := wildToken{kind: wildClass}
	i := start + 1
	if i < len(pattern) && (pattern[i] == '!' || pattern[i] == '^') {
		token.negated = true
		i++
	}
	if i < len(pattern) && pattern[i] == ']' {
		token.contains[']'] = true
		i++
	}
	items := make([]byte, 0, len(pattern)-i)
	for i < len(pattern) && pattern[i] != ']' {
		if pattern[i] == '\\' {
			i++
			if i >= len(pattern) {
				return wildToken{}, 0, false
			}
		}
		items = append(items, pattern[i])
		i++
	}
	if i >= len(pattern) || len(items) == 0 {
		return wildToken{}, 0, false
	}
	for j := 0; j < len(items); j++ {
		if j+2 < len(items) && items[j+1] == '-' {
			low, high := items[j], items[j+2]
			if low > high {
				return wildToken{}, 0, false
			}
			for value := int(low); value <= int(high); value++ {
				token.contains[value] = true
			}
			j += 2
			continue
		}
		token.contains[items[j]] = true
	}
	return token, i, true
}

func matchPattern(tokens []wildToken, value string) bool {
	previous := make([]bool, len(value)+1)
	previous[0] = true
	for _, token := range tokens {
		current := make([]bool, len(value)+1)
		if token.kind == wildStar {
			current[0] = previous[0]
			for i := 1; i <= len(value); i++ {
				current[i] = previous[i] || current[i-1]
			}
		} else {
			for i := 1; i <= len(value); i++ {
				if previous[i-1] && tokenMatches(token, value[i-1]) {
					current[i] = true
				}
			}
		}
		previous = current
	}
	return previous[len(value)]
}

func tokenMatches(token wildToken, value byte) bool {
	switch token.kind {
	case wildLiteral:
		return token.literal == value
	case wildAny:
		return true
	case wildClass:
		return token.contains[value] != token.negated
	default:
		return false
	}
}
