// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert

import (
	"slices"
	"unicode/utf8"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/internal/third_party/legacyglob/syntax"
	"go.opentelemetry.io/obi/internal/third_party/legacyglob/syntax/ast"
	"go.opentelemetry.io/obi/pkg/appolly/discover"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/obi"
)

// UnsupportedGlobPatterns returns glob patterns in cfg whose forced conversion
// to v2 regex selectors would change which processes match. Conversion is only
// forced when a regex selector is present.
func UnsupportedGlobPatterns(cfg *obi.Config) []string {
	if cfg == nil || discover.OnlyDefinesDeprecatedServiceSelection(cfg) {
		return nil
	}

	criteria := discover.FindingCriteria(cfg)
	if !selectorsUseRegex(criteria) {
		return nil
	}

	selectors := append(discover.GlobsAsSelector(cfg.Discovery.ExcludeInstrument),
		discover.GlobsAsSelector(cfg.Discovery.DefaultExcludeInstrument)...)
	selectors = append(selectors, criteria...)

	seen := make(map[string]struct{})
	var patterns []string
	for _, selector := range selectors {
		glob, ok := selector.(*services.GlobAttributes)
		if !ok {
			continue
		}
		for _, pattern := range globPatternsFromMatch(globSelectorMatch(glob)) {
			if globPatternSupported(pattern) {
				continue
			}
			if _, ok := seen[pattern]; ok {
				continue
			}
			seen[pattern] = struct{}{}
			patterns = append(patterns, pattern)
		}
	}
	slices.Sort(patterns)
	return patterns
}

func globPatternsFromMatch(match schema.RuleMatch) []string {
	patterns := slices.Clone(match.Process.LanguageGlob)
	patterns = append(patterns, match.Process.CmdArgsGlob...)
	patterns = append(patterns, match.Process.ExePathGlob...)
	patterns = append(patterns, match.Kubernetes.NamespaceGlob...)
	for _, values := range match.Kubernetes.MetadataGlob {
		patterns = append(patterns, values...)
	}
	for _, values := range match.Kubernetes.PodLabels {
		patterns = append(patterns, values...)
	}
	for _, values := range match.Kubernetes.PodAnnotations {
		patterns = append(patterns, values...)
	}
	return patterns
}

// globPatternSupported reports whether the legacy glob matcher and the regex
// emitted by globPatternsRegex agree for pattern. The legacy matcher counts
// Row segments in runes but slices strings by byte, so it diverges from the
// regex on multi-byte input for several pattern shapes.
func globPatternSupported(pattern string) bool {
	tree, err := syntax.Parse(pattern)
	if err != nil {
		return false
	}
	return globNodeSupported(tree)
}

func globNodeSupported(node *ast.Node) bool {
	switch node.Kind {
	case ast.KindPattern:
		for _, child := range node.Children {
			if !globNodeSupported(child) {
				return false
			}
		}
		// A lone Single or negated class matches the empty string in the
		// legacy matcher, which the generated regex does not.
		if len(node.Children) == 1 && globSingleEmptyMatch(node.Children[0]) {
			return false
		}
		// Prefix and suffix optimization lets a wildcard overlap literal
		// matches when fixed matchers surround it.
		for i, child := range node.Children {
			if child.Kind != ast.KindAny && child.Kind != ast.KindSuper {
				continue
			}
			hasBefore := slices.ContainsFunc(node.Children[:i], globFixedNode)
			hasAfter := slices.ContainsFunc(node.Children[i+1:], globFixedNode)
			if hasBefore && hasAfter {
				return false
			}
		}
		for start := 0; start < len(node.Children); {
			if !globFixedNode(node.Children[start]) {
				start++
				continue
			}
			end := start + 1
			for end < len(node.Children) && globFixedNode(node.Children[end]) {
				end++
			}
			if !globRunSupported(node.Children, start, end) {
				return false
			}
			start = end
		}
	case ast.KindAnyOf:
		for _, child := range node.Children {
			if !globNodeSupported(child) {
				return false
			}
		}
	}
	return true
}

func globSingleEmptyMatch(node *ast.Node) bool {
	switch node.Kind {
	case ast.KindSingle:
		return true
	case ast.KindList:
		return node.Value.(ast.List).Not
	case ast.KindRange:
		return node.Value.(ast.Range).Not
	}
	return false
}

func globRunSupported(children []*ast.Node, start, end int) bool {
	run := children[start:end]
	if len(run) < 2 {
		return true
	}
	for i, node := range run {
		hasLater := i < len(run)-1
		switch node.Kind {
		case ast.KindText:
			text := node.Value.(ast.Text).Text
			if text == "" {
				continue
			}
			if _, width := utf8.DecodeLastRuneInString(text); width != 1 {
				return false
			}
		case ast.KindSingle:
			for _, later := range run[i+1:] {
				if later.Kind != ast.KindSingle {
					return false
				}
			}
		case ast.KindList:
			list := node.Value.(ast.List)
			if !isASCII(list.Chars) || (list.Not && hasLater) {
				return false
			}
		case ast.KindRange:
			r := node.Value.(ast.Range)
			if r.Lo >= utf8.RuneSelf || r.Hi >= utf8.RuneSelf || (r.Not && hasLater) {
				return false
			}
		case ast.KindAnyOf:
			if !globAnyOfLiteral(node) {
				return false
			}
		default:
			return false
		}
	}

	hasWildcardBefore := slices.ContainsFunc(children[:start], globWildcardNode)
	hasWildcardAfter := slices.ContainsFunc(children[end:], globWildcardNode)
	if hasWildcardBefore && !hasWildcardAfter {
		return false
	}
	// A trailing wildcard bypasses the legacy rune-count check. Fixed runs
	// with multiple single-rune matchers can then split a multi-byte rune.
	if hasWildcardAfter && globFlexibleCount(run) > 1 {
		return false
	}
	return true
}

func globFlexibleCount(run []*ast.Node) int {
	count := 0
	for _, node := range run {
		if node.Kind != ast.KindText {
			count++
		}
	}
	return count
}

func globAnyOfLiteral(node *ast.Node) bool {
	if len(node.Children) == 0 {
		return false
	}
	for _, child := range node.Children {
		if child.Kind != ast.KindPattern || len(child.Children) != 1 {
			return false
		}
		textNode := child.Children[0]
		if textNode.Kind != ast.KindText {
			return false
		}
		text := textNode.Value.(ast.Text)
		if !isASCII(text.Text) {
			return false
		}
	}
	return true
}

func globFixedNode(node *ast.Node) bool {
	return globFixedLen(node) > 0
}

func globWildcardNode(node *ast.Node) bool {
	return node.Kind == ast.KindAny || node.Kind == ast.KindSuper
}

func globFixedLen(node *ast.Node) int {
	switch node.Kind {
	case ast.KindText:
		return utf8.RuneCountInString(node.Value.(ast.Text).Text)
	case ast.KindSingle, ast.KindList, ast.KindRange:
		return 1
	case ast.KindPattern:
		total := 0
		for _, child := range node.Children {
			length := globFixedLen(child)
			if length <= 0 {
				return -1
			}
			total += length
		}
		return total
	case ast.KindAnyOf:
		total := -1
		for _, child := range node.Children {
			length := globFixedLen(child)
			if length < 0 {
				return -1
			}
			if total == -1 {
				total = length
			} else if total != length {
				return -1
			}
		}
		return total
	}
	return -1
}

func isASCII(value string) bool {
	for _, r := range value {
		if r >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
