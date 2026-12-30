// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/config/schema"
	legacyglob "go.opentelemetry.io/obi/internal/third_party/legacyglob"
	"go.opentelemetry.io/obi/pkg/appolly/services"
)

func TestGlobPatternConversionSupport(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		pattern   string
		supported bool
		candidate string
		legacy    bool
		regex     bool
	}{
		{
			name:      "unicode single-rune suffix",
			pattern:   "/srv/é?",
			supported: false,
			candidate: "/srv/éx",
			legacy:    false,
			regex:     true,
		},
		{
			name:      "unicode after single-rune wildcard",
			pattern:   "/srv/?x",
			supported: false,
			candidate: "/srv/éx",
			legacy:    false,
			regex:     true,
		},
		{
			name:      "unicode literal with trailing wildcard",
			pattern:   "/srv/é*",
			supported: true,
			candidate: "/srv/éx",
			legacy:    true,
			regex:     true,
		},
		{
			name:      "unicode literal",
			pattern:   "/srv/é",
			supported: true,
			candidate: "/srv/é",
			legacy:    true,
			regex:     true,
		},
		{
			name:      "trailing single-rune wildcards",
			pattern:   "/srv/??",
			supported: true,
			candidate: "/srv/éx",
			legacy:    true,
			regex:     true,
		},
		{
			name:      "overlapping prefix and suffix",
			pattern:   "a*a",
			supported: false,
			candidate: "a",
			legacy:    true,
			regex:     false,
		},
		{
			name:      "fixed run with later literal",
			pattern:   "a?b",
			supported: false,
			candidate: "aéb",
			legacy:    false,
			regex:     true,
		},
		{
			name:      "single-rune wildcard only",
			pattern:   "?",
			supported: false,
			candidate: "",
			legacy:    true,
			regex:     false,
		},
		{
			name:      "wildcard before trailing run",
			pattern:   "*a?",
			supported: false,
			candidate: "aé",
			legacy:    false,
			regex:     true,
		},
		{
			name:      "literal alternatives",
			pattern:   "{[a,b],c}",
			supported: true,
			candidate: "c",
			legacy:    true,
			regex:     true,
		},
		{
			name:      "default collector exclusion",
			pattern:   "*otelcol-contrib[!/]*",
			supported: true,
			candidate: "otelcol-contribé",
			legacy:    true,
			regex:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.supported, globPatternSupported(tt.pattern))
			legacy := legacyglob.MustCompile(tt.pattern)
			require.Equal(t, tt.legacy, legacy.Match(tt.candidate))
			require.Equal(t, tt.regex, regexp.MustCompile(globPatternsRegex([]string{tt.pattern})).MatchString(tt.candidate))
		})
	}
}

func TestUnsupportedGlobPatternsReportsUnicodeConversion(t *testing.T) {
	t.Parallel()

	cfg := defaultRuntimeConfig()
	cfg.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
		{Path: services.NewGlob("/srv/é?")},
	}
	cfg.Exec = services.NewRegexp("^/srv/api$")

	require.False(t, cfg.Discovery.ExcludeInstrument[0].Path.MatchString("/srv/éx"))
	require.Equal(t, []string{"/srv/é?"}, UnsupportedGlobPatterns(&cfg))

	_, ext := RuntimeToV2(&cfg)
	var converted string
	for _, rule := range ext.Capture.Rules {
		if rule.Action != schema.CaptureActionExclude || rule.Match.Process.ExePathRegex == "" {
			continue
		}
		if regexp.MustCompile(rule.Match.Process.ExePathRegex).MatchString("/srv/éx") {
			converted = rule.Match.Process.ExePathRegex
			break
		}
	}
	require.Equal(t, `(?s)^(?:/srv/é.)$`, converted)

	safe := defaultRuntimeConfig()
	safe.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
		{Path: services.NewGlob("/srv/é*")},
	}
	safe.Exec = services.NewRegexp("^/srv/api$")
	require.Empty(t, UnsupportedGlobPatterns(&safe))

	globOnly := defaultRuntimeConfig()
	globOnly.Discovery.ExcludeInstrument = services.GlobDefinitionCriteria{
		{Path: services.NewGlob("/srv/é?")},
	}
	require.Empty(t, UnsupportedGlobPatterns(&globOnly))
}
