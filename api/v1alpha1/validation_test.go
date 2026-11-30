// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package v1alpha1

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseURN(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantPub   string
		wantName  string
		wantKind  string
		wantShort string
		wantError bool
	}{
		{
			name:      "standard URN with kind suffix",
			input:     "urn:air:acme.com:weather:mcp",
			wantPub:   "acme.com",
			wantName:  "weather",
			wantKind:  "mcp",
			wantShort: "weather",
		},
		{
			name:      "minimal URN without kind suffix",
			input:     "urn:air:example.com:weather-server",
			wantPub:   "example.com",
			wantName:  "weather-server",
			wantKind:  "",
			wantShort: "weather-server",
		},
		{
			name:      "slash-separated hierarchical name with kind",
			input:     "urn:air:corp.example.org:dept/finance/trading/trader:agent",
			wantPub:   "corp.example.org",
			wantName:  "dept/finance/trading/trader",
			wantKind:  "agent",
			wantShort: "trader",
		},
		{
			name:      "reject extra colon segments",
			input:     "urn:air:corp.example.org:dept:finance:trader:agent",
			wantError: true,
		},
		{
			name:      "reject dot-traversal in name",
			input:     "urn:air:acme.com:skills/../secret:skill",
			wantError: true,
		},
		{
			name:      "reject IP address publisher",
			input:     "urn:air:127.0.0.1:weather:mcp",
			wantError: true,
		},
		{
			name:      "reject single-label publisher",
			input:     "urn:air:localhost:weather:mcp",
			wantError: true,
		},
		{
			name:      "reject wrong prefix",
			input:     "https://acme.com/mcp/weather",
			wantError: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseURN(tc.input)
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected error for %q, got nil", tc.input)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.input, err)
			}
			if got.Publisher != tc.wantPub || got.Name != tc.wantName || got.Kind != tc.wantKind || got.ShortName() != tc.wantShort {
				t.Errorf("ParseURN(%q) = %+v (short=%q), want pub=%q name=%q kind=%q short=%q",
					tc.input, got, got.ShortName(), tc.wantPub, tc.wantName, tc.wantKind, tc.wantShort)
			}
		})
	}
}

func TestValidateArdEntry(t *testing.T) {
	validEntry := &ArdEntry{
		Identifier:  "urn:air:acme.com:weather:mcp",
		DisplayName: "Weather MCP Server",
		Type:        MediaTypeMCPServerCard,
		URL:         "https://api.acme.com/mcp/weather.json",
		RepresentativeQueries: []string{
			"what is the current wind speed in Chicago",
			"get the 5-day forecast for Seattle",
		},
	}
	warnings, err := ValidateArdEntry(validEntry)
	if err != nil {
		t.Fatalf("expected valid entry, got err: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("expected 0 warnings, got %v", warnings)
	}

	// Mutually exclusive url and data check
	bothEntry := *validEntry
	bothEntry.Data = json.RawMessage(`{"name":"inline"}`)
	if _, err := ValidateArdEntry(&bothEntry); err == nil {
		t.Error("expected error when both url and data are set")
	}

	// Missing representativeQueries produces a warning, not an error
	noQueries := *validEntry
	noQueries.RepresentativeQueries = nil
	warnings, err = ValidateArdEntry(&noQueries)
	if err != nil {
		t.Fatalf("expected no error when representativeQueries is omitted, got: %v", err)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "representativeQueries") {
		t.Errorf("expected warning about representativeQueries, got: %v", warnings)
	}
}
