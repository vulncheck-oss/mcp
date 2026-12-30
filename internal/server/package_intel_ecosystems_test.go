package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulncheck-oss/mcp/internal/client"
)

// fixClock pins the clock staleness is measured against.
func fixClock(t *testing.T, at time.Time) {
	t.Helper()
	prev := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = prev })
}

var catalogNow = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func ecosystem(id string, entitled bool, published string) client.Ecosystem {
	return client.Ecosystem{
		ID: id, Kind: "os", PurlTypes: []string{"deb"}, Entitled: entitled, LastPublished: published,
		Features: map[string]bool{"package_lookup": true, "reverse_lookup": true, "browse": true},
	}
}

func TestPackageIntelListEcosystems(t *testing.T) {
	fixClock(t, catalogNow)
	fresh := "2026-12-11T03:17:12.52Z"
	old := "2026-11-01T00:00:00Z"

	tests := []struct {
		name      string
		args      packageIntelListEcosystemsArgs
		rows      []client.Ecosystem
		wantKind  string
		wantNotes []string
	}{
		{
			name:     "entitled and fresh carries no notes",
			args:     packageIntelListEcosystemsArgs{Kind: " OS "},
			rows:     []client.Ecosystem{ecosystem("debian", true, fresh), ecosystem("centos", false, "")},
			wantKind: "os",
		},
		{
			name:      "nothing entitled warns before the 402s",
			rows:      []client.Ecosystem{ecosystem("debian", false, fresh), ecosystem("npm", false, fresh)},
			wantNotes: []string{noneEntitledNote},
		},
		{
			name:      "stale rows are named; rows with no publication time are not",
			rows:      []client.Ecosystem{ecosystem("debian", true, fresh), ecosystem("arch", true, old), ecosystem("centos", true, "")},
			wantNotes: []string{staleNote([]string{"arch"})},
		},
		{
			name: "an empty catalog is not called unentitled",
			rows: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotKind string
			mock := &mockClient{
				packageIntelListEcosystemsFn: func(_ context.Context, kind string) (*client.EcosystemsResult, error) {
					gotKind = kind
					return &client.EcosystemsResult{Data: tt.rows}, nil
				},
			}
			result, _, err := packageIntelListEcosystemsHandler(mock)(t.Context(), nil, tt.args)
			require.NoError(t, err)
			assert.Equal(t, tt.wantKind, gotKind)

			got := decodePayload(t, result)
			require.Contains(t, got, "data")
			assert.Len(t, got["data"], len(tt.rows))
			if tt.wantNotes == nil {
				assert.NotContains(t, got, "notes")
			} else {
				assert.Equal(t, toAny(tt.wantNotes), got["notes"])
			}
		})
	}
}

func TestPackageIntelListEcosystems_RejectsUnknownKind(t *testing.T) {
	mock := &mockClient{
		packageIntelListEcosystemsFn: func(context.Context, string) (*client.EcosystemsResult, error) {
			t.Fatal("no request should be sent")
			return nil, nil
		},
	}
	_, _, err := packageIntelListEcosystemsHandler(mock)(t.Context(), nil, packageIntelListEcosystemsArgs{Kind: "distro"})
	require.ErrorContains(t, err, "kind must be language or os")
}

func TestPackageIntelGetEcosystem(t *testing.T) {
	fixClock(t, catalogNow)

	t.Run("resolves an alias and passes the row through", func(t *testing.T) {
		var got string
		row := ecosystem("redhat", true, "2026-12-11T00:00:00Z")
		row.Releases = []client.EcosystemRelease{{ID: "8", Distro: "redhat-8"}, {ID: "9", Distro: "redhat-9"}}
		row.Features["future_lookup"] = true
		mock := &mockClient{
			packageIntelGetEcosystemFn: func(_ context.Context, eco string) (*client.EcosystemResult, error) {
				got = eco
				return &client.EcosystemResult{Data: row}, nil
			},
		}
		result, _, err := packageIntelGetEcosystemHandler(mock)(t.Context(), nil, packageIntelGetEcosystemArgs{Ecosystem: " rhel "})
		require.NoError(t, err)
		assert.Equal(t, "rhel", got)

		out := decodePayload(t, result)
		data, ok := out["data"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "redhat", data["id"])
		assert.Equal(t, true, data["entitled"])
		assert.Contains(t, data["features"], "future_lookup", "a lookup the API adds later reaches the caller")
		assert.Equal(t, []any{map[string]any{"id": "8", "distro": "redhat-8"}, map[string]any{"id": "9", "distro": "redhat-9"}}, data["releases"],
			"releases reach the caller with their distro= spelling")
		assert.NotContains(t, out, "notes")
	})

	t.Run("flags a stale ecosystem", func(t *testing.T) {
		mock := &mockClient{
			packageIntelGetEcosystemFn: func(context.Context, string) (*client.EcosystemResult, error) {
				return &client.EcosystemResult{Data: ecosystem("arch", true, "2026-10-01T00:00:00Z")}, nil
			},
		}
		result, _, err := packageIntelGetEcosystemHandler(mock)(t.Context(), nil, packageIntelGetEcosystemArgs{Ecosystem: "arch"})
		require.NoError(t, err)
		assert.Equal(t, []any{staleNote([]string{"arch"})}, decodePayload(t, result)["notes"])
	})
}

func TestPackageIntelGetEcosystem_Errors(t *testing.T) {
	h := func(err error) error {
		mock := &mockClient{
			packageIntelGetEcosystemFn: func(context.Context, string) (*client.EcosystemResult, error) { return nil, err },
		}
		_, _, got := packageIntelGetEcosystemHandler(mock)(t.Context(), nil, packageIntelGetEcosystemArgs{Ecosystem: "nope"})
		return got
	}

	err := h(&client.PackageIntelError{StatusCode: 422, Code: "ecosystem_not_covered", Details: map[string]string{"ecosystem": "nope"}})
	require.ErrorContains(t, err, `"nope" is not a Package Intelligence ecosystem; call package_intel with operation list_ecosystems`)

	err = h(errors.New("connection refused"))
	require.ErrorContains(t, err, "getting ecosystem nope: connection refused")

	mock := &mockClient{
		packageIntelGetEcosystemFn: func(context.Context, string) (*client.EcosystemResult, error) {
			t.Fatal("no request should be sent")
			return nil, nil
		},
	}
	_, _, err = packageIntelGetEcosystemHandler(mock)(t.Context(), nil, packageIntelGetEcosystemArgs{Ecosystem: " "})
	require.ErrorContains(t, err, "ecosystem is required")
}
