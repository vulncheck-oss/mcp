package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulncheck-oss/mcp/internal/client"
	vulncheck "github.com/vulncheck-oss/sdk-go-v2/v2"
)

func TestPackageIntelGetBackup(t *testing.T) {
	feed, url, sum := "redhat-packages", "https://serve.vulncheck.com/redhat.zip?sig", "abc123"

	tests := []struct {
		name      string
		available bool
		wantNote  string
	}{
		{name: "available: URLs, and a note to check sha256", available: true, wantNote: backupDownloadNote},
		{name: "not published yet: no URLs, and not a refusal", available: false, wantNote: noBackupYetNote("redhat")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotEco, gotID string
			mock := &mockClient{
				packageIntelGetEcosystemFn: func(_ context.Context, eco string) (*client.EcosystemResult, error) {
					gotEco = eco
					return &client.EcosystemResult{Data: ecosystem("redhat", true, "2026-12-11T00:00:00Z")}, nil
				},
				packageIntelBackupFn: func(_ context.Context, id string) (*vulncheck.BackupBackupResponse, error) {
					gotID = id
					resp := &vulncheck.BackupBackupResponse{Feed: &feed, Available: &tt.available}
					if tt.available {
						resp.Url, resp.Sha256 = &url, &sum
					}
					return resp, nil
				},
			}

			result, _, err := packageIntelGetBackupHandler(mock)(t.Context(), nil, packageIntelGetBackupArgs{Ecosystem: " rhel "})
			require.NoError(t, err)
			assert.Equal(t, "rhel", gotEco, "the alias goes to the catalog")
			assert.Equal(t, "redhat", gotID, "the backup is named after the catalog id, not the alias")

			out := decodePayload(t, result)
			assert.Equal(t, "redhat", out["ecosystem"])
			data, ok := out["data"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, feed, data["feed"])
			assert.Equal(t, tt.available, data["available"])
			assert.Equal(t, []any{tt.wantNote}, out["notes"])
		})
	}
}

// A model that read a backup name off GET /v4/backup and passes it as the ecosystem still
// reaches the catalog with the ecosystem.
func TestPackageIntelGetBackup_AcceptsTheBackupName(t *testing.T) {
	var gotEco, gotID string
	available := true
	mock := &mockClient{
		packageIntelGetEcosystemFn: func(_ context.Context, eco string) (*client.EcosystemResult, error) {
			gotEco = eco
			return &client.EcosystemResult{Data: ecosystem("npm", true, "2026-12-11T00:00:00Z")}, nil
		},
		packageIntelBackupFn: func(_ context.Context, id string) (*vulncheck.BackupBackupResponse, error) {
			gotID = id
			return &vulncheck.BackupBackupResponse{Available: &available}, nil
		},
	}
	_, _, err := packageIntelGetBackupHandler(mock)(t.Context(), nil, packageIntelGetBackupArgs{Ecosystem: "npm-packages"})
	require.NoError(t, err)
	assert.Equal(t, "npm", gotEco)
	assert.Equal(t, "npm", gotID)
}

func TestPackageIntelGetBackup_Errors(t *testing.T) {
	noBackup := func(t *testing.T) func(context.Context, string) (*vulncheck.BackupBackupResponse, error) {
		return func(context.Context, string) (*vulncheck.BackupBackupResponse, error) {
			t.Fatal("no backup request should be sent")
			return nil, nil
		}
	}

	t.Run("an unknown ecosystem points at list_ecosystems", func(t *testing.T) {
		mock := &mockClient{
			packageIntelGetEcosystemFn: func(context.Context, string) (*client.EcosystemResult, error) {
				return nil, &client.PackageIntelError{StatusCode: 422, Code: "ecosystem_not_covered"}
			},
			packageIntelBackupFn: noBackup(t),
		}
		_, _, err := packageIntelGetBackupHandler(mock)(t.Context(), nil, packageIntelGetBackupArgs{Ecosystem: "nope"})
		require.ErrorContains(t, err, `"nope" is not a Package Intelligence ecosystem`)
	})

	t.Run("an ecosystem with no dataset to browse has no backup to ask for", func(t *testing.T) {
		row := ecosystem("centos", true, "")
		row.Features["browse"] = false
		mock := &mockClient{
			packageIntelGetEcosystemFn: func(context.Context, string) (*client.EcosystemResult, error) {
				return &client.EcosystemResult{Data: row}, nil
			},
			packageIntelBackupFn: noBackup(t),
		}
		_, _, err := packageIntelGetBackupHandler(mock)(t.Context(), nil, packageIntelGetBackupArgs{Ecosystem: "centos"})
		require.ErrorContains(t, err, "centos has no package backup")
		assert.NotContains(t, err.Error(), "yet", "nothing says the backup will appear later")
	})

	t.Run("a 402 carries the subscription hint", func(t *testing.T) {
		mock := &mockClient{
			packageIntelGetEcosystemFn: func(context.Context, string) (*client.EcosystemResult, error) {
				return &client.EcosystemResult{Data: ecosystem("npm", false, "2026-12-11T00:00:00Z")}, nil
			},
			packageIntelBackupFn: func(context.Context, string) (*vulncheck.BackupBackupResponse, error) {
				return nil, &client.PackageIntelError{StatusCode: 402, Errors: []string{"subscription required"}}
			},
		}
		_, _, err := packageIntelGetBackupHandler(mock)(t.Context(), nil, packageIntelGetBackupArgs{Ecosystem: "npm"})
		require.ErrorIs(t, err, client.ErrRoleRequired)
		require.ErrorContains(t, err, "getting the npm-packages backup")
		require.ErrorContains(t, err, backupRoleRequiredHint)
		assert.NotContains(t, err.Error(), "search_purls", "a download has no lookup to fall back to")
	})

	t.Run("an empty ecosystem sends nothing", func(t *testing.T) {
		mock := &mockClient{
			packageIntelGetEcosystemFn: func(context.Context, string) (*client.EcosystemResult, error) {
				t.Fatal("no request should be sent")
				return nil, nil
			},
			packageIntelBackupFn: noBackup(t),
		}
		_, _, err := packageIntelGetBackupHandler(mock)(t.Context(), nil, packageIntelGetBackupArgs{Ecosystem: " "})
		require.ErrorContains(t, err, "ecosystem is required")
	})
}
