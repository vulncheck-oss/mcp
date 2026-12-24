package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulncheck-oss/mcp/internal/client"
)

func TestMakeListAdvisoryBackupsHandler(t *testing.T) {
	tests := []struct {
		name       string
		clientResp []client.AdvisoryBackupEntry
		clientErr  error
		wantErr    bool
		wantTotal  int
		wantNames  []string
	}{
		{
			name: "returns feeds with availability",
			clientResp: []client.AdvisoryBackupEntry{
				{Name: "ghsa", Title: "GHSA", Available: true},
			},
			wantTotal: 1,
			wantNames: []string{"ghsa"},
		},
		{
			name:       "empty result",
			clientResp: []client.AdvisoryBackupEntry{},
			wantTotal:  0,
		},
		{
			name:      "client error propagates",
			clientErr: errors.New("unavailable"),
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mockClient{
				listAdvisoryBackupsFn: func(_ context.Context, _ string) ([]client.AdvisoryBackupEntry, error) {
					return tt.clientResp, tt.clientErr
				},
			}

			handler := MakeListAdvisoryBackupsHandler(mock)
			result, _, err := handler(context.Background(), nil, listAdvisoryBackupsArgs{})

			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			text := result.Content[0].(*mcp.TextContent).Text
			var got listAdvisoryBackupsResult
			require.NoError(t, json.Unmarshal([]byte(text), &got))
			assert.Equal(t, tt.wantTotal, got.Total)

			names := make([]string, 0, len(got.Data))
			for _, e := range got.Data {
				names = append(names, e.Name)
			}
			for _, wantName := range tt.wantNames {
				assert.Contains(t, names, wantName)
			}
		})
	}
}

// view goes to the API as given; the tool returns title, availability and, with
// view=full, description as the client got them.
func TestListAdvisoryBackups_View(t *testing.T) {
	var gotView string
	vc := &mockClient{
		listAdvisoryBackupsFn: func(_ context.Context, view string) ([]client.AdvisoryBackupEntry, error) {
			gotView = view
			return []client.AdvisoryBackupEntry{{Name: "ghsa", Title: "GHSA", Description: "Each record is one GitHub advisory.", Available: true}}, nil
		},
	}

	res, _, err := MakeListAdvisoryBackupsHandler(vc)(context.Background(), nil, listAdvisoryBackupsArgs{View: "full"})
	require.NoError(t, err)
	assert.Equal(t, "full", gotView)

	var got listAdvisoryBackupsResult
	require.NoError(t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &got))
	require.Len(t, got.Data, 1)
	assert.Equal(t, "GHSA", got.Data[0].Title)
	assert.Equal(t, "Each record is one GitHub advisory.", got.Data[0].Description)
	assert.True(t, got.Data[0].Available)
}

// The {eco}-packages entries GET /v4/backup lists for a Package Intelligence token are
// left out while package_intel is on, with a note saying where they went, and kept when it
// is off, since nothing else would reach them.
func TestListAdvisoryBackups_PackageBackups(t *testing.T) {
	entries := []client.AdvisoryBackupEntry{
		{Name: "ghsa", Title: "GHSA", Available: true},
		{Name: "npm-packages", Title: "npm packages (Package Intelligence)", Available: true},
		{Name: "redhat-packages", Title: "redhat packages (Package Intelligence)", Available: false},
	}
	vc := &mockClient{
		listAdvisoryBackupsFn: func(context.Context, string) ([]client.AdvisoryBackupEntry, error) {
			return slices.Clone(entries), nil
		},
	}
	list := func(t *testing.T) listAdvisoryBackupsResult {
		res, _, err := MakeListAdvisoryBackupsHandler(vc)(context.Background(), nil, listAdvisoryBackupsArgs{})
		require.NoError(t, err)
		var got listAdvisoryBackupsResult
		require.NoError(t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &got))
		return got
	}

	t.Run("left out while package_intel is on", func(t *testing.T) {
		t.Setenv(packageIntelEnv, "true")
		got := list(t)
		require.Len(t, got.Data, 1)
		assert.Equal(t, "ghsa", got.Data[0].Name)
		assert.Equal(t, 1, got.Total)
		assert.Equal(t, []string{packageBackupsLeftOutNote(2)}, got.Notes)
	})

	t.Run("kept when package_intel is off", func(t *testing.T) {
		t.Setenv(packageIntelEnv, "false")
		got := list(t)
		assert.Len(t, got.Data, 3)
		assert.Equal(t, 3, got.Total)
		assert.Empty(t, got.Notes)
	})
}
