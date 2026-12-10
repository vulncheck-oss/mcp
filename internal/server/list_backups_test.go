package server

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulncheck-oss/mcp/internal/client"
)

func TestMakeListBackupsHandler(t *testing.T) {
	tests := []struct {
		name       string
		args       listBackupsArgs
		clientResp []client.Entry
		clientErr  error
		wantErr    bool
		wantTotal  int
		wantNames  []string
	}{
		{
			name: "returns index names and titles",
			clientResp: []client.Entry{
				{Name: "vulncheck-nvd2", Title: "NVD CVE data"},
				{Name: "initial-access", Title: "Initial access exploits"},
			},
			wantTotal: 2,
			wantNames: []string{"vulncheck-nvd2", "initial-access"},
		},
		{
			name:       "empty result",
			clientResp: []client.Entry{},
			wantTotal:  0,
		},
		{
			name:      "client error propagates",
			clientErr: errors.New("auth failed"),
			wantErr:   true,
		},
		{
			name: "search filters by name",
			args: listBackupsArgs{Search: "nvd"},
			clientResp: []client.Entry{
				{Name: "vulncheck-nvd2", Title: "NVD CVE data"},
				{Name: "initial-access", Title: "Initial access exploits"},
			},
			wantTotal: 1,
			wantNames: []string{"vulncheck-nvd2"},
		},
		{
			name: "search filters by title case-insensitively",
			args: listBackupsArgs{Search: "INITIAL"},
			clientResp: []client.Entry{
				{Name: "vulncheck-nvd2", Title: "NVD CVE data"},
				{Name: "initial-access", Title: "Initial access exploits"},
			},
			wantTotal: 1,
			wantNames: []string{"initial-access"},
		},
		{
			name: "search with no match returns empty",
			args: listBackupsArgs{Search: "nonexistent"},
			clientResp: []client.Entry{
				{Name: "vulncheck-nvd2", Title: "NVD CVE data"},
			},
			wantTotal: 0,
		},
		{
			name: "empty search returns all entries",
			clientResp: []client.Entry{
				{Name: "vulncheck-nvd2", Title: "NVD CVE data"},
				{Name: "initial-access", Title: "Initial access exploits"},
			},
			wantTotal: 2,
			wantNames: []string{"vulncheck-nvd2", "initial-access"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mockClient{
				listBackupsFn: func(_ context.Context, _ string) ([]client.Entry, error) {
					return tt.clientResp, tt.clientErr
				},
			}

			handler := MakeListBackupsHandler(mock)
			result, _, err := handler(context.Background(), nil, tt.args)

			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			text := result.Content[0].(*mcp.TextContent).Text
			var got listEntriesResult
			require.NoError(t, json.Unmarshal([]byte(text), &got))
			assert.Equal(t, tt.wantTotal, got.Total)

			names := make([]string, len(got.Data))
			for i, e := range got.Data {
				names[i] = e.Name
			}
			for _, wantName := range tt.wantNames {
				assert.Contains(t, names, wantName)
			}
		})
	}
}

// view goes to the API as given, and a search still matches the title with view=full.
func TestListBackups_View(t *testing.T) {
	var gotView string
	vc := &mockClient{
		listBackupsFn: func(_ context.Context, view string) ([]client.Entry, error) {
			gotView = view
			return []client.Entry{
				{Name: "a10", Title: "A10 Networks Security Advisories", Description: "Each record is one A10 advisory."},
				{Name: "abb", Title: "ABB Vulnerabilities", Description: "Each record is one ABB advisory."},
			}, nil
		},
	}

	res, _, err := MakeListBackupsHandler(vc)(context.Background(), nil, listBackupsArgs{View: "full", Search: "networks"})
	require.NoError(t, err)
	assert.Equal(t, "full", gotView)

	var got listEntriesResult
	require.NoError(t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &got))
	require.Len(t, got.Data, 1)
	assert.Equal(t, "a10", got.Data[0].Name)
	assert.Equal(t, "Each record is one A10 advisory.", got.Data[0].Description)
}
