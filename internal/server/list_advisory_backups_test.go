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
