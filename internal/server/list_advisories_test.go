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

func TestMakeListAdvisoriesHandler(t *testing.T) {
	tests := []struct {
		name       string
		clientResp []client.Entry
		clientErr  error
		wantErr    bool
		wantTotal  int
		wantNames  []string
	}{
		{
			name: "returns advisory names",
			clientResp: []client.Entry{
				{Name: "rockwell", Title: "Rockwell Automation Security Advisories"},
				{Name: "ubuntu", Title: "Ubuntu Security Notices"},
			},
			wantTotal: 2,
			wantNames: []string{"rockwell", "ubuntu"},
		},
		{
			name:       "empty result",
			clientResp: []client.Entry{},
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
				listAdvisoriesFn: func(_ context.Context, _ string) ([]client.Entry, error) {
					return tt.clientResp, tt.clientErr
				},
			}

			handler := MakeListAdvisoriesHandler(mock)
			result, _, err := handler(context.Background(), nil, listAdvisoriesArgs{})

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

// view goes to the API as given; the tool returns title and, with view=full,
// description as the client got them.
func TestListAdvisories_View(t *testing.T) {
	var gotView string
	vc := &mockClient{
		listAdvisoriesFn: func(_ context.Context, view string) ([]client.Entry, error) {
			gotView = view
			return []client.Entry{{Name: "rockwell", Title: "Rockwell Automation Security Advisories", Description: "Each record is one Rockwell advisory."}}, nil
		},
	}

	res, _, err := MakeListAdvisoriesHandler(vc)(context.Background(), nil, listAdvisoriesArgs{View: "full"})
	require.NoError(t, err)
	assert.Equal(t, "full", gotView)

	var got listEntriesResult
	require.NoError(t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &got))
	require.Len(t, got.Data, 1)
	assert.Equal(t, "Rockwell Automation Security Advisories", got.Data[0].Title)
	assert.Equal(t, "Each record is one Rockwell advisory.", got.Data[0].Description)
}
