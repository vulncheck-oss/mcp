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

func TestMakeListIndicesHandler(t *testing.T) {
	tests := []struct {
		name       string
		args       listIndicesArgs
		clientResp []client.Entry
		clientErr  error
		wantErr    bool
		wantTotal  int
		wantNames  []string
	}{
		{
			name: "returns index names and descriptions",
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
			args: listIndicesArgs{Search: "nvd"},
			clientResp: []client.Entry{
				{Name: "vulncheck-nvd2", Title: "NVD CVE data"},
				{Name: "initial-access", Title: "Initial access exploits"},
			},
			wantTotal: 1,
			wantNames: []string{"vulncheck-nvd2"},
		},
		{
			name: "search filters by title case-insensitively",
			args: listIndicesArgs{Search: "INITIAL"},
			clientResp: []client.Entry{
				{Name: "vulncheck-nvd2", Title: "NVD CVE data"},
				{Name: "initial-access", Title: "Initial access exploits"},
			},
			wantTotal: 1,
			wantNames: []string{"initial-access"},
		},
		{
			name: "search with no match returns empty",
			args: listIndicesArgs{Search: "nonexistent"},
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
				listIndicesFn: func(_ context.Context, _ string) ([]client.Entry, error) {
					return tt.clientResp, tt.clientErr
				},
			}

			handler := MakeListIndicesHandler(mock)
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

// The full catalogue is large and titles are the bulk of it, so a bare call
// returns names only. An agent is told to call this first, so its default cost
// matters more than its completeness.
func TestListIndices_OmitsTitlesByDefault(t *testing.T) {
	vc := &mockClient{
		listIndicesFn: func(_ context.Context, _ string) ([]client.Entry, error) {
			return []client.Entry{
				{Name: "exploits", Title: "a long description"},
				{Name: "vulncheck-nvd2", Title: "another long description"},
			}, nil
		},
	}

	res, _, err := MakeListIndicesHandler(vc)(context.Background(), nil, listIndicesArgs{})
	require.NoError(t, err)

	var got listEntriesResult
	require.NoError(t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &got))
	require.Len(t, got.Data, 2)
	for _, e := range got.Data {
		assert.NotEmpty(t, e.Name, "names are the point of the call")
		assert.Empty(t, e.Title)
	}
}

// A search narrows the set enough that titles are worth having, and asking for
// them separately would mean two calls to answer one question.
func TestListIndices_IncludesTitlesWhenSearching(t *testing.T) {
	vc := &mockClient{
		listIndicesFn: func(_ context.Context, _ string) ([]client.Entry, error) {
			return []client.Entry{
				{Name: "exploits", Title: "exploit intelligence"},
				{Name: "vulncheck-nvd2", Title: "vulnerability records"},
			}, nil
		},
	}

	res, _, err := MakeListIndicesHandler(vc)(context.Background(), nil, listIndicesArgs{Search: "exploit"})
	require.NoError(t, err)

	var got listEntriesResult
	require.NoError(t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &got))
	require.Len(t, got.Data, 1)
	assert.Equal(t, "exploit intelligence", got.Data[0].Title)
}

func TestListIndices_TitleOverrides(t *testing.T) {
	entries := []client.Entry{{Name: "exploits", Title: "exploit intelligence"}}
	vc := &mockClient{
		listIndicesFn: func(_ context.Context, _ string) ([]client.Entry, error) { return entries, nil },
	}
	on, off := true, false

	t.Run("forced on without a search", func(t *testing.T) {
		res, _, err := MakeListIndicesHandler(vc)(context.Background(), nil, listIndicesArgs{IncludeTitle: &on})
		require.NoError(t, err)
		var got listEntriesResult
		require.NoError(t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &got))
		assert.Equal(t, "exploit intelligence", got.Data[0].Title)
	})

	t.Run("forced off despite a search", func(t *testing.T) {
		res, _, err := MakeListIndicesHandler(vc)(context.Background(), nil,
			listIndicesArgs{Search: "exploit", IncludeTitle: &off})
		require.NoError(t, err)
		var got listEntriesResult
		require.NoError(t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &got))
		assert.Empty(t, got.Data[0].Title)
	})
}

func TestListIndices_View(t *testing.T) {
	t.Run("passes view through and returns the description", func(t *testing.T) {
		var gotView string
		vc := &mockClient{
			listIndicesFn: func(_ context.Context, view string) ([]client.Entry, error) {
				gotView = view
				return []client.Entry{
					{Name: "exploits", Title: "exploit intelligence", Description: "Each record is one exploit."},
				}, nil
			},
		}

		res, _, err := MakeListIndicesHandler(vc)(context.Background(), nil, listIndicesArgs{View: "full"})
		require.NoError(t, err)
		assert.Equal(t, "full", gotView)

		var got listEntriesResult
		require.NoError(t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &got))
		require.Len(t, got.Data, 1)
		assert.Equal(t, "Each record is one exploit.", got.Data[0].Description)
		assert.Empty(t, got.Data[0].Title, "include_title still governs the title")
	})

	t.Run("no view is sent as none", func(t *testing.T) {
		gotView := "unset"
		vc := &mockClient{
			listIndicesFn: func(_ context.Context, view string) ([]client.Entry, error) {
				gotView = view
				return []client.Entry{}, nil
			},
		}
		_, _, err := MakeListIndicesHandler(vc)(context.Background(), nil, listIndicesArgs{})
		require.NoError(t, err)
		assert.Empty(t, gotView)
	})

	t.Run("passes any view to the API, which validates it", func(t *testing.T) {
		var gotView string
		vc := &mockClient{
			listIndicesFn: func(_ context.Context, view string) ([]client.Entry, error) {
				gotView = view
				return nil, errors.New(`listing indices: HTTP 400: {"error":true,"errors":["invalid view \"Full\""]}`)
			},
		}
		_, _, err := MakeListIndicesHandler(vc)(context.Background(), nil, listIndicesArgs{View: "Full"})
		assert.Equal(t, "Full", gotView)
		require.ErrorContains(t, err, `invalid view \"Full\"`, "the API's 400 reaches the caller")
	})
}
