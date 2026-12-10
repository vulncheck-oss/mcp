package client

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListIndices(t *testing.T) {
	t.Run("returns entries", func(t *testing.T) {
		vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
			assert.Equal(t, "/v3/index", r.URL.Path)
			assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
			assert.Equal(t, "vulncheck-mcp/test", r.Header.Get("User-Agent"))
			assert.Empty(t, r.URL.RawQuery, "no view sends no query, so the API's default applies")
			return jsonResp(200, map[string]any{
				"data": []map[string]any{
					{"name": "vulncheck-nvd2", "title": "NVD2", "description": "NVD2", "href": "https://api.vulncheck.com/v3/index/vulncheck-nvd2"},
				},
			}), nil
		})
		entries, err := vc.ListIndices(t.Context(), "")
		require.NoError(t, err)
		require.Len(t, entries, 1)
		assert.Equal(t, "vulncheck-nvd2", entries[0].Name)
		assert.Equal(t, "NVD2", entries[0].Title)
		assert.Empty(t, entries[0].Description, "the basic view's description repeats the title (deprecated) and is not passed on")
	})

	t.Run("passes view through and keeps the full view's description", func(t *testing.T) {
		vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
			assert.Equal(t, "view=full", r.URL.RawQuery)
			return jsonResp(200, map[string]any{
				"data": []map[string]any{
					{"name": "vulncheck-nvd2", "title": "NVD2", "description": "Each record is one CVE."},
				},
			}), nil
		})
		entries, err := vc.ListIndices(t.Context(), "full")
		require.NoError(t, err)
		require.Len(t, entries, 1)
		assert.Equal(t, "NVD2", entries[0].Title)
		assert.Equal(t, "Each record is one CVE.", entries[0].Description)
	})

	t.Run("empty data is an empty list", func(t *testing.T) {
		vc := newAPITestClient(func(_ *http.Request) (*http.Response, error) {
			return jsonResp(200, map[string]any{}), nil
		})
		entries, err := vc.ListIndices(t.Context(), "")
		require.NoError(t, err)
		assert.NotNil(t, entries)
		assert.Empty(t, entries)
	})

	t.Run("HTTP error carries status and body", func(t *testing.T) {
		vc := newAPITestClient(func(_ *http.Request) (*http.Response, error) {
			return errResp(400), nil
		})
		_, err := vc.ListIndices(t.Context(), "full")
		require.Error(t, err)
		require.ErrorContains(t, err, "listing indices: HTTP 400")
		assert.ErrorContains(t, err, `"message":"error"`)
	})
}
