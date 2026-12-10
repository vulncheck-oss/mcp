package client

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every catalogue listing sends view as given (left off when empty, validated by the
// API), returns title, and returns description only with view=full: on the v3
// listings' basic view the API repeats the title there, which is not passed on.
func TestListings(t *testing.T) {
	listings := []struct {
		name    string
		path    string
		errText string
		call    func(vc *VulncheckClient, ctx context.Context, view string) ([]listingRow, error)
	}{
		{"backups", "/v3/backup", "listing backups", func(vc *VulncheckClient, ctx context.Context, view string) ([]listingRow, error) {
			es, err := vc.ListBackups(ctx, view)
			return entriesOf(es), err
		}},
		{"advisories", "/v4/advisory/list", "listing advisories", func(vc *VulncheckClient, ctx context.Context, view string) ([]listingRow, error) {
			es, err := vc.ListAdvisories(ctx, view)
			return entriesOf(es), err
		}},
		{"advisory backups", "/v4/backup", "listing advisory backups", func(vc *VulncheckClient, ctx context.Context, view string) ([]listingRow, error) {
			es, err := vc.ListAdvisoryBackups(ctx, view)
			out := make([]listingRow, 0, len(es))
			for _, e := range es {
				out = append(out, listingRow{e.Name, e.Title, e.Description})
			}
			return out, err
		}},
	}

	for _, l := range listings {
		for _, view := range []string{"", "basic", "full"} {
			t.Run(l.name+"/"+view, func(t *testing.T) {
				vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
					assert.Equal(t, l.path, r.URL.Path)
					assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
					want := ""
					if view != "" {
						want = "view=" + view
					}
					assert.Equal(t, want, r.URL.RawQuery)

					description := "A10 Networks Security Advisories" // the v3 basic view's deprecated copy of the title
					if view == "full" {
						description = "Each record is one A10 advisory."
					}
					return jsonResp(200, map[string]any{"data": []map[string]any{
						{"name": "a10", "title": "A10 Networks Security Advisories", "description": description, "available": true},
					}}), nil
				})

				entries, err := l.call(vc, t.Context(), view)
				require.NoError(t, err)
				require.Len(t, entries, 1)
				assert.Equal(t, "a10", entries[0].name)
				assert.Equal(t, "A10 Networks Security Advisories", entries[0].title)
				if view == "full" {
					assert.Equal(t, "Each record is one A10 advisory.", entries[0].description)
				} else if l.name != "advisory backups" {
					assert.Empty(t, entries[0].description, "the basic view's title copy is not passed on")
				}
			})
		}

		t.Run(l.name+"/empty data is an empty list", func(t *testing.T) {
			vc := newAPITestClient(func(_ *http.Request) (*http.Response, error) {
				return jsonResp(200, map[string]any{}), nil
			})
			entries, err := l.call(vc, t.Context(), "")
			require.NoError(t, err)
			assert.Empty(t, entries)
		})

		t.Run(l.name+"/the API's 400 carries its message", func(t *testing.T) {
			vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
				assert.Equal(t, "view=bogus", r.URL.RawQuery, "an invalid view is still sent; the API validates it")
				return errResp(400), nil
			})
			_, err := l.call(vc, t.Context(), "bogus")
			require.ErrorContains(t, err, l.errText+": HTTP 400")
			assert.ErrorContains(t, err, `"message":"error"`)
		})
	}
}

// listingRow is the part of a listing entry these tests check, whichever type it came in.
type listingRow struct{ name, title, description string }

func entriesOf(es []Entry) []listingRow {
	out := make([]listingRow, 0, len(es))
	for _, e := range es {
		out = append(out, listingRow{e.Name, e.Title, e.Description})
	}
	return out
}
