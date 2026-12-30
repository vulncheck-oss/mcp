package client

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackageIntelVulnerabilityPackages(t *testing.T) {
	tests := []struct {
		name      string
		q         VulnerabilityPackagesQuery
		wantPath  string
		wantQuery url.Values
	}{
		{
			name:      "id only",
			q:         VulnerabilityPackagesQuery{ID: "CVE-2022-42889"},
			wantPath:  "/v4/package/vulnerability/CVE-2022-42889",
			wantQuery: url.Values{},
		},
		{
			name: "every filter and paging",
			q: VulnerabilityPackagesQuery{
				ID: "CVE-2022-42889", Ecosystem: "debian,maven", Release: "12", Status: "all",
				Entitlements: "ubuntu-pro", Binary: true, Cursor: "c1", Limit: 50,
			},
			wantPath: "/v4/package/vulnerability/CVE-2022-42889",
			wantQuery: url.Values{
				"ecosystem": {"debian,maven"}, "release": {"12"}, "status": {"all"}, "entitlements": {"ubuntu-pro"},
				"binary": {"true"}, "cursor": {"c1"}, "limit": {"50"},
			},
		},
		{
			name:      "id is path-escaped",
			q:         VulnerabilityPackagesQuery{ID: "CVE-1/../x"},
			wantPath:  "/v4/package/vulnerability/CVE-1/../x",
			wantQuery: url.Values{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, tt.wantPath, r.URL.Path)
				assert.NotContains(t, r.URL.EscapedPath(), "/../", "a slash in the id must not become a path separator")
				if strings.Contains(tt.q.ID, "/") {
					assert.Contains(t, r.URL.EscapedPath(), "%2F", "a slash in the id is sent escaped")
				}
				assert.Equal(t, tt.wantQuery, r.URL.Query())
				return rawResp(http.StatusOK, `{
				  "_benchmark": 0.3,
				  "_meta": {"timestamp": "t", "total_documents": 2, "query": {"id": "CVE-2022-42889", "binary": false},
				            "next_cursor": null,
				            "coverage": [{"ecosystem": "maven", "covered": true, "source_packages": null},
				                         {"ecosystem": "debian", "covered": true, "source_packages": 1}]},
				  "data": [{"purl": "pkg:maven/org.apache.commons/commons-text", "ecosystem": "maven", "kind": "language",
				            "name": "commons-text", "namespace": "org.apache.commons", "status": "affected",
				            "fixed_version": "1.10.0", "affected_range": {"introduced": "1.5", "fixed": "1.10.0"},
				            "remediations": [], "source": "ghsa", "inherited_from": null}]
				}`), nil
			})

			res, err := vc.PackageIntelVulnerabilityPackages(t.Context(), tt.q)
			require.NoError(t, err)
			assert.Nil(t, res.Meta.NextCursor, "a null cursor ends the walk")
			assert.Equal(t, "CVE-2022-42889", res.Meta.Query.ID)
			require.Len(t, res.Meta.Coverage, 2)
			assert.Nil(t, res.Meta.Coverage[0].SourcePackages)
			require.NotNil(t, res.Meta.Coverage[1].SourcePackages)
			assert.Equal(t, 1, *res.Meta.Coverage[1].SourcePackages)
			require.Len(t, res.Data, 1)
			assert.Equal(t, "pkg:maven/org.apache.commons/commons-text", res.Data[0].Purl)
			assert.Equal(t, "1.10.0", *res.Data[0].FixedVersion)
		})
	}
}

func TestPackageIntelVulnerabilityPackages_NextCursor(t *testing.T) {
	vc := newAPITestClient(func(*http.Request) (*http.Response, error) {
		return rawResp(http.StatusOK, `{"_benchmark":0,"_meta":{"timestamp":"t","total_documents":500,
		  "query":{"id":"CVE-1","binary":false},"next_cursor":"next","coverage":[]},"data":[]}`), nil
	})
	res, err := vc.PackageIntelVulnerabilityPackages(t.Context(), VulnerabilityPackagesQuery{ID: "CVE-1"})
	require.NoError(t, err)
	require.NotNil(t, res.Meta.NextCursor)
	assert.Equal(t, "next", *res.Meta.NextCursor)
}

func TestPackageIntelPathParamsRequired(t *testing.T) {
	vc := newAPITestClient(func(*http.Request) (*http.Response, error) {
		t.Fatal("no request should be sent")
		return nil, nil
	})

	_, err := vc.PackageIntelVulnerabilityPackages(t.Context(), VulnerabilityPackagesQuery{})
	require.ErrorIs(t, err, ErrNoVulnerabilityID)

	_, err = vc.PackageIntelGetEcosystem(t.Context(), "")
	require.ErrorIs(t, err, ErrNoEcosystem)
}

const ecosystemRow = `{"id": "debian", "kind": "os", "purl_types": ["deb"],
  "features": {"package_lookup": true, "reverse_lookup": true, "browse": true},
  "entitled": false, "entitlements": ["freexian-elts"], "last_published": "2026-12-11T00:00:00Z",
  "package_count": 40000, "releases": [{"id": "11", "distro": "debian-11"}, {"id": "12", "distro": "debian-12"}]}`

func TestPackageIntelListEcosystems(t *testing.T) {
	tests := []struct {
		name      string
		kind      string
		wantQuery url.Values
	}{
		{name: "all kinds", wantQuery: url.Values{}},
		{name: "os only", kind: "os", wantQuery: url.Values{"kind": {"os"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
				assert.Equal(t, "/v4/package/ecosystem", r.URL.Path)
				assert.Equal(t, tt.wantQuery, r.URL.Query())
				return rawResp(http.StatusOK, `{"_benchmark":0,"_meta":{"timestamp":"t","total_documents":1},"data":[`+ecosystemRow+`]}`), nil
			})
			res, err := vc.PackageIntelListEcosystems(t.Context(), tt.kind)
			require.NoError(t, err)
			require.Len(t, res.Data, 1)
			eco := res.Data[0]
			assert.Equal(t, "debian", eco.ID)
			assert.False(t, eco.Entitled)
			assert.Equal(t, map[string]bool{"package_lookup": true, "reverse_lookup": true, "browse": true}, eco.Features)
			assert.Equal(t, []EcosystemRelease{{ID: "11", Distro: "debian-11"}, {ID: "12", Distro: "debian-12"}}, eco.Releases)
		})
	}
}

func TestPackageIntelGetEcosystem(t *testing.T) {
	vc := newAPITestClient(func(r *http.Request) (*http.Response, error) {
		assert.Equal(t, "/v4/package/ecosystem/rhel", r.URL.Path)
		return rawResp(http.StatusOK, `{"_benchmark":0,"_meta":{"timestamp":"t"},"data":`+ecosystemRow+`}`), nil
	})
	res, err := vc.PackageIntelGetEcosystem(t.Context(), "rhel")
	require.NoError(t, err)
	assert.Equal(t, "debian", res.Data.ID)
	assert.Equal(t, 40000, res.Data.PackageCount)
	assert.Equal(t, []EcosystemRelease{{ID: "11", Distro: "debian-11"}, {ID: "12", Distro: "debian-12"}}, res.Data.Releases,
		"releases carry the distro= spelling the API serves")
}

func TestPackageIntelGetEcosystem_Unsupported(t *testing.T) {
	vc := newAPITestClient(func(*http.Request) (*http.Response, error) {
		return rawResp(http.StatusUnprocessableEntity,
			`{"error":true,"errors":["ecosystem nope is not covered; see /ecosystems"],"code":"ecosystem_not_covered","details":{"ecosystem":"nope"}}`), nil
	})
	_, err := vc.PackageIntelGetEcosystem(t.Context(), "nope")
	var pe *PackageIntelError
	require.ErrorAs(t, err, &pe)
	assert.Equal(t, "ecosystem_not_covered", pe.Code)
	assert.Equal(t, "nope", pe.Details["ecosystem"])
	assert.NotErrorIs(t, err, ErrRoleRequired)
}
