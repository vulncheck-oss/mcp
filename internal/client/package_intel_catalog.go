package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
)

// ErrNoVulnerabilityID and ErrNoEcosystem guard the path-parameter routes: an empty
// segment would otherwise send the request to a different route (the catalog listing, or
// whatever the gateway makes of a trailing slash) instead of failing here.
var (
	ErrNoVulnerabilityID = errors.New("no vulnerability id")
	ErrNoEcosystem       = errors.New("no ecosystem")
)

// VulnerabilityPackagesQuery is GET /v4/package/vulnerability/{id}: what
// a CVE hits across every ecosystem, a page at a time.
type VulnerabilityPackagesQuery struct {
	ID           string // a CVE id
	Ecosystem    string // comma-separated catalog ids or aliases
	Release      string
	Status       string // comma-separated statuses; affected and under_investigation by default
	Entitlements string
	Binary       bool // one row per binary package instead of per source package (distros)
	Cursor       string
	Limit        int // 1..1000, 100 by default; 0 leaves it to the API
}

// VulnerabilityPackagesMeta is _meta of /vulnerability/{id}. NextCursor is null
// once the walk is over; Coverage reports every ecosystem asked for, covered or not.
type VulnerabilityPackagesMeta struct {
	Timestamp      string                     `json:"timestamp"`
	TotalDocuments int                        `json:"total_documents"`
	Query          VulnerabilityPackagesEcho  `json:"query"`
	NextCursor     *string                    `json:"next_cursor"`
	Coverage       []VulnerabilityEcoCoverage `json:"coverage"`
}

// VulnerabilityPackagesEcho is the query the API answered.
type VulnerabilityPackagesEcho struct {
	ID     string `json:"id"`
	Binary bool   `json:"binary"`
}

// VulnerabilityEcoCoverage says whether an ecosystem is covered and how many of its source
// packages the answer spans (null when not counted).
type VulnerabilityEcoCoverage struct {
	Ecosystem      string `json:"ecosystem"`
	Covered        bool   `json:"covered"`
	SourcePackages *int   `json:"source_packages"`
}

// VulnerablePackage is one package a vulnerability hits (ReverseEntry in the document).
type VulnerablePackage struct {
	Purl            string           `json:"purl"`
	Ecosystem       string           `json:"ecosystem"`
	Kind            string           `json:"kind"`
	Name            string           `json:"name"`
	Namespace       string           `json:"namespace"`
	EcosystemDetail *EcosystemDetail `json:"ecosystem_detail,omitempty"`
	Binaries        []string         `json:"binaries,omitempty"`
	Status          string           `json:"status"`
	FixedVersion    *string          `json:"fixed_version"`
	AffectedRange   *AffectedRange   `json:"affected_range"`
	Remediations    []Remediation    `json:"remediations"`
	Source          string           `json:"source"`
	InheritedFrom   *string          `json:"inherited_from"`
}

// Ecosystem is one catalog row. Entitled says whether the calling token may look it up;
// the catalog itself answers with any token. Features maps each lookup (package_lookup,
// reverse_lookup, browse) to whether it answers for the ecosystem today; it is a map
// because the API adds a key when a new lookup starts answering, and a struct would drop
// it.
type Ecosystem struct {
	ID            string             `json:"id"`
	Kind          string             `json:"kind"`
	PurlTypes     []string           `json:"purl_types"`
	Features      map[string]bool    `json:"features"`
	Entitled      bool               `json:"entitled"`
	Entitlements  []string           `json:"entitlements,omitempty"`
	LastPublished string             `json:"last_published,omitempty"`
	PackageCount  int                `json:"package_count,omitempty"`
	Releases      []EcosystemRelease `json:"releases,omitempty"`
}

// EcosystemRelease is a distro release: ID spelled as the release parameters take it, and
// Distro the canonical value of a purl's distro= qualifier for it (redhat-8, ubuntu-22.04),
// absent on a rolling release, whose purls carry no qualifier.
type EcosystemRelease struct {
	ID     string `json:"id"`
	Distro string `json:"distro,omitempty"`
}

// PackageIntelMeta is the plain _meta of the catalog routes.
type PackageIntelMeta struct {
	Timestamp      string `json:"timestamp"`
	TotalDocuments int    `json:"total_documents,omitempty"`
}

type (
	VulnerabilityPackagesResult = PackageIntelResult[VulnerabilityPackagesMeta, []VulnerablePackage]
	EcosystemsResult            = PackageIntelResult[PackageIntelMeta, []Ecosystem]
	EcosystemResult             = PackageIntelResult[PackageIntelMeta, Ecosystem]
)

// PackageIntelVulnerabilityPackages calls GET /v4/package/vulnerability/{id}.
func (c *VulncheckClient) PackageIntelVulnerabilityPackages(ctx context.Context, q VulnerabilityPackagesQuery) (*VulnerabilityPackagesResult, error) {
	if q.ID == "" {
		return nil, ErrNoVulnerabilityID
	}
	v := url.Values{}
	setIf(v, "ecosystem", q.Ecosystem)
	setIf(v, "release", q.Release)
	setIf(v, "status", q.Status)
	setIf(v, "entitlements", q.Entitlements)
	if q.Binary {
		v.Set("binary", "true")
	}
	setIf(v, "cursor", q.Cursor)
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	return doPackageIntel[VulnerabilityPackagesMeta, []VulnerablePackage](ctx, c, packageIntelRequest{
		Method: http.MethodGet,
		Path:   "/vulnerability/" + url.PathEscape(q.ID),
		Query:  v,
	})
}

// PackageIntelListEcosystems calls GET /v4/package/ecosystem. Kind, when set, is
// language or os.
func (c *VulncheckClient) PackageIntelListEcosystems(ctx context.Context, kind string) (*EcosystemsResult, error) {
	v := url.Values{}
	setIf(v, "kind", kind)
	return doPackageIntel[PackageIntelMeta, []Ecosystem](ctx, c, packageIntelRequest{
		Method: http.MethodGet,
		Path:   "/ecosystem",
		Query:  v,
	})
}

// PackageIntelGetEcosystem calls GET /v4/package/ecosystem/{eco}. An alias
// (rhel, almalinux, ...) resolves to its id; an unknown one is a 422.
func (c *VulncheckClient) PackageIntelGetEcosystem(ctx context.Context, eco string) (*EcosystemResult, error) {
	if eco == "" {
		return nil, ErrNoEcosystem
	}
	return doPackageIntel[PackageIntelMeta, Ecosystem](ctx, c, packageIntelRequest{
		Method: http.MethodGet,
		Path:   "/ecosystem/" + url.PathEscape(eco),
	})
}
