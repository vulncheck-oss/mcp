package client

import (
	"context"
	"net/http"
	"net/url"
)

// PackageLookupQuery is GET /package-intel/v1/packages. Exactly one of Purl or Hash is
// required; the API answers 400 request_invalid otherwise. Empty fields are not sent, so
// the API's defaults apply (Status: affected and under_investigation).
type PackageLookupQuery struct {
	Purl         string
	Hash         string
	Algorithm    string // md5, sha1, sha256, sha512 or blake2b-256; overrides length inference
	Release      string // a distro release as GET /ecosystems/{eco} lists it
	Arch         string // narrows artifacts[] to one architecture
	PackageType  string // source or binary, where the ecosystem distinguishes them
	Status       string // comma-separated VulnerabilityStatus values, or all
	Entitlements string // comma-separated paid channels whose fixes count
}

// PackageBatchRequest is the body of POST /package-intel/v1/packages/batch: at least one
// of Purls (up to 100) or Hashes (up to 1,000). Status and Entitlements are arrays in the
// body; the API still takes one comma-separated string, but only until v2.
type PackageBatchRequest struct {
	Purls        []string `json:"purls,omitempty"`
	Hashes       []string `json:"hashes,omitempty"`
	Algorithm    string   `json:"algorithm,omitempty"`
	Status       []string `json:"status,omitempty"`
	Entitlements []string `json:"entitlements,omitempty"`
}

// PackageLookupMeta is _meta of GET /packages. An empty data[] is never silent: Decided
// says whether data holds the answer for this version, Match how it was known, Coverage
// whether the ecosystem and release are covered at all.
type PackageLookupMeta struct {
	Timestamp      string              `json:"timestamp"`
	TotalDocuments int                 `json:"total_documents"`
	Query          PackageLookupEcho   `json:"query"`
	Match          string              `json:"match"`
	Decided        bool                `json:"decided"`
	Undetermined   []string            `json:"undetermined"`
	Coverage       *PackageIntelCovers `json:"coverage,omitempty"`
}

// PackageLookupEcho is the canonicalized input the API actually matched.
type PackageLookupEcho struct {
	PurlInput         string   `json:"purl_input,omitempty"`
	PurlCanonical     string   `json:"purl_canonical,omitempty"`
	Hash              string   `json:"hash,omitempty"`
	Algorithm         string   `json:"algorithm,omitempty"`
	IgnoredQualifiers []string `json:"ignored_qualifiers,omitempty"`
	StrippedSubpath   string   `json:"stripped_subpath,omitempty"`
}

// PackageIntelCovers says whether an ecosystem (and release) is covered.
type PackageIntelCovers struct {
	Ecosystem string `json:"ecosystem"`
	Covered   bool   `json:"covered"`
	Release   string `json:"release,omitempty"`
}

// PackageBatchMeta is _meta of POST /packages/batch: every input is accounted for, so a
// caller never has to diff its input against data[].
type PackageBatchMeta struct {
	Timestamp      string              `json:"timestamp"`
	TotalDocuments int                 `json:"total_documents"`
	TotalSubmitted int                 `json:"total_submitted"`
	Matched        int                 `json:"matched"`
	Unmatched      []string            `json:"unmatched"`
	Undetermined   map[string][]string `json:"undetermined,omitempty"`
}

// PackageVersion is the canonical package record of /packages and /packages/batch.
type PackageVersion struct {
	Purl            string                 `json:"purl"`
	Ecosystem       string                 `json:"ecosystem"`
	Kind            string                 `json:"kind"`
	Name            string                 `json:"name"`
	Namespace       string                 `json:"namespace"`
	Version         string                 `json:"version"`
	EcosystemDetail *EcosystemDetail       `json:"ecosystem_detail,omitempty"`
	PublishedAt     *string                `json:"published_at"`
	UpdatedAt       *string                `json:"updated_at"`
	Licenses        []string               `json:"licenses"`
	Artifacts       []PackageArtifact      `json:"artifacts"`
	Vulnerabilities []PackageVulnerability `json:"vulnerabilities"`
	Upgrade         []PackageUpgrade       `json:"upgrade"`
	Reputation      *PackageReputation     `json:"reputation"`
}

// EcosystemDetail places a distro package: its release and whether it is a source or a
// binary package.
type EcosystemDetail struct {
	Release       string `json:"release"`
	PackageType   string `json:"package_type"`
	SourcePackage string `json:"source_package,omitempty"`
	BinaryCount   int    `json:"binary_count,omitempty"`
}

// PackageArtifact is one published artifact of a package version and its checksums.
type PackageArtifact struct {
	Kind      string            `json:"kind"`
	Hashes    map[string]string `json:"hashes"`
	Filename  string            `json:"filename,omitempty"`
	URL       string            `json:"url,omitempty"`
	Reference string            `json:"reference,omitempty"`
	Matched   bool              `json:"matched,omitempty"`
}

// PackageVulnerability is one vulnerability the ecosystem states for a package version.
// FixedVersion, AffectedRange and InheritedFrom are null when the API has no value.
type PackageVulnerability struct {
	ID            string         `json:"id"`
	Aliases       []string       `json:"aliases"`
	Status        string         `json:"status"`
	FixedVersion  *string        `json:"fixed_version"`
	AffectedRange *AffectedRange `json:"affected_range"`
	Remediations  []Remediation  `json:"remediations"`
	Source        string         `json:"source"`
	InheritedFrom *string        `json:"inherited_from"`
}

// AffectedRange is the version range a statement covers; Fixed is null when open-ended.
type AffectedRange struct {
	Introduced   string  `json:"introduced"`
	Fixed        *string `json:"fixed"`
	LastAffected string  `json:"last_affected,omitempty"`
}

// Remediation is one way out of a vulnerability, or the statement that there is none.
type Remediation struct {
	Category    string     `json:"category"`
	Reason      string     `json:"reason,omitempty"`
	Version     string     `json:"version,omitempty"`
	Advisory    *string    `json:"advisory,omitempty"`
	Entitlement *string    `json:"entitlement,omitempty"`
	PublishedAt *string    `json:"published_at,omitempty"`
	ParentFix   *ParentFix `json:"parent_fix,omitempty"`
}

// ParentFix is a fix inherited from the distro a package's distro derives from.
type ParentFix struct {
	Distro   string `json:"distro"`
	Version  string `json:"version"`
	Advisory string `json:"advisory,omitempty"`
}

// PackageUpgrade is a version to move to and what moving there resolves.
type PackageUpgrade struct {
	Version     string  `json:"version"`
	Entitlement *string `json:"entitlement"`
	Resolves    int     `json:"resolves"`
	Remaining   int     `json:"remaining"`
}

// PackageReputation carries the flags raised against a package; each is absent when not
// raised.
type PackageReputation struct {
	Malicious  *ReputationFlag `json:"malicious,omitempty"`
	Typosquat  *ReputationFlag `json:"typosquat,omitempty"`
	Hijackable *ReputationFlag `json:"hijackable,omitempty"`
	Abandoned  *ReputationFlag `json:"abandoned,omitempty"`
	EOL        *ReputationFlag `json:"eol,omitempty"`
}

// ReputationFlag names the source of a reputation flag and the records behind it.
type ReputationFlag struct {
	IDs    []string `json:"ids"`
	Source string   `json:"source"`
	Target string   `json:"target,omitempty"`
}

type (
	PackageLookupResult = PackageIntelResult[PackageLookupMeta, []PackageVersion]
	PackageBatchResult  = PackageIntelResult[PackageBatchMeta, []PackageVersion]
)

// PackageIntelLookupPackage calls GET /package-intel/v1/packages.
func (c *VulncheckClient) PackageIntelLookupPackage(ctx context.Context, q PackageLookupQuery) (*PackageLookupResult, error) {
	v := url.Values{}
	setIf(v, "purl", q.Purl)
	setIf(v, "hash", q.Hash)
	setIf(v, "algorithm", q.Algorithm)
	setIf(v, "release", q.Release)
	setIf(v, "arch", q.Arch)
	setIf(v, "package_type", q.PackageType)
	setIf(v, "status", q.Status)
	setIf(v, "entitlements", q.Entitlements)
	return doPackageIntel[PackageLookupMeta, []PackageVersion](ctx, c, packageIntelRequest{
		Method: http.MethodGet,
		Path:   "/packages",
		Query:  v,
	})
}

// PackageIntelBatchPackages calls POST /package-intel/v1/packages/batch.
func (c *VulncheckClient) PackageIntelBatchPackages(ctx context.Context, req PackageBatchRequest) (*PackageBatchResult, error) {
	return doPackageIntel[PackageBatchMeta, []PackageVersion](ctx, c, packageIntelRequest{
		Method: http.MethodPost,
		Path:   "/packages/batch",
		Body:   req,
	})
}
