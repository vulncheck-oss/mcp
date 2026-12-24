package client

import (
	"context"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	vulncheck "github.com/vulncheck-oss/sdk-go-v2/v2"
)

// Client defines all VulnCheck API operations needed by MCP tools.
type Client interface {
	// V3 Endpoints
	ListC2Tags(ctx context.Context) (string, error)
	ListIndices(ctx context.Context, view string) ([]Entry, error)
	ListBackups(ctx context.Context, view string) ([]Entry, error)
	ListC2Hostnames(ctx context.Context) (string, error)
	SearchIndex(ctx context.Context, q SearchIndexQuery) (*IndexQueryResult, error)
	DescribeIndex(ctx context.Context, index string) (*IndexDescription, error)
	GetBackup(ctx context.Context, index string) (*GetBackupResult, error)
	GetCPECVEs(ctx context.Context, cpe string, vulnerableOnly bool) (*CPECVEsResult, error)
	SearchCPE(ctx context.Context, q SearchCPEQuery) (*SearchCPEResult, error)
	SearchPURLs(ctx context.Context, purls []string) (*SearchPURLsResult, error)
	IdentifyComponent(ctx context.Context, vendor, product, version string) ([]IdentifyResult, error)
	GetRules(ctx context.Context, ruleType string) (string, error)
	SearchCVE(ctx context.Context, q SearchCVEQuery) (*SearchCVEResult, error)
	SearchDocs(ctx context.Context) (string, error)
	GetDoc(ctx context.Context, docURL string) (string, error)
	// V4 Endpoints
	ListAdvisories(ctx context.Context, view string) ([]Entry, error)
	SearchAdvisory(ctx context.Context, q SearchAdvisoryQuery) (*SearchAdvisoryResult, error)
	ListAdvisoryBackups(ctx context.Context, view string) ([]AdvisoryBackupEntry, error)
	GetAdvisoryBackup(ctx context.Context, name string) (*vulncheck.BackupBackupResponse, error)
	// NVD API 2.0 compatible endpoints (/rest/json)
	SearchNVDCVEs(ctx context.Context, q NVDCVEsQuery) (*NVDResult[vulncheck.NvdcvesNvdCveExtended], error)
	SearchNVDCVEHistory(ctx context.Context, q NVDCVEHistoryQuery) (*NVDResult[vulncheck.RestNvdChange], error)
	SearchNVDCPEs(ctx context.Context, q NVDCPEsQuery) (*NVDResult[vulncheck.NvdcpesNvdCpe], error)
	SearchNVDCPEMatch(ctx context.Context, q NVDCPEMatchQuery) (*NVDResult[vulncheck.NvdcpematchNvdMatchString], error)
	SearchNVDSources(ctx context.Context, q NVDSourcesQuery) (*NVDResult[vulncheck.NvdsourceNvdSource], error)
	// Package Intelligence (/v4/package)
	PackageIntelLookupPackage(ctx context.Context, q PackageLookupQuery) (*PackageLookupResult, error)
	PackageIntelBatchPackages(ctx context.Context, req PackageBatchRequest) (*PackageBatchResult, error)
	PackageIntelFindFiles(ctx context.Context, q FileLookupQuery) (*FileLookupResult, error)
	PackageIntelBatchFiles(ctx context.Context, req FileBatchRequest) (*FileBatchResult, error)
	PackageIntelVulnerabilityPackages(ctx context.Context, q VulnerabilityPackagesQuery) (*VulnerabilityPackagesResult, error)
	PackageIntelListEcosystems(ctx context.Context, kind string) (*EcosystemsResult, error)
	PackageIntelGetEcosystem(ctx context.Context, eco string) (*EcosystemResult, error)
	PackageIntelBackup(ctx context.Context, ecosystemID string) (*vulncheck.BackupBackupResponse, error)
}

// VulncheckClient is the concrete client backed by the VulnCheck public API.
type VulncheckClient struct {
	sdk       *vulncheck.APIClient
	http      *http.Client
	baseURL   string
	token     string
	userAgent string
}

const (
	defaultBaseURL = "https://api.vulncheck.com"
	// baseURLEnv overrides the API base URL, for pointing the server at a staging or
	// local API. It applies to the SDK and the raw HTTP calls alike, so the two never
	// reach different hosts with the same token.
	baseURLEnv = "VULNCHECK_API_BASE_URL"
)

// New returns a VulncheckClient ready to use against the VulnCheck public API, or the
// base URL named by VULNCHECK_API_BASE_URL.
func New(token, version string) *VulncheckClient {
	ua := "vulncheck-mcp/" + version
	raw := os.Getenv(baseURLEnv)
	base := resolveBaseURL(raw)
	if strings.TrimSpace(raw) != "" && base == defaultBaseURL && strings.TrimRight(strings.TrimSpace(raw), "/") != defaultBaseURL {
		warnRejectedBaseURL.Do(func() {
			log.Printf("warning: ignoring %s=%q: it must be an https URL, or http on a loopback address, "+ //nolint:gosec // G706: operator-set env value, %q escapes control characters
				"with no query or fragment; using %s", baseURLEnv, raw, defaultBaseURL)
		})
	}
	cfg := vulncheck.NewConfiguration()
	cfg.UserAgent = ua
	if base != defaultBaseURL {
		pointSDKAt(cfg, base)
	}
	return &VulncheckClient{
		sdk:       vulncheck.NewAPIClient(cfg),
		http:      &http.Client{Timeout: 30 * time.Second},
		baseURL:   base,
		token:     token,
		userAgent: ua,
	}
}

// warnRejectedBaseURL warns once per process: in HTTP mode a client is built per request.
var warnRejectedBaseURL sync.Once

// resolveBaseURL returns the override when it is a usable base URL, else the default. The
// bearer token goes wherever this points, so plain http is accepted only for loopback.
func resolveBaseURL(raw string) string {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return defaultBaseURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return defaultBaseURL
	}
	switch u.Scheme {
	case "https":
		return raw
	case "http":
		if isLoopback(u.Hostname()) {
			return raw
		}
	}
	return defaultBaseURL
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// pointSDKAt replaces every server the generated SDK would use, including its
// per-operation servers, with base.
func pointSDKAt(cfg *vulncheck.Configuration, base string) {
	cfg.Servers = vulncheck.ServerConfigurations{{URL: base}}
	for op := range cfg.OperationServers {
		cfg.OperationServers[op] = vulncheck.ServerConfigurations{{URL: base}}
	}
}

func (c *VulncheckClient) authContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, vulncheck.ContextAPIKeys, map[string]vulncheck.APIKey{
		"Bearer": {Key: c.token},
	})
}
