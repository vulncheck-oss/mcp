package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	vulncheck "github.com/vulncheck-oss/sdk-go-v2/v2"
)

// packageBackupSuffix ends the /v4/backup name of an ecosystem's Package Intelligence
// dataset: {id}-packages, with the catalog id spelled exactly. No advisory feed name ends
// in it; the API leaves out of GET /v4/backup any feed whose name would also resolve as a
// package backup.
const packageBackupSuffix = "-packages"

// PackageBackupName is the /v4/backup name of an ecosystem's package dataset. The id must
// be the catalog id: the API answers 404 for an alias (rhel-packages), so resolve one with
// PackageIntelGetEcosystem first.
func PackageBackupName(ecosystemID string) string {
	return ecosystemID + packageBackupSuffix
}

// IsPackageBackupName reports whether a GET /v4/backup entry is a Package Intelligence
// backup rather than an advisory feed.
func IsPackageBackupName(name string) bool {
	return len(name) > len(packageBackupSuffix) && strings.HasSuffix(name, packageBackupSuffix)
}

// PackageIntelBackup calls GET /v4/backup/{id}-packages: signed URLs for one zip of the
// ecosystem's dataset and its sha256, in the response every /v4/backup feed returns.
// Available is false when the ecosystem has no published dataset yet. It is called over
// raw HTTP, not the SDK, so a refusal keeps its status and body: a 402 matches
// ErrRoleRequired like every other Package Intelligence refusal.
func (c *VulncheckClient) PackageIntelBackup(ctx context.Context, ecosystemID string) (*vulncheck.BackupBackupResponse, error) {
	if ecosystemID == "" {
		return nil, ErrNoEcosystem
	}
	body, err := sendPackageIntel(ctx, c, packageIntelRequest{
		Method: http.MethodGet,
		Path:   "/v4/backup/" + url.PathEscape(PackageBackupName(ecosystemID)),
	})
	if err != nil {
		return nil, err
	}
	var out vulncheck.BackupBackupResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	return &out, nil
}
