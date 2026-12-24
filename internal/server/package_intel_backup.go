package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vulncheck-oss/mcp/internal/client"
	vulncheck "github.com/vulncheck-oss/sdk-go-v2/v2"
)

// packageIntelGetBackupArgs are the arguments of the get_package_backup operation. They are
// described on packageIntelArgs, which is what the model sees.
type packageIntelGetBackupArgs struct {
	Ecosystem string `json:"ecosystem"`
}

// packageIntelBackupResult is the backup response as v4_get_advisory_backup returns it,
// with the catalog id the ecosystem argument resolved to, since that is what the backup is
// named after.
type packageIntelBackupResult struct {
	Ecosystem string                          `json:"ecosystem"`
	Data      *vulncheck.BackupBackupResponse `json:"data"`
	Notes     []string                        `json:"notes,omitempty"`
}

// backupDownloadNote goes with every available backup: the URLs are short-lived, and the
// sha256 is the only check that the file downloaded whole.
const backupDownloadNote = "the URLs are pre-signed and stop working at url_expires; download the zip " +
	"from url and check it against sha256"

// backupRoleRequiredHint is roleRequiredHint for a backup: the lookups' fallbacks
// (search_purls, v4_search_advisory) answer questions, and a backup is a download, so the
// hint says only that no package backup will download with this token.
const backupRoleRequiredHint = "this API token has no Package Intelligence subscription or trial, so no " +
	"package backup will download with it, whatever the ecosystem; do not retry with another ecosystem"

func noBackupYetNote(id string) string {
	return "available is false: " + id + " has no published dataset to back up yet, so there are no URLs. " +
		"This is not a refusal; the token may download it once it is published"
}

// packageIntelGetBackupHandler resolves the ecosystem through the catalog before naming the
// backup. A backup is named after the catalog id only, so an alias (rhel, almalinux) sent
// as is would be a 404 for a backup that exists, and the catalog row also says whether
// there is a dataset to back up at all.
func packageIntelGetBackupHandler(vc client.Client) mcp.ToolHandlerFor[packageIntelGetBackupArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args packageIntelGetBackupArgs) (*mcp.CallToolResult, any, error) {
		eco := strings.TrimSpace(args.Ecosystem)
		// A backup name given for the ecosystem (npm-packages, as GET /v4/backup lists it)
		// would otherwise fail the catalog lookup as an unknown ecosystem.
		if client.IsPackageBackupName(eco) {
			eco = strings.TrimSuffix(eco, "-packages")
		}
		if eco == "" {
			return nil, nil, errors.New("ecosystem is required")
		}

		row, err := vc.PackageIntelGetEcosystem(ctx, eco)
		if err != nil {
			return nil, nil, getEcosystemError(eco, err)
		}
		id := row.Data.ID
		if id == "" {
			return nil, nil, fmt.Errorf("the catalog returned no id for ecosystem %q", eco)
		}
		if browse, ok := row.Data.Features["browse"]; ok && !browse {
			return nil, nil, fmt.Errorf("%s has no package backup: its catalog row has features.browse false, "+
				"so Package Intelligence publishes no dataset for it to download", id)
		}

		name := client.PackageBackupName(id)
		backup, err := vc.PackageIntelBackup(ctx, id)
		if err != nil {
			if errors.Is(err, client.ErrRoleRequired) {
				return nil, nil, fmt.Errorf("getting the %s backup: %w: %s", name, err, backupRoleRequiredHint)
			}
			return nil, nil, packageIntelError("getting the "+name+" backup", err)
		}

		out := packageIntelBackupResult{Ecosystem: id, Data: backup}
		if backup.GetAvailable() {
			out.Notes = append(out.Notes, backupDownloadNote)
		} else {
			out.Notes = append(out.Notes, noBackupYetNote(id))
		}
		return catalogResult(out)
	}
}
