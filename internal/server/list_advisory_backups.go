package server

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vulncheck-oss/mcp/internal/client"
)

type listAdvisoryBackupsResult struct {
	Data  []client.AdvisoryBackupEntry `json:"data"`
	Total int                          `json:"total"`
	Notes []string                     `json:"notes,omitempty"`
}

// packageBackupsLeftOutNote says why a Package Intelligence subscriber sees fewer entries
// than GET /v4/backup lists, and where the rest are.
func packageBackupsLeftOutNote(n int) string {
	return fmt.Sprintf("Package Intelligence backups ({ecosystem}-packages, %d of them) are left out: they are "+
		"package datasets, not advisory feeds. package_intel with operation get_package_backup returns them by ecosystem", n)
}

// withoutPackageBackups drops the {eco}-packages entries GET /v4/backup lists for a token
// with Package Intelligence, as the CLI's backup advisory commands do: they are not
// advisory feeds, and package_intel get_package_backup reaches them by ecosystem id or alias. With
// package_intel off they are kept, since this list is then the only way to find them.
func withoutPackageBackups(entries []client.AdvisoryBackupEntry) (kept []client.AdvisoryBackupEntry, dropped int) {
	if !packageIntelEnabled() {
		return entries, 0
	}
	kept = make([]client.AdvisoryBackupEntry, 0, len(entries))
	for _, e := range entries {
		if client.IsPackageBackupName(e.Name) {
			dropped++
			continue
		}
		kept = append(kept, e)
	}
	return kept, dropped
}

type listAdvisoryBackupsArgs struct {
	View string `json:"view,omitempty" jsonschema:"The API's view parameter: basic (the default) or full. full adds description, each entry's prose description (what one record is, where the data comes from, what is in it). Much larger response"`
}

var ListAdvisoryBackupsTool = &mcp.Tool{
	Name:        "v4_list_advisory_backups",
	Title:       "List Advisory Backups",
	Description: "List all VulnCheck v4 advisory backup feeds, each with its name, short title and availability. Call this first to discover which feed names can be passed to v4_get_advisory_backup. " +
		"view=full adds each feed's description. A feed only v4 serves has no title or description yet.",
	Annotations: &mcp.ToolAnnotations{
		ReadOnlyHint: true,
	},
}

func registerListAdvisoryBackups(srv *mcp.Server, vc client.Client) {
	mcp.AddTool(srv, ListAdvisoryBackupsTool, MakeListAdvisoryBackupsHandler(vc))
}

func MakeListAdvisoryBackupsHandler(vc client.Client) mcp.ToolHandlerFor[listAdvisoryBackupsArgs, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, args listAdvisoryBackupsArgs) (*mcp.CallToolResult, any, error) {
		entries, err := vc.ListAdvisoryBackups(ctx, args.View)
		if err != nil {
			return nil, nil, err // the client's error already says what failed
		}

		entries, dropped := withoutPackageBackups(entries)
		res := listAdvisoryBackupsResult{Data: entries, Total: len(entries)}
		if dropped > 0 {
			res.Notes = []string{packageBackupsLeftOutNote(dropped)}
		}

		out, err := json.Marshal(res)
		if err != nil {
			return nil, nil, fmt.Errorf("serializing results: %w", err)
		}

		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(out)}},
		}, nil, nil
	}
}
