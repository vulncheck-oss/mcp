package client

import (
	"context"
	"fmt"
)

// AdvisoryBackupEntry is one GET /v4/backup entry.
type AdvisoryBackupEntry struct {
	Name string `json:"name"`
	// Title is the feed's short human-readable title, left out for a feed only v4 serves.
	Title string `json:"title,omitempty"`
	// Description is the feed's prose description, only with view=full.
	Description     string `json:"description,omitempty"`
	Href            string `json:"href,omitempty"`
	Available       bool   `json:"available"`
	BackupWrittenAt string `json:"backup_written_at,omitempty"`
}

// ListAdvisoryBackups lists the v4 advisory feed backups and their availability (GET
// /v4/backup), with view passed through as the API's view parameter. With view=full
// Description is each feed's prose description.
func (c *VulncheckClient) ListAdvisoryBackups(ctx context.Context, view string) ([]AdvisoryBackupEntry, error) {
	var out struct {
		Data []AdvisoryBackupEntry `json:"data"`
	}
	if err := c.getListing(ctx, "/v4/backup", view, &out); err != nil {
		return nil, fmt.Errorf("listing advisory backups: %w", err)
	}
	if out.Data == nil {
		out.Data = []AdvisoryBackupEntry{}
	}
	return out.Data, nil
}
