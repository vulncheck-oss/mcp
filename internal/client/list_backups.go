package client

import (
	"context"
	"fmt"
)

// ListBackups lists the index backups the token can read (GET /v3/backup), with view
// passed through as the API's view parameter. With view=full Description is each
// backup's prose description.
func (c *VulncheckClient) ListBackups(ctx context.Context, view string) ([]Entry, error) {
	entries, err := c.listEntries(ctx, "/v3/backup", view)
	if err != nil {
		return nil, fmt.Errorf("listing backups: %w", err)
	}
	return entries, nil
}
