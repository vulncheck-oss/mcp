package client

import (
	"context"
	"fmt"
)

// Entry is a named item returned by the catalogue listings (indices, backups, advisory feeds).
type Entry struct {
	Name string `json:"name"`
	// Title is the entry's short human-readable title. The v4 listings leave it out for a
	// feed only v4 serves.
	Title string `json:"title,omitempty"`
	// Description is the entry's prose description, only with view=full.
	Description string `json:"description,omitempty"`
}

// ListIndices lists the indices the token can read (GET /v3/index), with view passed
// through as the API's view parameter. With view=full Description is each index's
// prose description.
func (c *VulncheckClient) ListIndices(ctx context.Context, view string) ([]Entry, error) {
	entries, err := c.listEntries(ctx, "/v3/index", view)
	if err != nil {
		return nil, fmt.Errorf("listing indices: %w", err)
	}
	return entries, nil
}
