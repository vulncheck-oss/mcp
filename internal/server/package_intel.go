package server

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/vulncheck-oss/mcp/internal/client"
)

// packageIntelEnv turns the package_intel tool off. It is on by default. A deployment whose
// tokens have no Package Intelligence subscription can leave it out, since every lookup would
// get an HTTP 402.
const packageIntelEnv = "VULNCHECK_MCP_PACKAGE_INTEL"

// packageIntelEnabled reports whether the package_intel tool is registered. Only a value
// strconv.ParseBool reads as false turns it off; anything else, including unset, leaves it
// on.
func packageIntelEnabled() bool {
	on, err := strconv.ParseBool(os.Getenv(packageIntelEnv))
	return err != nil || on
}

// packageIntelSubscriptionClause ends the package_intel description, as nvdCommunityClause
// ends the search_nvd_* ones: the subscription the lookups need, the catalog operations
// that do not, and what the 402 means, so the refusal reads as an entitlement rather than a
// bad query.
//
// Entitlement is all or nothing. The API refuses a lookup only for want of the role, never
// per ecosystem, and an unentitled token sees entitled: false on every catalog row. Wording
// that suggested a per-ecosystem refusal would teach a model to keep retrying other
// ecosystems after a 402.
const packageIntelSubscriptionClause = "Every operation but list_ecosystems and get_ecosystem needs a VulnCheck " +
	"API token with the Package Intelligence subscription. Without it they fail with HTTP 402, which means the " +
	"token is not entitled, whatever the ecosystem, not that the query was wrong. list_ecosystems and " +
	"get_ecosystem work with any token; their entitled field says whether this one has the subscription."

// roleRequiredHint is appended to a refusal for want of the Package Intelligence role, so
// the caller learns this is an entitlement and not a bad query to retry.
const roleRequiredHint = "this API token does not have the Package Intelligence subscription, " +
	"so no package_intel lookup will succeed with it, whatever the operation or ecosystem; do not retry. For CVE findings for a " +
	"package URL use search_purls, and for advisories for a package use v4_search_advisory"

// packageIntelError wraps a client error for the model, naming what failed and, for a 402,
// what it means.
func packageIntelError(action string, err error) error {
	if errors.Is(err, client.ErrRoleRequired) {
		return fmt.Errorf("%s: %w: %s", action, err, roleRequiredHint)
	}
	return fmt.Errorf("%s: %w", action, err)
}

// Notes describing what a package lookup's _meta says about an answer. A model reading an
// empty vulnerabilities[] as "clean" is the failure these exist to prevent.
const (
	undeterminedNote = "undetermined lists CVEs whose affected range could not be compared with the " +
		"version looked up; they are neither affected nor clean, so report them as undetermined"
)

func notCoveredNote(cov *client.PackageIntelCovers) string {
	what := cov.Ecosystem
	if cov.Release != "" {
		what += " release " + cov.Release
	}
	return what + " is not covered by Package Intelligence, so an empty answer says nothing about " +
		"this package; package_intel with operation list_ecosystems lists what is covered"
}

// maxPageLimit is the API's largest page on every cursor-paged package-intel route.
const maxPageLimit = 1000

// moreFollowNote is attached to a cursor-paged package-intel page that is not the last.
// These routes count only the records on the page (total_documents), never the whole set,
// so unlike partialSetNote there is no total to report: the size of the rest is unknown.
const moreFollowNote = "more records follow this page and the API does not say how many, so total " +
	"counts this page only; do not report these rows as the whole set. To reach the rest, pass " +
	"next_cursor back as cursor"
