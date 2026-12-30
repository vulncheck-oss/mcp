package server

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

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

// packageIntelInstructions is the routing paragraph added to serverInstructions when the
// package_intel tool is registered. Three tools answer questions about a package, from
// three data sets, and a model offered all three without a rule calls the wrong one or all
// of them. The split is by question:
//
//   - package_intel: the package or file itself, its provenance, reputation, fix and
//     upgrade, and CVE-to-package fan-out;
//   - search_purls (v3): CVE findings for a PURL, and the route for a token without the
//     subscription, which is why it is not retired in favour of /v4/package/batch. It answers
//     only for purls with CVEs and carries no reputation flags for the rest, so "is this
//     package safe" goes to package_intel even though search_purls takes a PURL too;
//   - v4_search_advisory: the advisory documents published for a package.
//
// Which package_intel operation answers what is in the tool's own description, so this
// paragraph does not repeat it. It is left out when the tool is off, so the instructions
// never name a tool the server does not offer.
const packageIntelInstructions = `Packages and files: three tools answer questions about a package, from different data. Choose by the question.
- package_intel (Package Intelligence) — the package or file itself: whether this package version is affected and what fixes it (fixed version, the upgrade that resolves the most, distro statements including fixes a distro will not ship), whether it is malicious, typosquatted, hijackable, abandoned or end of life, which packages ship a file hash, and which packages a CVE affects across ecosystems. Its operation argument picks the question.
- search_purls — the CVE findings for a Package URL from VulnCheck's vulnerability data. Works without the Package Intelligence subscription. It returns rows only for purls with known CVEs and does not report malicious, typosquat, hijackable or abandoned flags, so a missing row is not a clean answer: send "is this package safe to install" questions to package_intel (lookup_package, or packages_batch for a list).
- v4_search_advisory — the advisories published for a package, when the question is about the advisory documents themselves.
Do not call more than one of these for the same question to cross-check it.

If package_intel fails with HTTP 402, the token lacks the Package Intelligence subscription: do not retry it with another operation or ecosystem. Answer CVE questions with search_purls and advisory questions with v4_search_advisory, and say the answer does not include Package Intelligence data: no malicious or typosquat flags, and a package missing from search_purls results is not confirmed clean. This is not the NVD refusal described above: the search_nvd_* tools do not answer package questions.`

// instructions returns the server instructions for the tools this build registers.
func instructions() string {
	if packageIntelEnabled() {
		return serverInstructions + "\n\n" + packageIntelInstructions
	}
	return serverInstructions
}

// roleRequiredHint is appended to a refusal for want of the Package Intelligence role, so
// the caller learns this is an entitlement and not a bad query to retry.
const roleRequiredHint = "this API token does not have the Package Intelligence subscription, " +
	"so no package_intel lookup will succeed with it, whatever the operation or ecosystem; do not retry. For CVE findings for a " +
	"package URL use search_purls, and for advisories for a package use v4_search_advisory. " + searchPURLsCaveat

// searchPURLsCaveat follows every fallback to search_purls, so a model sent there after a
// 402 does not answer a safety question with it.
const searchPURLsCaveat = "search_purls reports known CVEs only: it has no malicious or typosquat flags, " +
	"and a package missing from its results is not confirmed clean"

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

// splitList turns a comma-separated argument into the array a batch body takes, trimming
// each value and dropping empty ones, so "affected, fixed," is [affected fixed] and an
// empty argument is nil, which leaves the field out and the API default in force.
func splitList(s string) []string {
	var out []string
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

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
