package server

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewServer_ToolsRegistered(t *testing.T) {
	names := toolNames(t, New(&mockClient{}, "test", nil))

	assert.Contains(t, names, "list_indices")
	assert.Contains(t, names, "search_index")
	assert.Contains(t, names, "get_cpe_cves")
	assert.Contains(t, names, "search_cpe")
	for _, name := range []string{"search_nvd_cves", "search_nvd_cve_history", "search_nvd_cpes", "search_nvd_cpe_match", "search_nvd_sources"} {
		assert.Contains(t, names, name)
	}
	assert.Contains(t, names, "package_intel")
}

// TestNewServer_PackageIntelSwitch guards the switch: package_intel is on by default, and
// only a value strconv.ParseBool reads as false turns it off.
func TestNewServer_PackageIntelSwitch(t *testing.T) {
	for value, on := range map[string]bool{"": true, "true": true, "1": true, "yes-please": true, "false": false, "0": false, "FALSE": false} {
		t.Run("value="+value, func(t *testing.T) {
			t.Setenv(packageIntelEnv, value)
			names := toolNames(t, New(&mockClient{}, "test", nil))
			require.NotEmpty(t, names)
			assert.Equal(t, on, slices.Contains(names, "package_intel"))
		})
	}
}

func toolNames(t *testing.T, srv *mcp.Server) []string {
	t.Helper()
	require.NotNil(t, srv)

	serverTransport, clientTransport := mcp.NewInMemoryTransports()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	go srv.Run(ctx, serverTransport) //nolint:errcheck

	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	session, err := c.Connect(ctx, clientTransport, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, session.Close()) })

	resp, err := session.ListTools(ctx, nil)
	require.NoError(t, err)

	names := make([]string, len(resp.Tools))
	for i, tool := range resp.Tools {
		names[i] = tool.Name
	}
	return names
}

// TestServerInstructions_NVDToolsAreAFallback guards how the search_nvd_* tools are
// positioned. Their CVE records overlap search_cve and search_index, so the instructions
// must keep search_cve the answer for a CVE and name the three reasons to use these tools
// instead: the user wants NVD's own data, the data exists only there, or a VulnCheck tool
// refused it to a community token.
func TestServerInstructions_NVDToolsAreAFallback(t *testing.T) {
	t.Run("names every NVD tool", func(t *testing.T) {
		for _, tool := range []string{"search_nvd_cve_history", "search_nvd_cpe_match", "search_nvd_cpes", "search_nvd_sources", "search_nvd_*"} {
			assert.Contains(t, serverInstructions, tool)
		}
	})

	t.Run("keeps search_cve the default and forbids cross-checking it", func(t *testing.T) {
		assert.Contains(t, serverInstructions, "They are a fallback, not a second source")
		assert.Contains(t, serverInstructions, "For what is known about a CVE use search_cve")
		assert.Contains(t, serverInstructions, "do not call a search_nvd_* tool to cross-check or enrich")
	})

	t.Run("names the community route and the refusal that leads to it", func(t *testing.T) {
		assert.Contains(t, serverInstructions, "including community")
		assert.Contains(t, serverInstructions, "HTTP 402")
	})

	t.Run("does not let VulnCheck's enrichment pass as NVD's", func(t *testing.T) {
		assert.Contains(t, serverInstructions, "do not attribute vcConfigurations to NVD")
	})
}

func TestNVDToolDescriptions_SayAnyTokenWorks(t *testing.T) {
	for _, tool := range []*mcp.Tool{SearchNVDCVEsTool, SearchNVDCVEHistoryTool, SearchNVDCPEsTool, SearchNVDCPEMatchTool, SearchNVDSourcesTool} {
		assert.Contains(t, tool.Description, nvdCommunityClause, tool.Name)
	}
	assert.Contains(t, SearchNVDCVEsTool.Description, "for what is known about a CVE use search_cve",
		"the one NVD tool that overlaps search_cve must defer to it")
}

// TestServerInstructions_RoutesExposureQuestionsAwayFromSearchCVE guards the
// routing contract, not the prose. search_cve is served by /v3/search/cve, whose
// index set does not include target-intel, ipintel-* or vulncheck-canaries*, so
// the instructions must not claim it answers exposure or observed-attack
// questions, and must name the indices that do.
func TestServerInstructions_RoutesExposureQuestionsAwayFromSearchCVE(t *testing.T) {
	t.Run("routes to the tools that own the data search_cve cannot reach", func(t *testing.T) {
		for _, tool := range []string{"search_target_intel", "search_ip_intel", "search_canaries", "search_curated_exploits"} {
			assert.Contains(t, serverInstructions, tool,
				"instructions must name %q, the only route to exposure or observed-attack data", tool)
		}
	})

	t.Run("does not advertise the raw indices behind those tools", func(t *testing.T) {
		// The product tools expose filters search_index cannot, so naming the raw
		// index would point callers at the worse path.
		for _, index := range []string{"target-intel", "ipintel-3d", "vulncheck-canaries-3d"} {
			assert.NotContains(t, serverInstructions, index,
				"instructions should route via the product tool, not the raw index %q", index)
		}
	})

	t.Run("does not claim search_cve is sufficient for every category", func(t *testing.T) {
		// The prior wording promised a question mentioning threat intelligence was
		// "fully answered by search_cve alone", which is false for the three indices
		// above and left them unreachable in practice.
		assert.NotContains(t, serverInstructions, "fully answered by search_cve alone")
		assert.Contains(t, serverInstructions, "search_cve does not cover these")
	})

	t.Run("keeps the fan-out and pagination guardrails from #39", func(t *testing.T) {
		assert.Contains(t, serverInstructions, "Do not paginate autonomously")
		assert.Contains(t, serverInstructions, "Do not call search_index to cross-check or enrich")
	})

	// search_cve reports maturity and KEV status for a named CVE but cannot select by
	// them. Describing that boundary as a topic rather than a direction sent every
	// "which CVEs are weaponized" question to the one tool that cannot answer it.
	t.Run("separates reporting a CVE's properties from selecting CVEs by them", func(t *testing.T) {
		assert.Contains(t, serverInstructions, "cannot select by them")
		assert.Contains(t, serverInstructions, "weaponized exploit code")
	})

	t.Run("says a product result is a sample of a population", func(t *testing.T) {
		// These indices are far larger than any single response, so a result is
		// never the complete set. The advice to pass an explicit limit is gone because
		// the product tools default to sensible page sizes instead of search_index's 1.
		assert.Contains(t, serverInstructions, "return a sample")
		assert.Contains(t, serverInstructions, "report total rather than counting the rows returned")
	})
}

// TestServerInstructions_PackageIntelFollowsTheSwitch guards that the instructions never name a
// tool the server does not offer: the package paragraph rides with the switchable tool.
func TestServerInstructions_PackageIntelFollowsTheSwitch(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		t.Setenv(packageIntelEnv, "false")
		assert.Equal(t, serverInstructions, instructions())
		assert.NotContains(t, instructions(), "package_intel")
		assert.NotContains(t, serverInstructions, "package_intel", "the base instructions must not name the switchable tool")
	})

	t.Run("on by default, and served to clients", func(t *testing.T) {
		t.Setenv(packageIntelEnv, "")
		assert.Contains(t, instructions(), packageIntelInstructions)
		assert.True(t, strings.HasPrefix(instructions(), serverInstructions), "the base routing is unchanged")
		assert.Equal(t, instructions(), servedInstructions(t, New(&mockClient{}, "test", nil)))
	})
}

// TestServerInstructions_RoutesPackageQuestions guards the split between the three package
// tools by question, and the 402 fallback that keeps search_purls on v3.
func TestServerInstructions_RoutesPackageQuestions(t *testing.T) {
	p := packageIntelInstructions

	t.Run("names each tool family and what it answers", func(t *testing.T) {
		for _, s := range []string{"package_intel", "search_purls", "v4_search_advisory"} {
			assert.Contains(t, p, s)
		}
		assert.Contains(t, p, "Its operation argument picks the question")
		assert.Contains(t, p, "malicious, typosquatted, hijackable, abandoned or end of life")
		assert.Contains(t, p, "the CVE findings for a Package URL")
		assert.Contains(t, p, "the advisory documents themselves")
		assert.Contains(t, p, "Do not call more than one of these for the same question to cross-check it")
	})

	t.Run("says what a 402 means and where to go instead", func(t *testing.T) {
		assert.Contains(t, p, "HTTP 402")
		assert.Contains(t, p, "do not retry it with another operation or ecosystem")
		assert.Contains(t, p, "This is not the NVD refusal described above",
			"the base instructions send a 402 to search_nvd_*; a package 402 must not follow that rule")
		assert.Contains(t, p, "Works without the Package Intelligence subscription",
			"search_purls is the route for a token without the subscription")
	})

	t.Run("sends safety questions to package-intel, not search_purls", func(t *testing.T) {
		assert.Contains(t, p, "a missing row is not a clean answer")
		assert.Contains(t, p, `send "is this package safe to install" questions to package_intel (lookup_package`)
		assert.Contains(t, p, "a package missing from search_purls results is not confirmed clean",
			"the 402 fallback must not turn search_purls into a safety check")
	})
}

// TestSearchPURLsDescription_SaysWhatItLeavesOut guards the limits of /v3/purls in the
// description every client sees, whether or not the package_intel tool is on: it
// returns rows only for purls with CVEs, and no reputation flags for the rest.
func TestSearchPURLsDescription_SaysWhatItLeavesOut(t *testing.T) {
	d := SearchPURLsTool.Description
	assert.Contains(t, d, "Only purls with known vulnerabilities get a row")
	assert.Contains(t, d, "is not confirmed clean")
	assert.Contains(t, d, "be unknown to VulnCheck, or not exist")
	assert.Contains(t, d, "malicious, typosquatted, hijackable or abandoned")
	assert.NotContains(t, d, "package_intel", "the description is served when the package_intel tool is off")
}

func TestSearchPURLsFallbacks_CarryTheCaveat(t *testing.T) {
	assert.Contains(t, roleRequiredHint, searchPURLsCaveat)
	assert.Contains(t, noneEntitledNote, searchPURLsCaveat)
}

func servedInstructions(t *testing.T, srv *mcp.Server) string {
	t.Helper()
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.Run(ctx, serverTransport) //nolint:errcheck

	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, clientTransport, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, session.Close()) })
	return session.InitializeResult().Instructions
}
