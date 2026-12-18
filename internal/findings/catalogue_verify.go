package findings

// VER001 is new in M0.05: `verify` read a live policy whose status it cannot
// trust, so the gate is inconclusive (exit 3), never a pass. It takes no
// consent: `inconclusive` clears only the EVAL-* codes (design §16.3 item 4).
const VER001 Code = "VER-001"

// init appends VER-001 to Catalogue. Catalogue order is not a contract;
// callers find entries with Lookup.
func init() {
	Catalogue = append(Catalogue, Entry{VER001, Inconclusive, "", "M0", "Live status cannot be trusted",
		"verify read the live policy, but its status was not written only by the operator's field manager, or status.observedGeneration or a condition's observedGeneration differs from metadata.generation. The promotion record cannot be checked until the operator catches up. No consent clears it, inconclusive included: run verify again once the operator has reconciled the current generation."})
}
