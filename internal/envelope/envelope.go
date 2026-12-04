// Package envelope defines the JSON envelope every nomo result uses (design §6).
// The output layer (internal/cli) sanitizes every string in it before printing.
package envelope

import (
	"unicode/utf8"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/sanitize"
)

// Schema is the envelope's schema identifier.
const Schema = "nomothetes.io/cli/v1"

// MaxOutputChars caps one printed result. The output layer drops items, then
// server messages, then the lowest-severity findings, and sets truncated and
// omitted.
const MaxOutputChars = 20000

// Server message caps.
const (
	MaxServerMessageBytes = 512
	MaxServerMessages     = 50
)

// EvidenceLabel says where an answer comes from (design principle 2).
type EvidenceLabel string

const (
	Measured EvidenceLabel = "measured" // live Hubble or Tetragon data
	Estimate EvidenceLabel = "estimate" // recorded summaries or selector analysis
	Static   EvidenceLabel = "static"   // the spec alone
	Reported EvidenceLabel = "reported" // a controller's status
)

// Valid reports whether l is one of the four labels.
func (l EvidenceLabel) Valid() bool {
	switch l {
	case Measured, Estimate, Static, Reported:
		return true
	}
	return false
}

// DataPath says how nomo reached its data.
type DataPath string

const (
	DataPathAPIServer DataPath = "apiserver" // through the Kubernetes API server
	DataPathOverride  DataPath = "override"  // NOMO_API_URL (M1); no gate uses it
	DataPathOffline   DataPath = "offline"   // files only
)

// Observed holds strings from the cluster that nomo did not compute.
type Observed struct {
	// ServerMessages are API warnings and errors, capped in length and count.
	ServerMessages []string `json:"serverMessages"`
}

// Envelope is the top-level JSON object of every nomo result.
type Envelope struct {
	Schema       string          `json:"schema"`
	Kind         string          `json:"kind"`
	Context      string          `json:"context,omitempty"`
	Evidence     EvidenceLabel   `json:"evidence"`
	DataPath     DataPath        `json:"dataPath"`
	Complete     bool            `json:"complete"`
	Truncated    bool            `json:"truncated"`
	Omitted      int             `json:"omitted"`
	Capabilities map[string]bool `json:"capabilities"`
	// Items are the command's results. Each command documents its item type.
	// Item fields holding strings nomo did not compute sit in an "observed" object.
	Items          []any              `json:"items"`
	ReviewRequired []any              `json:"reviewRequired"`
	Findings       []findings.Finding `json:"findings"`
	ExitCode       int                `json:"exitCode"`
	Observed       Observed           `json:"observed"`
	Sanitized      sanitize.Counts    `json:"sanitized"`
}

// New returns an envelope with every list and map non-nil and Complete true.
func New(kind string, evidence EvidenceLabel, dataPath DataPath) *Envelope {
	return &Envelope{
		Schema:         Schema,
		Kind:           kind,
		Evidence:       evidence,
		DataPath:       dataPath,
		Complete:       true,
		Capabilities:   map[string]bool{},
		Items:          []any{},
		ReviewRequired: []any{},
		Findings:       []findings.Finding{},
		Observed:       Observed{ServerMessages: []string{}},
	}
}

// AddServerMessage records one server warning or error, cut to
// MaxServerMessageBytes on a rune boundary. Messages after MaxServerMessages
// are dropped.
func (e *Envelope) AddServerMessage(msg string) {
	if len(e.Observed.ServerMessages) >= MaxServerMessages {
		return
	}
	if len(msg) > MaxServerMessageBytes {
		cut := MaxServerMessageBytes
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut]
	}
	e.Observed.ServerMessages = append(e.Observed.ServerMessages, msg)
}

// SetExitFromFindings sorts the findings and sets ExitCode from them.
func (e *Envelope) SetExitFromFindings(failOn findings.FailOn) {
	findings.Sort(e.Findings)
	e.ExitCode = findings.ExitCode(e.Findings, failOn)
}
