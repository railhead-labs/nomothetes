package render

import (
	"errors"
	"fmt"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// MarkProtected adds v1alpha1.LabelProtected="true" to every child of r, then
// recomputes each RenderedHash and the candidate's name, because ContentHash
// covers labels. The operator calls it after admission.CheckProtected allowed
// a protected target, and before it creates children or probes; the
// children-guard VAP requires the label on children in a protected namespace.
// Calling it twice changes nothing more.
func MarkProtected(r *Result) error {
	if r == nil {
		return errors.New("render: MarkProtected needs a Result")
	}
	for _, c := range r.Children() {
		labels := c.Object.GetLabels()
		if labels == nil {
			labels = map[string]string{}
		}
		labels[v1alpha1.LabelProtected] = "true"
		c.Object.SetLabels(labels)
		h, err := ContentHash(c.Object)
		if err != nil {
			return fmt.Errorf("render: hash: %w", err)
		}
		c.RenderedHash = h
		if c.Role == v1alpha1.RoleCandidate {
			name, err := CandidateName(r.Owner.Name, h)
			if err != nil {
				return err
			}
			c.Object.SetName(name)
		}
	}
	return nil
}
