package v1alpha1

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	sigsjson "sigs.k8s.io/json"
)

var sha256RefRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// IsSHA256Ref reports whether s has the form "sha256:<64 lowercase hex>". Every
// content, evidence and store hash in this API uses that form.
func IsSHA256Ref(s string) bool { return sha256RefRE.MatchString(s) }

// AdoptRef is the JSON value of AnnotationAdopt. It names one existing object
// the MP or CMP may adopt.
// +kubebuilder:object:generate=false
type AdoptRef struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
}

// Encode returns the annotation value.
func (a AdoptRef) Encode() (string, error) {
	b, err := json.Marshal(a)
	return string(b), err
}

// ParseAdoptRef decodes and checks an AnnotationAdopt value. Unknown fields are an error.
func ParseAdoptRef(s string) (AdoptRef, error) {
	var a AdoptRef
	if err := decodeStrict(s, &a); err != nil {
		return AdoptRef{}, fmt.Errorf("%s: %w", AnnotationAdopt, err)
	}
	if a.APIVersion == "" || a.Kind == "" || a.Name == "" || a.UID == "" {
		return AdoptRef{}, fmt.Errorf("%s: apiVersion, kind, name and uid are required", AnnotationAdopt)
	}
	return a, nil
}

// PromotionRecord is the JSON value of AnnotationPromotion. `promote` writes it
// (M2); `lint --changed` checks its shape and `verify` re-checks it against live status.
// +kubebuilder:object:generate=false
type PromotionRecord struct {
	// Labels are the classify labels the promotion satisfied.
	Labels []string `json:"labels"`
	// MP is the uid of the ManagedPolicy or ClusterManagedPolicy.
	MP         string `json:"mp"`
	Generation int64  `json:"generation"`
	// Cluster is the kube-system namespace uid of the cluster.
	Cluster        string   `json:"cluster"`
	ContentHash    string   `json:"contentHash"`
	EvidenceDigest string   `json:"evidenceDigest"`
	StoreHead      string   `json:"storeHead"`
	Consents       []string `json:"consents"`
	// By is the promoter's SelfSubjectReview username.
	By string `json:"by"`
}

// Encode returns the annotation value. Field order is fixed by the struct.
func (r PromotionRecord) Encode() (string, error) {
	if r.Labels == nil {
		r.Labels = []string{}
	}
	if r.Consents == nil {
		r.Consents = []string{}
	}
	b, err := json.Marshal(r)
	return string(b), err
}

// ParsePromotionRecord decodes and checks the shape of an AnnotationPromotion
// value. It cannot check the record against the cluster; `verify` does that.
func ParsePromotionRecord(s string) (PromotionRecord, error) {
	var r PromotionRecord
	if err := decodeStrict(s, &r); err != nil {
		return PromotionRecord{}, fmt.Errorf("%s: %w", AnnotationPromotion, err)
	}
	switch {
	case r.MP == "" || r.Cluster == "" || r.By == "":
		return PromotionRecord{}, fmt.Errorf("%s: mp, cluster and by are required", AnnotationPromotion)
	case r.Generation < 1:
		return PromotionRecord{}, fmt.Errorf("%s: generation must be at least 1", AnnotationPromotion)
	case !IsSHA256Ref(r.ContentHash) || !IsSHA256Ref(r.EvidenceDigest) || !IsSHA256Ref(r.StoreHead):
		return PromotionRecord{}, fmt.Errorf("%s: contentHash, evidenceDigest and storeHead must be sha256:<hex>", AnnotationPromotion)
	}
	return r, nil
}

func decodeStrict(s string, v any) error {
	if s == "" {
		return errors.New("empty value")
	}
	// encoding/json matches keys to fields without regard to case and lets a
	// duplicate key overwrite the first value, so a value could carry a hidden
	// second name or uid. sigs.k8s.io/json matches case-sensitively and reports
	// both; like json.Unmarshal, it also rejects trailing data.
	strict, err := sigsjson.UnmarshalStrict([]byte(s), v, sigsjson.DisallowDuplicateFields, sigsjson.DisallowUnknownFields)
	if err != nil {
		return err
	}
	if len(strict) == 0 {
		return nil
	}
	// One line, not errors.Join: findings sanitize newlines away, which would
	// run the messages together.
	msgs := make([]string, len(strict))
	for i, e := range strict {
		msgs[i] = e.Error()
	}
	return errors.New(strings.Join(msgs, "; "))
}
