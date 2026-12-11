package nomoinfo

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestExposureRoundTrip(t *testing.T) {
	i := sample()
	i.QueryAPIExposure = ExposureRestricted
	cm, err := i.ToConfigMap("nomothetes-system")
	if err != nil {
		t.Fatal(err)
	}
	got, err := FromConfigMap(cm)
	if err != nil || got.QueryAPIExposure != ExposureRestricted {
		t.Fatalf("round trip = %+v, %v", got, err)
	}
}

// Info written before this field existed still decodes.
func TestExposureMissingIsEmpty(t *testing.T) {
	cm := &corev1.ConfigMap{Data: map[string]string{DataKey: `{"schema":"nomothetes.io/info/v1"}`}}
	got, err := FromConfigMap(cm)
	if err != nil || got.QueryAPIExposure != "" {
		t.Fatalf("FromConfigMap = %+v, %v", got, err)
	}
}

// Info from a newer operator: queryApiExposure next to fields this version
// does not know. FromConfigMap ignores those (M0.01-T19, design §10 skew), so
// the exposure still decodes.
func TestExposureNextToUnknownFields(t *testing.T) {
	raw := `{"schema":"nomothetes.io/info/v1","queryApiExposure":"Restricted","recorder":{"flows":12}}`
	got, err := FromConfigMap(&corev1.ConfigMap{Data: map[string]string{DataKey: raw}})
	if err != nil || got.QueryAPIExposure != ExposureRestricted {
		t.Fatalf("FromConfigMap = %+v, %v", got, err)
	}
}
