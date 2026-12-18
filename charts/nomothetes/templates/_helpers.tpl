{{/*
Hand-written helpers. _generated helpers live in admission.yaml and
rbac-operator-families.yaml (hack/genchart).
*/}}

{{/* The CLI, the user roles and nomothetes-info assume this namespace. */}}
{{- define "nomothetes.validate" -}}
{{- if ne .Release.Namespace "nomothetes-system" -}}
{{- fail "install the nomothetes chart in namespace nomothetes-system (helm install -n nomothetes-system)" -}}
{{- end -}}
{{- end -}}

{{- define "nomothetes.labels" -}}
app.kubernetes.io/name: nomothetes
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: nomothetes
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 }}
{{- end -}}

{{/* The operator pod's selector. The operator CNP selects the same labels. */}}
{{- define "nomothetes.selectorLabels" -}}
app.kubernetes.io/name: nomothetes
app.kubernetes.io/component: operator
{{- end -}}

{{- define "nomothetes.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end -}}

{{/*
Ingress rules for one port from a list of sources: one fromEntities rule for
the entity items, one fromEndpoints rule for the pod items.
Call with (dict "sources" LIST "port" "8080").
*/}}
{{- define "nomothetes.ingressFrom" -}}
{{- $entities := list -}}
{{- $pods := list -}}
{{- range .sources -}}
{{- if .entity }}{{ $entities = append $entities .entity }}{{ else }}{{ $pods = append $pods . }}{{ end -}}
{{- end -}}
{{- if $entities }}
- fromEntities: {{ toJson $entities }}
  toPorts:
  - ports:
    - port: {{ .port | quote }}
      protocol: TCP
{{- end }}
{{- if $pods }}
- fromEndpoints:
  {{- range $pods }}
  - matchLabels:
      k8s:io.kubernetes.pod.namespace: {{ .namespace | quote }}
      {{- range $k, $v := .matchLabels }}
      {{ $k | quote }}: {{ $v | quote }}
      {{- end }}
  {{- end }}
  toPorts:
  - ports:
    - port: {{ .port | quote }}
      protocol: TCP
{{- end }}
{{- end -}}

{{/*
The spec of the operator's own CiliumNetworkPolicy (design section 5). The
CNP and the copy in nomothetes-config both render it, so the operator can
check that the live CNP is exactly this (queryApiExposure).
Ports: 8080 query API (M1), 8081 health, 8082 metrics.
*/}}
{{- define "nomothetes.operatorNetworkPolicySpec" -}}
endpointSelector:
  matchLabels:
    {{- include "nomothetes.selectorLabels" . | nindent 4 }}
ingress:
{{- include "nomothetes.ingressFrom" (dict "sources" .Values.networkPolicy.apiSources "port" "8080") }}
{{- include "nomothetes.ingressFrom" (dict "sources" .Values.networkPolicy.metricsSources "port" "8082") }}
- fromEntities: ["host"]
  toPorts:
  - ports:
    - port: "8081"
      protocol: TCP
egress:
- toEntities: ["kube-apiserver"]
- toEndpoints:
  - matchLabels:
      k8s:io.kubernetes.pod.namespace: kube-system
      k8s:k8s-app: kube-dns
  toPorts:
  - ports:
    - port: "53"
      protocol: UDP
    - port: "53"
      protocol: TCP
- toEndpoints:
  - matchLabels:
      k8s:io.kubernetes.pod.namespace: {{ .Values.cilium.namespace | quote }}
      k8s:k8s-app: hubble-relay
  toPorts:
  - ports:
    - port: {{ .Values.networkPolicy.relayPort | quote }}
      protocol: TCP
{{- end -}}
