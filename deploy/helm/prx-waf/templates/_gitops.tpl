{{/* The pod of a `prx-waf apply` run. */}}
{{- define "prx-waf.applyPod" -}}
{{- $full := include "prx-waf.fullname" . -}}
metadata:
  labels:
    {{- include "prx-waf.selectorLabels" . | nindent 4 }}
    app.kubernetes.io/component: gitops-apply
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  {{- with .Values.imagePullSecrets }}
  imagePullSecrets:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  securityContext:
    {{- toYaml .Values.podSecurityContext | nindent 4 }}
  containers:
    - name: apply
      image: {{ include "prx-waf.image" . }}
      imagePullPolicy: {{ .Values.image.pullPolicy }}
      args:
        - /usr/local/bin/prx-waf
        - --config
        - /app/configs/default.toml
        - apply
        - -f
        - /declarative
        {{- if .Values.gitops.prune }}
        - --prune
        {{- end }}
      env:
        - name: PRX_WAF_ADMIN_URL
          value: "http://{{ $full }}-admin.{{ .Release.Namespace }}.svc:{{ .Values.adminService.port }}"
      envFrom:
        - secretRef:
            name: {{ required "gitops.credentialsSecret is required with gitops.enabled" .Values.gitops.credentialsSecret }}
      securityContext:
        {{- toYaml .Values.securityContext | nindent 8 }}
      resources:
        requests:
          cpu: 50m
          memory: 64Mi
        limits:
          memory: 256Mi
      volumeMounts:
        - name: declarative
          mountPath: /declarative
          readOnly: true
  volumes:
    - name: declarative
      configMap:
        name: {{ .Values.gitops.configMap | default (printf "%s-declarative" $full) }}
{{- end -}}
