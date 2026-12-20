{{/*
A StatefulSet of nodes. Context: dict "root" $ "role" main|worker "replicas" n.
*/}}
{{- define "prx-waf.statefulset" -}}
{{- $root := .root -}}
{{- $v := $root.Values -}}
{{- $full := include "prx-waf.fullname" $root -}}
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: {{ $full }}-{{ .role }}
  labels:
    {{- include "prx-waf.labels" $root | nindent 4 }}
    app.kubernetes.io/component: {{ .role }}
spec:
  serviceName: {{ $full }}-peers
  replicas: {{ .replicas }}
  # Nodes start one after another: a worker joins a running Main.
  podManagementPolicy: OrderedReady
  updateStrategy:
    type: RollingUpdate
  selector:
    matchLabels:
      {{- include "prx-waf.selectorLabels" $root | nindent 6 }}
      app.kubernetes.io/component: {{ .role }}
  template:
    metadata:
      labels:
        {{- include "prx-waf.selectorLabels" $root | nindent 8 }}
        app.kubernetes.io/component: {{ .role }}
        prx-waf.sylvode.org/cluster-role: {{ .role }}
        prx-waf.sylvode.org/data-plane: "true"
        {{- with $v.podLabels }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
      annotations:
        # A changed configuration rolls the pods.
        checksum/config: {{ include (print $root.Template.BasePath "/configmap.yaml") $root | sha256sum }}
        {{- with $v.podAnnotations }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
    spec:
      serviceAccountName: {{ include "prx-waf.serviceAccountName" $root }}
      automountServiceAccountToken: {{ $v.cluster.enabled }}
      terminationGracePeriodSeconds: {{ $v.terminationGracePeriodSeconds }}
      {{- with $v.imagePullSecrets }}
      imagePullSecrets:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      securityContext:
        {{- toYaml $v.podSecurityContext | nindent 8 }}
      containers:
        - name: prx-waf
          image: {{ include "prx-waf.image" $root }}
          imagePullPolicy: {{ $v.image.pullPolicy }}
          # Each pod reads the configuration named after it. In cluster mode
          # it copies its own certificate and key (and on the Main the CA
          # key) out of the Secret into a memory volume it owns with mode
          # 0400: a Secret volume with fsGroup is group-readable, which the
          # server refuses for a key. A worker also reads its join token,
          # when one was provided.
          command: ["/bin/sh", "-c"]
          args:
            - |
              set -e
              if [ -d /cluster-certs ]; then
                for f in cluster-ca.pem cluster-ca.key "${POD_NAME}.pem" "${POD_NAME}.key"; do
                  if [ -r "/cluster-certs/$f" ]; then
                    cp "/cluster-certs/$f" "/certs/$f"
                    chmod 0400 "/certs/$f"
                  fi
                done
              fi
              if [ -r "/join/${POD_NAME}" ]; then
                PRXWAF_CLUSTER_JOIN_TOKEN="$(cat "/join/${POD_NAME}")"
                export PRXWAF_CLUSTER_JOIN_TOKEN
              fi
              exec /usr/local/bin/prx-waf --config "/app/configs/${POD_NAME}.toml" run
          env:
            {{- include "prx-waf.serverEnv" $root | nindent 12 }}
            - name: POD_NAMESPACE
              valueFrom:
                fieldRef:
                  fieldPath: metadata.namespace
            {{- if and $v.cluster.enabled $v.cluster.caPassphraseSecret (eq .role "main") }}
            - name: PRXWAF_CLUSTER_CA_PASSPHRASE
              valueFrom:
                secretKeyRef:
                  name: {{ $v.cluster.caPassphraseSecret }}
                  key: {{ $v.cluster.caPassphraseKey }}
            {{- end }}
          ports:
            - name: http
              containerPort: {{ $v.ports.http }}
              protocol: TCP
            - name: https
              containerPort: {{ $v.ports.https }}
              protocol: TCP
            - name: admin
              containerPort: {{ $v.ports.admin }}
              protocol: TCP
            {{- if and $v.metrics.enabled $v.metrics.expose }}
            - name: metrics
              containerPort: {{ $v.ports.metrics }}
              protocol: TCP
            {{- end }}
            {{- if $v.cluster.enabled }}
            - name: cluster
              containerPort: {{ $v.cluster.port }}
              protocol: UDP
            {{- end }}
          # /livez checks pure process liveness (zero DB I/O) so a transient
          # database outage never restarts healthy data-plane pods.
          # /startupz checks startup completion (listeners + initial rule pack).
          # /readyz checks full serving readiness (listeners + rule pack + DB +
          # no active restore).
          startupProbe:
            httpGet:
              path: /startupz
              port: admin
            periodSeconds: {{ $v.probes.startup.periodSeconds }}
            timeoutSeconds: {{ $v.probes.startup.timeoutSeconds | default 3 }}
            failureThreshold: {{ $v.probes.startup.failureThreshold }}
          readinessProbe:
            httpGet:
              path: /readyz
              port: admin
            periodSeconds: {{ $v.probes.readiness.periodSeconds }}
            timeoutSeconds: {{ $v.probes.readiness.timeoutSeconds | default 3 }}
            failureThreshold: {{ $v.probes.readiness.failureThreshold }}
          livenessProbe:
            httpGet:
              path: /livez
              port: admin
            periodSeconds: {{ $v.probes.liveness.periodSeconds }}
            timeoutSeconds: {{ $v.probes.liveness.timeoutSeconds | default 2 }}
            failureThreshold: {{ $v.probes.liveness.failureThreshold }}
          lifecycle:
            preStop:
              exec:
                command: ["/bin/sh", "-c", "sleep {{ $v.preStopSleepSeconds | default 5 }}"]
          resources:
            {{- if and (eq .role "worker") $v.workerResources }}
            {{- toYaml $v.workerResources | nindent 12 }}
            {{- else }}
            {{- toYaml $v.resources | nindent 12 }}
            {{- end }}
          securityContext:
            {{- toYaml $v.securityContext | nindent 12 }}
          volumeMounts:
            - name: config
              mountPath: /app/configs
              readOnly: true
            - name: data
              mountPath: /app/data
            - name: tmp
              mountPath: /tmp
            {{- if $v.cluster.enabled }}
            - name: cluster-certs
              mountPath: /cluster-certs
              readOnly: true
            - name: certs
              mountPath: /certs
            {{- if and (eq .role "worker") $v.cluster.joinTokensSecret }}
            - name: join
              mountPath: /join
              readOnly: true
            {{- end }}
            {{- end }}
      volumes:
        - name: config
          configMap:
            name: {{ $full }}-config
        - name: tmp
          emptyDir:
            sizeLimit: 64Mi
        {{- if not $v.persistence.enabled }}
        - name: data
          emptyDir: {}
        {{- end }}
        {{- if $v.cluster.enabled }}
        - name: certs
          emptyDir:
            medium: Memory
            sizeLimit: 1Mi
        - name: cluster-certs
          secret:
            {{- if eq .role "main" }}
            secretName: {{ required "cluster.mainCertsSecret is required with cluster.enabled" $v.cluster.mainCertsSecret }}
            {{- else }}
            secretName: {{ required "cluster.workerCertsSecret is required with cluster.enabled" $v.cluster.workerCertsSecret }}
            {{- end }}
            defaultMode: 0440
        {{- if and (eq .role "worker") $v.cluster.joinTokensSecret }}
        - name: join
          secret:
            secretName: {{ $v.cluster.joinTokensSecret }}
            defaultMode: 0440
            optional: true
        {{- end }}
        {{- end }}
      {{- with $v.nodeSelector }}
      nodeSelector:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $v.tolerations }}
      tolerations:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $v.affinity }}
      affinity:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $v.topologySpreadConstraints }}
      topologySpreadConstraints:
        {{- toYaml . | nindent 8 }}
      {{- end }}
  {{- if $v.persistence.enabled }}
  volumeClaimTemplates:
    - metadata:
        name: data
        labels:
          {{- include "prx-waf.selectorLabels" $root | nindent 10 }}
      spec:
        accessModes:
          {{- toYaml $v.persistence.accessModes | nindent 10 }}
        {{- with $v.persistence.storageClass }}
        storageClassName: {{ . }}
        {{- end }}
        resources:
          requests:
            storage: {{ $v.persistence.size }}
  {{- end }}
{{- end -}}
