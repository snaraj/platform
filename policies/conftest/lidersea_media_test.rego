package main

import rego.v1

# Independent positive shape; mutations must trip the PVC-source rule itself.
lidersea_media_test_input := {
  "kind": "Deployment",
  "metadata": {"name": "lidersea-com", "namespace": "lidersea-com"},
  "spec": {
    "selector": {"matchLabels": {
      "app.kubernetes.io/name": "lidersea-com", "app.kubernetes.io/instance": "lidersea-com",
    }},
    "template": {
      "metadata": {"labels": {
        "app.kubernetes.io/name": "lidersea-com", "app.kubernetes.io/instance": "lidersea-com",
      }},
      "spec": {
        "serviceAccountName": "lidersea-com",
        "containers": [{"name": "lidersea-com", "volumeMounts": [
          {"name": "tmp", "mountPath": "/tmp"},
          {"name": "media", "mountPath": "/var/lib/lidersea/media", "readOnly": true},
        ]}],
        "volumes": [
          {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}},
          {"name": "media", "persistentVolumeClaim": {"claimName": "lidersea-com-media", "readOnly": true}},
        ],
      },
    },
  },
}

test_lidersea_exact_media_binding_allowed if {
  lidersea_media_binding_allowed with input as lidersea_media_test_input
  valid_tenant_volume("lidersea-com", lidersea_media_test_input.spec.template.spec.volumes[1]) with input as lidersea_media_test_input
}

test_lidersea_media_scope_refused if {
  every patch in [
    {"op": "replace", "path": "/kind", "value": "StatefulSet"},
    {"op": "replace", "path": "/metadata/name", "value": "other"},
    {"op": "replace", "path": "/metadata/namespace", "value": "hospedajedonlolo-com"},
    {"op": "replace", "path": "/spec/selector/matchLabels/app.kubernetes.io~1name", "value": "other"},
    {"op": "replace", "path": "/spec/selector/matchLabels/app.kubernetes.io~1instance", "value": "other"},
    {"op": "add", "path": "/spec/selector/matchExpressions", "value": [{}]},
    {"op": "replace", "path": "/spec/template/metadata/labels/app.kubernetes.io~1name", "value": "other"},
    {"op": "replace", "path": "/spec/template/metadata/labels/app.kubernetes.io~1instance", "value": "other"},
    {"op": "replace", "path": "/spec/template/spec/serviceAccountName", "value": "default"},
    {"op": "add", "path": "/spec/template/spec/initContainers", "value": [{}]},
    {"op": "add", "path": "/spec/template/spec/ephemeralContainers", "value": [{}]},
    {"op": "add", "path": "/spec/template/spec/containers/-", "value": {}},
    {"op": "replace", "path": "/spec/template/spec/containers/0/name", "value": "other"},
    {"op": "replace", "path": "/spec/template/spec/containers/0/volumeMounts/1/mountPath", "value": "/other"},
    {"op": "replace", "path": "/spec/template/spec/containers/0/volumeMounts/1/readOnly", "value": false},
    {"op": "remove", "path": "/spec/template/spec/containers/0/volumeMounts/1/readOnly"},
    {"op": "add", "path": "/spec/template/spec/containers/0/volumeMounts/1/subPath", "value": "nested"},
    {"op": "add", "path": "/spec/template/spec/containers/0/volumeMounts/1/subPathExpr", "value": "nested"},
    {"op": "add", "path": "/spec/template/spec/containers/0/volumeMounts/-", "value": {}},
    {"op": "replace", "path": "/spec/template/spec/containers/0/volumeMounts", "value": null},
    {"op": "replace", "path": "/spec/template/spec/volumes/1/persistentVolumeClaim/claimName", "value": "hospedajedonlolo-com-media"},
    {"op": "replace", "path": "/spec/template/spec/volumes/1/persistentVolumeClaim/readOnly", "value": false},
    {"op": "remove", "path": "/spec/template/spec/volumes/1/persistentVolumeClaim/readOnly"},
    {"op": "add", "path": "/spec/template/spec/volumes/1/persistentVolumeClaim/unknown", "value": true},
    {"op": "replace", "path": "/spec/template/spec/volumes/1/persistentVolumeClaim", "value": null},
    {"op": "replace", "path": "/spec/template/spec/volumes/1/persistentVolumeClaim", "value": []},
    {"op": "replace", "path": "/spec/template/spec/volumes/1/persistentVolumeClaim", "value": "invalid"},
    {"op": "add", "path": "/spec/template/spec/volumes/1/hostPath", "value": {"path": "/invalid"}},
    {"op": "add", "path": "/spec/template/spec/volumes/-", "value": {}},
  ] {
    candidate := json.patch(lidersea_media_test_input, [patch])
    not lidersea_media_binding_allowed with input as candidate
    "volume media uses undiscovered storage source persistentVolumeClaim" in deny with input as candidate
  }
}

test_lidersea_bare_pod_cannot_mount_media if {
  candidate := {"kind": "Pod", "metadata": lidersea_media_test_input.metadata, "spec": lidersea_media_test_input.spec.template.spec}
  "volume media uses undiscovered storage source persistentVolumeClaim" in deny with input as candidate
}

# The values proof is exercised independently in both policy packages.
lidersea_media_release_input := {
  "kind": "HelmRelease", "apiVersion": "helm.toolkit.fluxcd.io/v2",
  "metadata": {"name": "lidersea-com", "namespace": "lidersea-com"},
  "spec": {"values": {"deploymentReady": true,
    "media": {"enabled": true, "existingClaim": "lidersea-com-media", "maxConcurrent": 16},
  }},
}

test_lidersea_media_values_allowed if {
  every candidate in [
    lidersea_media_release_input,
    json.patch(lidersea_media_release_input, [{"op": "remove", "path": "/spec/values/media"}]),
  ] {
    valid_site_release_values with input as candidate
    expected := site_release_values_error with input as candidate
    not expected in deny with input as candidate
  }
}

test_lidersea_other_media_values_refused if {
  every patch in [
    {"op": "replace", "path": "/metadata/name", "value": "other"},
    {"op": "replace", "path": "/metadata/namespace", "value": "naranjo-online"},
    {"op": "replace", "path": "/spec/values/deploymentReady", "value": false},
    {"op": "replace", "path": "/spec/values/media/enabled", "value": false},
    {"op": "replace", "path": "/spec/values/media/existingClaim", "value": "other"},
    {"op": "replace", "path": "/spec/values/media/maxConcurrent", "value": 17},
    {"op": "remove", "path": "/spec/values/media/maxConcurrent"},
    {"op": "add", "path": "/spec/values/media/mountPath", "value": "/other"},
    {"op": "add", "path": "/spec/values/image", "value": {}},
    {"op": "replace", "path": "/spec/values/media", "value": null},
  ] {
    candidate := json.patch(lidersea_media_release_input, [patch])
    not valid_site_release_values with input as candidate
    expected := site_release_values_error with input as candidate
    expected in deny with input as candidate
  }
}

test_pending_lidersea_cannot_enable_media if {
  not valid_site_release_values with input as lidersea_media_release_input
    with pending_chart_namespaces as {"lidersea-com"}
  expected := site_release_values_error with input as lidersea_media_release_input
  expected in deny with input as lidersea_media_release_input
    with pending_chart_namespaces as {"lidersea-com"}
}
