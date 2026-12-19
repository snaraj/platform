package main

import rego.v1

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
