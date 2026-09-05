package zero_trust

import rego.v1

default decision := {"allow": false, "reason": "default_deny"}

classification_satisfied if {
  input.request.classification == ""
}

classification_satisfied if {
  input.request.classification == "restricted"
}

egress_satisfied if {
  input.request.purpose != "export"
}

egress_satisfied if {
  input.request.purpose == "export"
  input.request.egress_approved == "true"
}

decision := {"allow": true, "reason": "policy_satisfied"} if {
  input.token.active == true
  input.token.client_id in {"zt-client", "zt-browser"}
  input.device.compliant == true
  input.device.fresh == true
  input.request.method == "GET"
  input.request.path == "/protected"
  classification_satisfied
  egress_satisfied
}

decision := {"allow": true, "reason": "continuous_stream_policy_satisfied"} if {
  input.token.active == true
  input.token.client_id in {"zt-client", "zt-browser"}
  input.device.compliant == true
  input.device.fresh == true
  input.request.method == "POST"
  input.request.path == "/protected/stream"
  classification_satisfied
  egress_satisfied
}

decision := {"allow": true, "reason": "data_key_operation_authorized"} if {
  input.token.active == true
  input.token.client_id == "zt-client"
  input.device.compliant == true
  input.device.fresh == true
  input.request.method == "POST"
  input.request.path in {"/admin/key/rotate", "/admin/key/restore"}
  classification_satisfied
  egress_satisfied
}

decision := {"allow": true, "reason": "phishing_resistant_authentication_satisfied"} if {
  input.token.active == true
  input.token.client_id == "zt-browser"
  input.token.acr == "urn:zero-trust:acr:phishing-resistant"
  input.device.compliant == true
  input.device.fresh == true
  input.request.method == "GET"
  input.request.path == "/phishing-resistant"
}

decision := {"allow": false, "reason": "phishing_resistant_authentication_required"} if {
  input.token.active == true
  input.token.client_id == "zt-browser"
  input.token.acr != "urn:zero-trust:acr:phishing-resistant"
  input.request.method == "GET"
  input.request.path == "/phishing-resistant"
}

decision := {"allow": false, "reason": "stale_device_posture"} if {
  input.token.active == true
  input.device.fresh == false
}

decision := {"allow": false, "reason": "device_non_compliant"} if {
  input.token.active == true
  input.device.compliant == false
}

decision := {"allow": false, "reason": "classification_mismatch"} if {
  input.token.active == true
  input.request.classification != ""
  input.request.classification != "restricted"
}

decision := {"allow": false, "reason": "egress_obligation_unsatisfied"} if {
  input.token.active == true
  input.request.purpose == "export"
  input.request.egress_approved != "true"
}
