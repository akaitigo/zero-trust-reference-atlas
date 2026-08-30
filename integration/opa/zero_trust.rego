package zero_trust

import rego.v1

default decision := {"allow": false, "reason": "default_deny"}

decision := {"allow": true, "reason": "policy_satisfied"} if {
  input.token.active == true
  input.token.client_id in {"zt-client", "zt-browser"}
  input.device.compliant == true
  input.device.fresh == true
  input.request.method == "GET"
  input.request.path == "/protected"
}

decision := {"allow": false, "reason": "stale_device_posture"} if {
  input.token.active == true
  input.device.fresh == false
}

decision := {"allow": false, "reason": "device_non_compliant"} if {
  input.token.active == true
  input.device.compliant == false
}
