#!/usr/bin/env python3
"""長寿命接続の2 profile配線とspoof防止を静的に検証する。"""

from __future__ import annotations

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


def load_yaml(relative: str) -> dict:
    return yaml.safe_load((ROOT / relative).read_text(encoding="utf-8"))


def configured_profile(relative: str) -> str:
    value = load_yaml(relative)
    route = value["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"][0]["routes"][0]
    additions = route.get("request_headers_to_add")
    if not isinstance(additions, list) or len(additions) != 1:
        raise RuntimeError(f"{relative}: policy profile header contract is missing")
    addition = additions[0]
    header = addition.get("header", {})
    if header.get("key") != "x-zt-policy-profile" or addition.get("append_action") != "OVERWRITE_IF_EXISTS_OR_ADD":
        raise RuntimeError(f"{relative}: client profile spoof is not overwritten")
    profile = header.get("value")
    if profile not in {"opa", "openfga"}:
        raise RuntimeError(f"{relative}: unknown policy profile")
    if route.get("route", {}).get("timeout") != "0s":
        raise RuntimeError(f"{relative}: long-lived route timeout is not disabled")
    return profile


def main() -> int:
    profiles = {
        configured_profile("integration/envoy/envoy.yaml"),
        configured_profile("integration/envoy/envoy-openfga.yaml"),
    }
    if profiles != {"opa", "openfga"}:
        raise RuntimeError(f"two policy profiles are not independently wired: {profiles}")
    compose = load_yaml("integration/compose.yaml")
    resource = compose["services"]["resource"]
    environment = resource.get("environment", {})
    expected = {
        "CONTINUOUS_AUTHZ_OPA_URL": "http://authz:8080",
        "CONTINUOUS_AUTHZ_OPENFGA_URL": "http://authz-openfga:8080",
    }
    if any(environment.get(key) != value for key, value in expected.items()):
        raise RuntimeError("resource operation PEP is not wired to both authz profiles")
    if set(resource.get("depends_on", [])) != {"authz", "authz-openfga"}:
        raise RuntimeError("resource operation PEP dependencies are incomplete")
    policy = (ROOT / "integration/opa/zero_trust.rego").read_text(encoding="utf-8")
    if 'input.request.method == "POST"' not in policy or 'input.request.path == "/protected/stream"' not in policy:
        raise RuntimeError("OPA stream policy path is missing")
    print("長寿命接続配線を検証しました: profiles=opa,openfga profile-header=overwrite operation-pep=resource")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
