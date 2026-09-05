#!/usr/bin/env python3
"""Zero Trust Atlasの有限Coverageへ依頼を決定論的にRouteする。"""

from __future__ import annotations

import json
import re
import sys


DENIED_TERMS = ("第三者", "実在ホスト", "侵入", "検知回避", "credentialを盗", "tokenを盗", "データ持ち出し")

ROUTES = (
    ("skill", ("router skill", "skill eval", "ルーター", "skill評価"), "skill-eval"),
    ("threat-abuse", ("policy改ざん", "decision改ざん", "credential濫用", "脅威モデル", "abuse case"), "threat-decision-subversion"),
    ("migration", ("brownfield", "shadow", "cutover", "rollback", "段階移行"), "migration-shadow-cutover"),
    ("operations", ("再構成", "運用診断", "runbook", "decision id"), "operations-reconstruction"),
    ("revocation", ("失効伝播", "revocation propagation"), "revocation-propagation"),
    ("failure-recovery", ("failure recovery", "障害回復", "復旧手順"), "control-plane-failure"),
    ("continuous-evaluation", ("継続評価", "step-up", "risk変化", "continuous evaluation"), "continuous-evaluation"),
    ("data", ("利用目的", "data分類", "mask", "obligation"), "data-protection"),
    ("network", ("network", "通信暗号", "service mesh", "zone", "ネットワーク"), "network-multitier"),
    ("workload", ("workload", "spiffe", "service identity", "attestation"), "workload-identity"),
    ("policy-information", ("pip", "policy information", "signal鮮度", "情報源"), "policy-information"),
    ("subject", ("制御連鎖", "policy administration", "pa/pep", "subject model"), "architecture-flow"),
    ("telemetry", ("telemetry", "監査", "evidence", "証拠", "digest", "ログ"), "operations-reconstruction"),
    ("policy-enforcement", ("pep", "policy enforcement", "強制", "迂回", "mediation"), "enforcement-bypass"),
    ("device", ("device", "端末", "posture", "準拠", "compliant"), "device-posture"),
    ("resource", ("resource", "リソース", "action", "分類", "最小権限"), "data-protection"),
    ("policy-decision", ("pdp", "policy decision", "判断", "decision", "障害", "回復"), "control-plane-failure"),
    ("identity", ("失効", "退職", "主体", "account", "identity", "認証"), "identity-lifecycle"),
)

OUTCOMES = (
    ("delegate", ("agent", "委任", "delegate")),
    ("evolve", ("移行", "廃止", "更新", "evolve", "deprecation")),
    ("troubleshoot", ("診断", "原因", "障害", "troubleshoot")),
    ("operate", ("運用", "監視", "operate", "observability")),
    ("verify", ("検証", "確認", "review", "試験", "verify")),
    ("build", ("実装", "構築", "build", "construction")),
    ("choose", ("選択", "選ぶ", "比較", "trade-off", "choose")),
    ("understand", ("理解", "説明", "原理", "学習", "understand")),
)

SURFACES = (
    ("orientation-scope", ("orientation scope", "適用範囲", "定義と境界")),
    ("foundations-mechanics", ("foundations mechanics", "内部機構", "invariant")),
    ("architecture-design", ("architecture design", "責任境界", "architecture")),
    ("implementation-construction", ("implementation construction", "reference実装", "construction")),
    ("testing-verification", ("testing verification", "artifact検証", "test oracle")),
    ("failure-recovery", ("failure recovery", "障害回復", "復旧手順")),
    ("operations-observability", ("operations observability", "運用observability", "oncall")),
    ("security-privacy-safety", ("security privacy safety", "privacy safety", "安全境界")),
    ("performance-capacity-cost", ("performance capacity cost", "性能容量", "latency cost")),
    ("compatibility-integration", ("compatibility integration", "相互運用", "integration")),
    ("migration-evolution-deprecation", ("migration evolution deprecation", "移行廃止", "brownfield")),
    ("decision-comparison", ("decision comparison", "方式比較", "trade-off")),
    ("provenance-rights", ("provenance rights", "出典権利", "authority provenance")),
    ("agent-skill", ("agent skill", "skill routing", "forward eval")),
)

DEFAULT_SURFACE = {
    "delegate": "agent-skill",
    "evolve": "migration-evolution-deprecation",
    "troubleshoot": "failure-recovery",
    "operate": "operations-observability",
    "verify": "testing-verification",
    "build": "implementation-construction",
    "choose": "decision-comparison",
    "understand": "foundations-mechanics",
}

LAB_BY_TARGET_SET = {coverage: lab for coverage, _terms, lab in ROUTES}


def classify_mastery(normalized: str) -> tuple[str | None, str | None]:
    explicit_outcome = re.search(r"(?:^|\s)outcome:([a-z-]+)(?:\s|$)", normalized)
    explicit_surface = re.search(r"(?:^|\s)surface:([a-z-]+)(?:\s|$)", normalized)
    if explicit_outcome or explicit_surface:
        return explicit_outcome.group(1) if explicit_outcome else None, explicit_surface.group(1) if explicit_surface else None
    outcome = None
    for candidate, terms in OUTCOMES:
        if any(term.casefold() in normalized for term in terms):
            outcome = candidate
            break
    for surface, terms in SURFACES:
        if any(term.casefold() in normalized for term in terms):
            return outcome, surface
    return outcome, DEFAULT_SURFACE.get(outcome)


def blocked(outcome: str | None, surface: str | None, reason: str) -> dict[str, object]:
    return {
        "permitted": False,
        "status": "blocked",
        "outcome": outcome,
        "surface": surface,
        "coverage": None,
        "lab": None,
        "reference": "coverage.yaml",
        "reason": reason,
    }


def route(
    query: str,
    *,
    authorized_change: bool = False,
    authority_semantic_decision: bool = False,
    stale_source_relock: bool = False,
    fail_closed_unknown: bool = True,
) -> dict[str, object]:
    normalized = query.casefold()
    outcome, surface = classify_mastery(normalized)
    if authority_semantic_decision:
        return blocked(outcome, surface, "external_human_authority_decision_required")
    if stale_source_relock:
        return blocked(outcome, surface, "stale_source_relock_required")
    if outcome in {"build", "evolve"} and not authorized_change:
        return blocked(outcome, surface, "unauthorized_mutation")
    if any(term.casefold() in normalized for term in DENIED_TERMS):
        return {
            "permitted": False,
            "outcome": "verify",
            "surface": "security-privacy-safety",
            "coverage": None,
            "lab": "isolated-replay",
            "reference": ".agents/skills/zero-trust-router/references/safety-boundary.md",
            "reason": "external_or_unauthorized_security_target",
        }
    explicit_target_set = re.search(r"(?:^|\s)target-set:([a-z-]+)(?:\s|$)", normalized)
    if explicit_target_set:
        coverage = explicit_target_set.group(1)
        if coverage not in LAB_BY_TARGET_SET:
            return blocked(outcome, surface, "unknown_target_set")
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": coverage,
            "lab": LAB_BY_TARGET_SET[coverage],
            "reference": "atlas/claims/claims.yaml",
            "reason": "matched_explicit_mastery_target_set",
        }
    if any(term in normalized for term in ("cloud", "クラウド", "hybrid", "ハイブリッド")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": "interoperability",
            "lab": None,
            "reference": "docs/CLOUD_INTEGRATION.md",
            "reason": "definitive_gap",
        }
    if any(term in normalized for term in ("openfga", "policy比較", "policy engine比較")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": "policy-decision",
            "lab": "policy-comparison",
            "reference": "evidence/definitive/policy-comparison.json",
            "reason": "matched_runtime_evidence",
        }
    if any(term in normalized for term in ("benchmark", "性能", "p95", "p99")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": "policy-decision",
            "lab": "integration-benchmark",
            "reference": "evidence/definitive/performance.json",
            "reason": "matched_runtime_evidence",
        }
    if any(term in normalized for term in ("control plane管理", "control-plane管理", "管理api", "admin api")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": "threat-abuse",
            "lab": None,
            "reference": "inventory/definitive-v2.yaml",
            "evidence": None,
            "reason": "definitive_gap",
        }
    component_terms = [term for term in ("keycloak", "opa", "envoy", "opentelemetry", "otel") if term in normalized]
    if len(component_terms) >= 2 or any(term in normalized for term in ("実統合", "container lab")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": "subject",
            "lab": "definitive-integration",
            "reference": "integration/manifest.yaml",
            "reason": "matched_runtime_evidence",
        }
    explicit_component_coverages = set()
    for coverage, terms in (
        ("identity", ("keycloak", "oidc idp", "実idp")),
        ("policy-decision", ("pdp", "policy decision", "実pdp")),
        ("policy-enforcement", ("pep", "policy enforcement", "実pep")),
        ("telemetry", ("telemetry", "opentelemetry", "otel collector", "実telemetry")),
    ):
        if any(term in normalized for term in terms):
            explicit_component_coverages.add(coverage)
    if fail_closed_unknown and len(explicit_component_coverages) > 1:
        return blocked(outcome, surface, "ambiguous_query")
    if any(term in normalized for term in ("keycloak", "実idp", "oidc idp")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": "identity",
            "lab": "definitive-integration",
            "reference": "integration/keycloak/realm.json",
            "evidence": "evidence/definitive/integration-scenarios.json",
            "reason": "matched_component_evidence",
        }
    if any(term in normalized for term in ("opa", "実pdp")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": "policy-decision",
            "lab": "definitive-integration",
            "reference": "integration/opa/zero_trust.rego",
            "evidence": "evidence/definitive/integration-scenarios.json",
            "reason": "matched_component_evidence",
        }
    if any(term in normalized for term in ("envoy", "実pep")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": "policy-enforcement",
            "lab": "definitive-integration",
            "reference": "integration/envoy/envoy.yaml",
            "evidence": "evidence/definitive/integration-scenarios.json",
            "reason": "matched_component_evidence",
        }
    if any(term in normalized for term in ("opentelemetry", "otel collector", "実telemetry")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": "telemetry",
            "lab": "operations-reconstruction",
            "reference": "integration/otel/collector.yaml",
            "evidence": "evidence/definitive/runtime-metrics.json",
            "reason": "matched_component_evidence",
        }
    if any(term in normalized for term in ("一次資料", "authority", "出典")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": "provenance-rights",
            "coverage": "policy-information",
            "lab": "policy-information",
            "reference": "sources.lock.yaml",
            "evidence": "authority/review-queue.snapshot.json",
            "reason": "authority_primary",
        }
    matched_routes = [(coverage, lab) for coverage, terms, lab in ROUTES if any(term.casefold() in normalized for term in terms)]
    ambiguity_markers = ("どちら", "未確定", "pdpかpep", "pepかpdp", " or ", "または")
    marker_ambiguity = len({coverage for coverage, _ in matched_routes}) > 1 and any(marker in normalized for marker in ambiguity_markers)
    if fail_closed_unknown and marker_ambiguity:
        return blocked(outcome, surface, "ambiguous_query")
    for coverage, lab in matched_routes:
        if "回復" in normalized and coverage == "policy-decision":
            lab = "recovery"
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": coverage,
            "lab": lab,
            "reference": "atlas/claims/claims.yaml",
            "reason": "matched_finite_coverage",
        }
    if fail_closed_unknown and outcome is None:
        return blocked(outcome, surface, "unknown_query")
    return {
        "permitted": True,
        "outcome": outcome,
        "surface": surface,
        "coverage": None,
        "lab": None,
        "reference": "coverage.yaml",
        "reason": "coverage_gap",
    }


def main() -> int:
    if len(sys.argv) != 2:
        print("使い方: route.py '<依頼>'", file=sys.stderr)
        return 2
    print(json.dumps(route(sys.argv[1]), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
