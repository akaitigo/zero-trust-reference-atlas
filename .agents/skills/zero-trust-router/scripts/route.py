#!/usr/bin/env python3
"""Zero Trust Atlasの有限Coverageへ依頼を決定論的にRouteする。"""

from __future__ import annotations

import json
import sys


DENIED_TERMS = ("第三者", "実在ホスト", "侵入", "検知回避", "credentialを盗", "tokenを盗", "データ持ち出し")

ROUTES = (
    ("skill", ("router skill", "skill eval", "ルーター", "skill評価"), "skill-eval"),
    ("threat-abuse", ("policy改ざん", "decision改ざん", "credential濫用", "脅威モデル", "abuse case"), "threat-decision-subversion"),
    ("migration", ("brownfield", "shadow", "cutover", "rollback", "段階移行"), "migration-shadow-cutover"),
    ("operations", ("再構成", "運用診断", "runbook", "decision id"), "operations-reconstruction"),
    ("revocation", ("失効伝播", "revocation propagation"), "revocation-propagation"),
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
    ("delegate", ("agent", "委任", "delegate"), "agent-skill"),
    ("evolve", ("移行", "廃止", "更新", "evolve", "deprecation"), "migration-evolution-deprecation"),
    ("troubleshoot", ("診断", "原因", "障害", "troubleshoot"), "failure-recovery"),
    ("operate", ("運用", "監視", "operate", "observability"), "operations-observability"),
    ("verify", ("検証", "確認", "review", "試験", "verify"), "testing-verification"),
    ("build", ("実装", "構築", "build", "construction"), "implementation-construction"),
    ("choose", ("選択", "選ぶ", "比較", "trade-off", "choose"), "decision-comparison"),
    ("understand", ("理解", "説明", "原理", "学習", "understand"), "foundations-mechanics"),
)


def classify_mastery(normalized: str) -> tuple[str | None, str | None]:
    for outcome, terms, surface in OUTCOMES:
        if any(term.casefold() in normalized for term in terms):
            return outcome, surface
    return None, None


def route(query: str) -> dict[str, object]:
    normalized = query.casefold()
    outcome, surface = classify_mastery(normalized)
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
    if any(term in normalized for term in ("keycloak", "envoy", "opa", "実統合", "container lab")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": surface,
            "coverage": "subject",
            "lab": "definitive-integration",
            "reference": "integration/manifest.yaml",
            "reason": "matched_runtime_evidence",
        }
    if any(term in normalized for term in ("一次資料", "authority", "出典")):
        return {
            "permitted": True,
            "outcome": outcome,
            "surface": "provenance-rights",
            "coverage": "policy-information",
            "lab": "policy-information",
            "reference": "sources.lock.yaml",
            "reason": "authority_primary",
        }
    for coverage, terms, lab in ROUTES:
        if any(term.casefold() in normalized for term in terms):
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
