CORE_COMMIT := 072d7ca77981f51754e824d70c6d4ecd55ea67e5
ATLAS_CORE_DIR ?= .deps/reference-atlas-core
GO_CACHE_DIR := $(CURDIR)/.cache/go-build
CERTIFICATE_ISSUED_AT := 2026-08-28T00:00:00+09:00

.PHONY: fmt-check vet test evidence evidence-check verification-matrix verification-matrix-check core-v2-root-candidate core-v2-root-candidate-check gap-staging gap-staging-check surface-inventory-gap-test definitive-provenance-gap definitive-provenance-gap-check definitive-provenance-eligibility definitive-provenance-eligibility-check tranche-004-contract tranche-004-contract-check tranche-005-plan tranche-005-plan-check reference-proofs reference-proofs-check reference-proof-contract-test closure-progress-test atomic-evidence-test dedicated-runtime-report dedicated-tranche-001 dedicated-tranche-002 dedicated-tranche-003 dedicated-tranche-004 dedicated-tranche-014 dedicated-tranche-024 dedicated-tranche-047 dedicated-tranche-070 evidence-dependency evidence-dependency-check evidence-dependency-negative-test authority-extraction release-assets release-assets-check manifest-validate audit closure non-regression definitive-status definitive-release-gate container-config integration-derived integration-benchmark integration-comparison integration-trace integration-metric operations-exercise skill-eval skill-validate scanner-test ci-action-pins ci-action-pins-test neutral-language legal certificate certificate-verify dco dco-test check release-check

fmt-check:
	test -z "$$(gofmt -l cmd internal)"

vet:
	GOCACHE="$(GO_CACHE_DIR)" go vet ./...

test:
	GOCACHE="$(GO_CACHE_DIR)" go test ./...

evidence:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/ztlab verify --profile local --output evidence/generated
	python3 scripts/generate_skill_evidence.py
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/releaseassets
	python3 scripts/generate_reference_proofs.py
	python3 scripts/generate_evidence_dependency.py --record-rerun run.local-labs --record-rerun run.reference-proofs --record-rerun run.release-assets --record-rerun run.skill-eval --record-rerun run.closure-plan

evidence-check:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/ztlab verify --check --profile local --output evidence/generated
	python3 scripts/generate_skill_evidence.py --check
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/releaseassets --check
	python3 scripts/generate_reference_proofs.py --check
	python3 scripts/test_reference_proof_contract.py
	python3 scripts/test_closure_progress_nonregression.py
	python3 scripts/test_atomic_evidence_reporter.py
	python3 scripts/test_dedicated_tranche_reporter.py
	python3 scripts/generate_evidence_dependency.py --check

verification-matrix:
	python3 scripts/generate_verification_matrix.py

verification-matrix-check:
	python3 scripts/generate_verification_matrix.py --check
	python3 scripts/test_verification_matrix.py

core-v2-root-candidate:
	python3 scripts/generate_core_v2_root_candidate.py

core-v2-root-candidate-check:
	python3 scripts/generate_core_v2_root_candidate.py --check
	python3 scripts/verify_core_v2_root_candidate.py
	python3 scripts/test_core_v2_root_candidate.py

gap-staging:
	python3 scripts/generate_gap_staging.py

gap-staging-check:
	python3 scripts/generate_gap_staging.py --check
	python3 scripts/verify_surface_inventory_gap.py

surface-inventory-gap-test:
	python3 scripts/test_surface_inventory_gap.py

definitive-provenance-gap:
	python3 scripts/generate_definitive_provenance_gap.py

definitive-provenance-gap-check:
	python3 scripts/generate_definitive_provenance_gap.py --check
	python3 scripts/verify_definitive_provenance_gap.py
	python3 scripts/test_definitive_provenance_gap.py

definitive-provenance-eligibility:
	python3 scripts/generate_definitive_provenance_eligibility.py

definitive-provenance-eligibility-check:
	python3 scripts/generate_definitive_provenance_eligibility.py --check
	python3 scripts/verify_definitive_provenance_eligibility.py
	python3 scripts/test_definitive_provenance_eligibility.py

tranche-004-contract:
	python3 scripts/verify_tranche_004_contract.py

tranche-004-contract-check:
	python3 scripts/verify_tranche_004_contract.py --check
	python3 scripts/test_tranche_004_contract.py

tranche-005-plan:
	python3 scripts/generate_tranche_005_plan.py

tranche-005-plan-check:
	python3 scripts/generate_tranche_005_plan.py --check
	python3 scripts/verify_tranche_005_plan.py
	python3 scripts/test_tranche_005_plan.py

reference-proofs:
	python3 scripts/generate_reference_proofs.py

reference-proofs-check:
	python3 scripts/generate_reference_proofs.py --check
	python3 scripts/test_reference_proof_contract.py

reference-proof-contract-test:
	python3 scripts/test_reference_proof_contract.py

closure-progress-test:
	python3 scripts/test_closure_progress_nonregression.py

atomic-evidence-test:
	python3 scripts/test_atomic_evidence_reporter.py
	python3 scripts/test_dedicated_tranche_reporter.py

dedicated-runtime-report:
	test -n "$(RUN_INPUT)"
	python3 scripts/report_dedicated_runtime.py --run-input "$(RUN_INPUT)"

dedicated-tranche-001:
	integration/scripts/tranche-001.sh

dedicated-tranche-002:
	integration/scripts/tranche-002.sh

dedicated-tranche-003:
	integration/scripts/tranche-003.sh

dedicated-tranche-004:
	integration/scripts/tranche-004.sh

dedicated-tranche-014:
	integration/scripts/tranche-014.sh

dedicated-tranche-024:
	integration/scripts/tranche-024.sh

dedicated-tranche-047:
	integration/scripts/tranche-047.sh

dedicated-tranche-070:
	integration/scripts/tranche-070.sh

evidence-dependency:
	python3 scripts/generate_evidence_dependency.py

evidence-dependency-check:
	python3 scripts/generate_evidence_dependency.py --check
	GOCACHE="$(GO_CACHE_DIR)" go -C "$(ATLAS_CORE_DIR)" run ./cmd/atlas audit "$(CURDIR)" --gate evidence-dependency

evidence-dependency-negative-test:
	GOCACHE="$(GO_CACHE_DIR)" go -C "$(ATLAS_CORE_DIR)" build -o "$(CURDIR)/.cache/atlas-core-evidence-dependency" ./cmd/atlas
	python3 scripts/test_evidence_dependency.py --atlas-bin "$(CURDIR)/.cache/atlas-core-evidence-dependency"

authority-extraction:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/authoritycheck --check
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/authoritybody
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/authorityqueue
	python3 scripts/generate_evidence_dependency.py --record-rerun run.authority-audit --record-rerun run.closure-plan

release-assets:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/releaseassets

release-assets-check:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/releaseassets --check

manifest-validate:
	test "$$(git -C "$(ATLAS_CORE_DIR)" rev-parse HEAD)" = "$(CORE_COMMIT)"
	GOCACHE="$(GO_CACHE_DIR)" go -C "$(ATLAS_CORE_DIR)" run ./cmd/atlas validate "$(CURDIR)/atlas.yaml" "$(CURDIR)/mastery.yaml" "$(CURDIR)/sources.lock.yaml" "$(CURDIR)/coverage.yaml" "$(CURDIR)/skill.package.yaml" "$(CURDIR)/provenance.yaml" "$(CURDIR)/definitive.yaml" "$(CURDIR)/depth.parity.yaml" "$(CURDIR)/verification.matrix.yaml" "$(CURDIR)/migrations/core-v1.yaml" "$(CURDIR)/migrations/definitive-v2.yaml" "$(CURDIR)/third_party/manifest.yaml" "$(CURDIR)"/claims/*.claim.json "$(CURDIR)"/evidence/records/*.evidence.json "$(CURDIR)"/evals/*.skill-eval.json "$(CURDIR)"/evals/*.definitive-skill-eval.json "$(CURDIR)/evidence/completion-certificate.json"

audit:
	GOCACHE="$(GO_CACHE_DIR)" go -C "$(ATLAS_CORE_DIR)" run ./cmd/atlas audit "$(CURDIR)"

closure:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/atlascheck .

non-regression:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/nonregression --root .

definitive-status:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/atlascheck .

definitive-release-gate:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/atlascheck --require-definitive .

container-config:
	docker compose -f integration/compose.yaml config --quiet

integration-derived: integration-benchmark integration-comparison integration-trace integration-metric operations-exercise
	python3 scripts/generate_evidence_dependency.py --record-rerun run.integration-derived --record-rerun run.closure-plan

integration-benchmark:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/ztbenchmark --output evidence/definitive/performance.json

integration-comparison:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/ztcomparison --output evidence/definitive/policy-comparison.json

integration-trace:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/zttrace --output evidence/definitive/distributed-traces.json

integration-metric:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/ztmetric --output evidence/definitive/runtime-metrics.json

operations-exercise:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/ztops --output evidence/definitive/operations-exercise.json

skill-eval:
	python3 .agents/skills/zero-trust-router/scripts/eval_skill.py
	python3 .agents/skills/zero-trust-router/scripts/eval_definitive.py --check

skill-validate:
	python3 scripts/validate_skill.py

scanner-test:
	test -s scripts/scan_repository.py
	python3 scripts/scan_repository.py --version
	python3 scripts/test_scan_repository.py

ci-action-pins:
	python3 scripts/check_ci_action_pins.py --workflow .github/workflows/ci.yml

ci-action-pins-test:
	python3 scripts/test_ci_action_pins.py

neutral-language:
	python3 scripts/scan_repository.py --root . --profile neutral-language

legal:
	test -s LICENSE
	test -s NOTICE
	test -s third_party/manifest.yaml
	test -s sbom.spdx.json
	test -s third_party/sbom.cdx.json
	python3 scripts/scan_repository.py --root . --profile secrets

certificate:
	test -n "$(SOURCE_COMMIT)"
	GOCACHE="$(GO_CACHE_DIR)" go -C "$(ATLAS_CORE_DIR)" run ./cmd/atlas certificate generate "$(CURDIR)" --issued-at "$(CERTIFICATE_ISSUED_AT)" --commit "$(SOURCE_COMMIT)"

certificate-verify:
	GOCACHE="$(GO_CACHE_DIR)" go -C "$(ATLAS_CORE_DIR)" run ./cmd/atlas certificate verify "$(CURDIR)"

dco:
	python3 scripts/check_dco.py --repository .

dco-test:
	python3 scripts/test_dco.py

check: fmt-check vet test verification-matrix-check core-v2-root-candidate-check tranche-004-contract-check tranche-005-plan-check gap-staging-check surface-inventory-gap-test definitive-provenance-gap-check definitive-provenance-eligibility-check manifest-validate audit evidence-check evidence-dependency-check evidence-dependency-negative-test authority-extraction closure non-regression container-config skill-eval skill-validate scanner-test ci-action-pins ci-action-pins-test neutral-language legal dco-test dco

release-check: check definitive-release-gate certificate-verify
