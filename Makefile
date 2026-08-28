CORE_COMMIT := d5c0a6ce757fd5f43af837edd26f55c7325b811e
ATLAS_CORE_DIR ?= .deps/reference-atlas-core
GO_CACHE_DIR := $(CURDIR)/.cache/go-build

.PHONY: test evidence evidence-check manifest-validate audit closure skill-eval skill-validate legal check

test:
	GOCACHE="$(GO_CACHE_DIR)" go test ./...

evidence:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/ztlab verify --profile local --output evidence/generated
	python3 scripts/generate_skill_evidence.py

evidence-check:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/ztlab verify --check --profile local --output evidence/generated
	python3 scripts/generate_skill_evidence.py --check

manifest-validate:
	test "$$(git -C "$(ATLAS_CORE_DIR)" rev-parse HEAD)" = "$(CORE_COMMIT)"
	GOCACHE="$(GO_CACHE_DIR)" go -C "$(ATLAS_CORE_DIR)" run ./cmd/atlas validate "$(CURDIR)/atlas.yaml" "$(CURDIR)/mastery.yaml" "$(CURDIR)/sources.lock.yaml" "$(CURDIR)/coverage.yaml" "$(CURDIR)/skill.package.yaml" "$(CURDIR)"/evidence/records/*.evidence.json

audit:
	GOCACHE="$(GO_CACHE_DIR)" go -C "$(ATLAS_CORE_DIR)" run ./cmd/atlas audit "$(CURDIR)"

closure:
	GOCACHE="$(GO_CACHE_DIR)" go run ./cmd/atlascheck .

skill-eval:
	python3 .agents/skills/zero-trust-router/scripts/eval_skill.py

skill-validate:
	python3 scripts/validate_skill.py

legal:
	test -s LICENSE
	test -s NOTICE
	test -s third_party/manifest.yaml
	test -s sbom.spdx.json
	test -s third_party/sbom.cdx.json
	! rg -n --hidden --glob '!.git/**' --glob '!.cache/**' '(BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16})' .

check: test manifest-validate audit evidence-check closure skill-eval skill-validate legal
