// SPDX-License-Identifier: Apache-2.0

package check

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type definitiveInventory struct {
	AtlasID         string                    `yaml:"atlas_id"`
	Status          string                    `yaml:"status"`
	RequiredDomains []string                  `yaml:"required_domains"`
	Items           []definitiveInventoryItem `yaml:"items"`
}

type definitiveInventoryItem struct {
	ID                        string   `yaml:"id"`
	Domain                    string   `yaml:"domain"`
	Requirement               string   `yaml:"requirement"`
	AuthorityIDs              []string `yaml:"authority_ids"`
	Locators                  []string `yaml:"locators"`
	ImplementationRequirement string   `yaml:"implementation_requirement"`
	VerificationRequirements  []string `yaml:"verification_requirements"`
	State                     string   `yaml:"state"`
	EvidenceIDs               []string `yaml:"evidence_ids"`
}

type integrationManifest struct {
	AtlasID               string                 `yaml:"atlas_id"`
	Status                string                 `yaml:"status"`
	Components            []integrationComponent `yaml:"components"`
	ReferenceEnvironments []referenceEnvironment `yaml:"reference_environments"`
	RequiredScenarios     []integrationScenario  `yaml:"required_scenarios"`
	AssuranceArtifacts    map[string]assurance   `yaml:"assurance_artifacts"`
}

type integrationComponent struct {
	ID    string `yaml:"id"`
	Role  string `yaml:"role"`
	State string `yaml:"state"`
	Path  string `yaml:"path"`
}

type referenceEnvironment struct {
	ID           string   `yaml:"id"`
	State        string   `yaml:"state"`
	Path         string   `yaml:"path"`
	ComponentIDs []string `yaml:"component_ids"`
	Closure      string   `yaml:"closure"`
}

type integrationScenario struct {
	ID       string `yaml:"id"`
	State    string `yaml:"state"`
	Harness  string `yaml:"harness"`
	Artifact string `yaml:"artifact"`
}

type assurance struct {
	State string `yaml:"state"`
	Path  string `yaml:"path"`
}

type parityMatrix struct {
	AtlasID string       `yaml:"atlas_id"`
	Status  string       `yaml:"status"`
	Axes    []parityAxis `yaml:"axes"`
}

type parityAxis struct {
	ID            string   `yaml:"id"`
	State         string   `yaml:"state"`
	EvidencePaths []string `yaml:"evidence_paths"`
	Gap           string   `yaml:"gap"`
}

type depthParityDocument struct {
	AtlasID   string `json:"atlas_id"`
	Status    string `json:"status"`
	Reference struct {
		Commit          string `json:"commit"`
		FrontendStatus  string `json:"frontend_status"`
		FrontendSummary struct {
			Satisfied int `json:"satisfied"`
			Partial   int `json:"partial"`
			Missing   int `json:"missing"`
		} `json:"frontend_summary"`
		Artifacts []struct {
			Path   string `json:"path"`
			Digest string `json:"digest"`
		} `json:"artifacts"`
	} `json:"reference"`
	DenominatorPolicy struct {
		InventoryPath       string `json:"inventory_path"`
		RequiredAtomicItems int    `json:"required_atomic_items"`
		TransplantCounts    bool   `json:"transplant_frontend_counts"`
	} `json:"denominator_policy"`
	Summary struct {
		Satisfied int `json:"satisfied"`
		Partial   int `json:"partial"`
		Missing   int `json:"missing"`
	} `json:"summary"`
	Axes []depthParityAxis `json:"axes"`
}

type depthParityAxis struct {
	ID               string   `json:"id"`
	Status           string   `json:"status"`
	Denominator      string   `json:"denominator"`
	ProofGranularity string   `json:"proof_granularity"`
	EvidencePaths    []string `json:"evidence_paths"`
	Gaps             []string `json:"gaps"`
}

type sourceInventory struct {
	Sources []struct {
		ID string `yaml:"id"`
	} `yaml:"sources"`
}

type historicalRegistry struct {
	AtlasID      string `yaml:"atlas_id"`
	Certificates []struct {
		Path                    string `yaml:"path"`
		FileDigest              string `yaml:"file_digest"`
		Classification          string `yaml:"classification"`
		SupersededForDefinitive bool   `yaml:"superseded_for_definitive"`
	} `yaml:"certificates"`
}

type DefinitiveResult struct {
	Items        int
	OpenRequired int
	Verified     int
	Environments int
	VerifiedLabs int
	RequiredLabs int
	ParityAxes   int
	ParityGaps   int
	DepthAxes    int
	DepthGaps    int
}

func Definitive(root string, requireComplete bool) (DefinitiveResult, error) {
	var atlas atlasDocument
	if err := readYAML(filepath.Join(root, "atlas.yaml"), &atlas); err != nil {
		return DefinitiveResult{}, err
	}
	var inventory definitiveInventory
	if err := readYAML(filepath.Join(root, "inventory/definitive-v2.yaml"), &inventory); err != nil {
		return DefinitiveResult{}, err
	}
	if inventory.AtlasID != atlas.ID {
		return DefinitiveResult{}, fmt.Errorf("Definitive InventoryのAtlas IDが一致しません")
	}
	requiredDomains := []string{
		"identity-proofing", "authentication", "session", "device-posture", "workload-identity",
		"policy-information", "policy-decision", "policy-enforcement", "resource", "data",
		"network-microsegmentation", "continuous-evaluation", "revocation", "telemetry", "privacy",
		"threat-abuse", "control-plane-protection", "failure-recovery", "migration", "operations",
		"interoperability", "performance-availability", "skill",
	}
	domainRequired := stringSet(inventory.RequiredDomains)
	if len(domainRequired) != len(requiredDomains) {
		return DefinitiveResult{}, fmt.Errorf("Definitive required domain数が不正です: %d", len(domainRequired))
	}
	for _, domain := range requiredDomains {
		if !domainRequired[domain] {
			return DefinitiveResult{}, fmt.Errorf("Definitive required domainがありません: %s", domain)
		}
	}
	var sources sourceInventory
	if err := readYAML(filepath.Join(root, "sources.lock.yaml"), &sources); err != nil {
		return DefinitiveResult{}, err
	}
	sourceIDs := map[string]bool{}
	for _, source := range sources.Sources {
		sourceIDs[source.ID] = true
	}
	evidence, err := readEvidence(root)
	if err != nil {
		return DefinitiveResult{}, err
	}
	itemIDs, representedDomains := map[string]bool{}, map[string]bool{}
	openRequired, verified := 0, 0
	validStates := map[string]bool{"planned": true, "partial": true, "bounded-only": true, "verified": true}
	for _, item := range inventory.Items {
		if item.ID == "" || itemIDs[item.ID] {
			return DefinitiveResult{}, fmt.Errorf("Definitive Inventory IDが空または重複しています: %s", item.ID)
		}
		itemIDs[item.ID], representedDomains[item.Domain] = true, true
		if !domainRequired[item.Domain] || !validStates[item.State] {
			return DefinitiveResult{}, fmt.Errorf("Inventory %sのDomainまたはStateが不正です", item.ID)
		}
		if len(item.AuthorityIDs) == 0 || len(item.Locators) == 0 || item.ImplementationRequirement == "" || len(item.VerificationRequirements) == 0 {
			return DefinitiveResult{}, fmt.Errorf("Inventory %sにAuthority locator、実装要件、検証要件が必要です", item.ID)
		}
		for _, sourceID := range item.AuthorityIDs {
			if !sourceIDs[sourceID] {
				return DefinitiveResult{}, fmt.Errorf("Inventory %sが未知Sourceを参照しています: %s", item.ID, sourceID)
			}
		}
		for _, evidenceID := range item.EvidenceIDs {
			if _, ok := evidence[evidenceID]; !ok {
				return DefinitiveResult{}, fmt.Errorf("Inventory %sが未知Evidenceを参照しています: %s", item.ID, evidenceID)
			}
		}
		if item.Requirement == "required" {
			if item.State != "verified" {
				openRequired++
			} else {
				verified++
				if len(item.EvidenceIDs) == 0 {
					return DefinitiveResult{}, fmt.Errorf("verified Inventory %sにArtifact Evidenceがありません", item.ID)
				}
			}
		}
	}
	for _, domain := range requiredDomains {
		if !representedDomains[domain] {
			return DefinitiveResult{}, fmt.Errorf("Inventory itemがないDomainです: %s", domain)
		}
	}

	var integration integrationManifest
	if err := readYAML(filepath.Join(root, "integration/manifest.yaml"), &integration); err != nil {
		return DefinitiveResult{}, err
	}
	if integration.AtlasID != atlas.ID {
		return DefinitiveResult{}, fmt.Errorf("Integration ManifestのAtlas IDが一致しません")
	}
	requiredRoles := map[string]bool{"oidc-oauth-idp": false, "workload-identity": false, "policy-engine": false, "enforcement-proxy": false, "telemetry": false, "cloud-integration": false}
	componentIDs := map[string]bool{}
	for _, component := range integration.Components {
		requiredRoles[component.Role] = true
		componentIDs[component.ID] = true
		if err := requirePath(root, component.Path); err != nil {
			return DefinitiveResult{}, err
		}
	}
	for role, present := range requiredRoles {
		if !present {
			return DefinitiveResult{}, fmt.Errorf("実Integration Component roleがありません: %s", role)
		}
	}
	for _, environment := range integration.ReferenceEnvironments {
		if err := requirePath(root, environment.Path); err != nil {
			return DefinitiveResult{}, err
		}
		for _, componentID := range environment.ComponentIDs {
			if !componentIDs[componentID] {
				return DefinitiveResult{}, fmt.Errorf("Reference環境%sが未知Componentを参照しています: %s", environment.ID, componentID)
			}
		}
	}
	if len(integration.ReferenceEnvironments) < 2 {
		return DefinitiveResult{}, fmt.Errorf("Definitiveには二つ以上のReference環境が必要です")
	}
	requiredScenarioIDs := []string{"token-theft-replay", "stale-posture", "policy-outage", "revocation-propagation", "network-bypass", "credential-rotation", "recovery"}
	scenarios := map[string]integrationScenario{}
	verifiedLabs := 0
	for _, scenario := range integration.RequiredScenarios {
		scenarios[scenario.ID] = scenario
		if err := requirePath(root, scenario.Harness); err != nil {
			return DefinitiveResult{}, err
		}
		if scenario.State == "verified" {
			if err := requirePath(root, scenario.Artifact); err != nil {
				return DefinitiveResult{}, fmt.Errorf("verified Scenario %s: %w", scenario.ID, err)
			}
		}
	}
	for _, id := range requiredScenarioIDs {
		scenario, ok := scenarios[id]
		if !ok {
			return DefinitiveResult{}, fmt.Errorf("必須Integration Scenarioがありません: %s", id)
		}
		if scenario.State == "verified" {
			verifiedLabs++
		}
	}
	requiredAssurances := []string{"product_comparison", "performance", "availability", "operations_exercise", "privacy_review", "control_plane_review", "skill_eval", "cloud_integration", "fe_parity"}
	for _, id := range requiredAssurances {
		item, ok := integration.AssuranceArtifacts[id]
		if !ok || item.Path == "" {
			return DefinitiveResult{}, fmt.Errorf("必須Assurance Artifact宣言がありません: %s", id)
		}
		if item.State == "verified" {
			if err := requirePath(root, item.Path); err != nil {
				return DefinitiveResult{}, err
			}
		}
	}
	if err := verifyHistorical(root, atlas.ID); err != nil {
		return DefinitiveResult{}, err
	}
	parityAxes, parityGaps, err := verifyParity(root, atlas.ID, requireComplete || atlas.Status == "complete")
	if err != nil {
		return DefinitiveResult{}, err
	}
	depthAxes, depthGaps, err := verifyDepthParity(root, atlas.ID, len(inventory.Items), requireComplete || atlas.Status == "complete")
	if err != nil {
		return DefinitiveResult{}, err
	}

	result := DefinitiveResult{Items: len(inventory.Items), OpenRequired: openRequired, Verified: verified, Environments: len(integration.ReferenceEnvironments), VerifiedLabs: verifiedLabs, RequiredLabs: len(requiredScenarioIDs), ParityAxes: parityAxes, ParityGaps: parityGaps, DepthAxes: depthAxes, DepthGaps: depthGaps}
	if atlas.Status == "complete" || requireComplete {
		if inventory.Status != "complete" || integration.Status != "complete" || openRequired != 0 || verifiedLabs != len(requiredScenarioIDs) {
			return result, fmt.Errorf("Definitive complete条件が未達です: open_required=%d verified_labs=%d/%d", openRequired, verifiedLabs, len(requiredScenarioIDs))
		}
		for _, environment := range integration.ReferenceEnvironments {
			if environment.State != "covered" {
				return result, fmt.Errorf("Reference環境がcoveredではありません: %s", environment.ID)
			}
		}
		for _, id := range requiredAssurances {
			if integration.AssuranceArtifacts[id].State != "verified" {
				return result, fmt.Errorf("Assurance Artifactがverifiedではありません: %s", id)
			}
		}
	} else if inventory.Status != "incomplete" || integration.Status == "complete" || openRequired == 0 {
		return result, fmt.Errorf("incomplete状態とDefinitive Gap Ledgerが矛盾しています")
	}
	return result, nil
}

func verifyDepthParity(root, atlasID string, inventoryItems int, requireComplete bool) (int, int, error) {
	data, err := os.ReadFile(filepath.Join(root, "definitive/zero-trust-depth-parity.json"))
	if err != nil {
		return 0, 0, err
	}
	var document depthParityDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return 0, 0, err
	}
	if document.AtlasID != atlasID || document.Reference.Commit != "4a0b2df8e2091a963bd0e0e1bbccef9c84b49a45" {
		return 0, 0, fmt.Errorf("Zero Trust Depth ParityのAtlas IDまたはFE正本Commitが不正です")
	}
	if document.Reference.FrontendStatus != "incomplete" || document.Reference.FrontendSummary.Satisfied != 1 || document.Reference.FrontendSummary.Partial != 17 || document.Reference.FrontendSummary.Missing != 0 {
		return 0, 0, fmt.Errorf("FE Depth Referenceの1/18 incomplete境界が保持されていません")
	}
	expectedArtifacts := map[string]string{
		"FE_DEPTH_REFERENCE.json":                                              "sha256:2452696f9807b7d4a8ffb22b3ba37f079a25a34ac2370d78423445b96064582a",
		"docs/DEFINITIVE_GATE_V2_REFERENCE.md":                                 "sha256:280a398ed1251438ad244e999c9c9cef9b0b6b78217db82e2b55ef882306d241",
		"fixtures/definitive-gate-v2/authority-surface-inventory.fixture.json": "sha256:01c29cdd29f61968b06791edf3d0d0674462d279422bd312d523ab7964e2a1e4",
		"fixtures/definitive-gate-v2/variant-comparison.fixture.json":          "sha256:2964d596201033761c083d06dc705d21a428de043a91a0f1e71e7d5b841f59d3",
		"fixtures/definitive-gate-v2/profile-incompatibility.fixture.json":     "sha256:95c07992da4b78db5c5551d7ed0c4425668dde9188c0acb53c3b76b17a91e364",
		"fixtures/definitive-gate-v2/evidence-granularity.fixture.json":        "sha256:94506646f1e30429cb84a87927e1af7e1e890d401efd0335ebf911aed6f85126",
		"baselines/definitive-gate-v2.json":                                    "sha256:b6685fac1e11429ed7c203e35aac55c7a82c276dc32aadb97f225af801c3bb67",
	}
	if len(document.Reference.Artifacts) != len(expectedArtifacts) {
		return 0, 0, fmt.Errorf("FE Depth Reference Artifact数が不正です")
	}
	for _, artifact := range document.Reference.Artifacts {
		if expectedArtifacts[artifact.Path] != artifact.Digest {
			return 0, 0, fmt.Errorf("FE Depth Reference Artifact digestが不正です: %s", artifact.Path)
		}
	}
	if document.DenominatorPolicy.InventoryPath != "inventory/definitive-v2.yaml" || document.DenominatorPolicy.RequiredAtomicItems != inventoryItems || document.DenominatorPolicy.TransplantCounts {
		return 0, 0, fmt.Errorf("Zero Trust固有denominatorがInventoryへ固定されていません")
	}
	requiredAxes := []string{
		"authority-body-digestion", "surface-atomic-behavior-variant", "real-runtime-lab",
		"scenario-normal", "scenario-boundary", "scenario-refusal", "scenario-failure", "scenario-recovery",
		"scenario-migration", "scenario-operations", "scenario-security", "scenario-performance", "scenario-compatibility",
		"artifact-trace", "integrated-reference-system", "skill-eval", "rights-provenance", "non-regression-gate",
	}
	if len(document.Axes) != len(requiredAxes) {
		return 0, 0, fmt.Errorf("Zero Trust Depth Parity Axis数が不正です: %d", len(document.Axes))
	}
	required := stringSet(requiredAxes)
	seen, satisfied, partial, missing, gaps := map[string]bool{}, 0, 0, 0, 0
	for _, axis := range document.Axes {
		if !required[axis.ID] || seen[axis.ID] || axis.Denominator == "" || axis.ProofGranularity == "" {
			return 0, 0, fmt.Errorf("Zero Trust Depth AxisのID、denominator、Proof粒度が不正です: %s", axis.ID)
		}
		seen[axis.ID] = true
		for _, path := range axis.EvidencePaths {
			if err := requirePath(root, path); err != nil {
				return 0, 0, fmt.Errorf("Zero Trust Depth %s: %w", axis.ID, err)
			}
		}
		switch axis.Status {
		case "satisfied":
			satisfied++
			if len(axis.Gaps) != 0 || len(axis.EvidencePaths) == 0 {
				return 0, 0, fmt.Errorf("satisfied Depth AxisにGapがあるかEvidenceがありません: %s", axis.ID)
			}
		case "partial":
			partial++
			gaps++
			if len(axis.Gaps) == 0 || len(axis.EvidencePaths) == 0 {
				return 0, 0, fmt.Errorf("partial Depth AxisにGapまたはEvidenceがありません: %s", axis.ID)
			}
		case "missing":
			missing++
			gaps++
			if len(axis.Gaps) == 0 {
				return 0, 0, fmt.Errorf("missing Depth AxisにGapがありません: %s", axis.ID)
			}
		default:
			return 0, 0, fmt.Errorf("Zero Trust Depth Axis stateが不正です: %s", axis.ID)
		}
	}
	if document.Summary.Satisfied != satisfied || document.Summary.Partial != partial || document.Summary.Missing != missing {
		return 0, 0, fmt.Errorf("Zero Trust Depth summaryとAxis実数が一致しません")
	}
	if requireComplete && (document.Status != "complete" || gaps != 0) {
		return len(document.Axes), gaps, fmt.Errorf("Zero Trust Depth Parity Gapが未Closureです: gaps=%d", gaps)
	}
	if !requireComplete && (document.Status != "incomplete" || gaps == 0) {
		return len(document.Axes), gaps, fmt.Errorf("Zero Trust Depth incomplete状態とGapが矛盾しています")
	}
	return len(document.Axes), gaps, nil
}

func verifyParity(root, atlasID string, requireComplete bool) (int, int, error) {
	var matrix parityMatrix
	if err := readYAML(filepath.Join(root, "definitive/fe-parity-matrix.yaml"), &matrix); err != nil {
		return 0, 0, err
	}
	if matrix.AtlasID != atlasID || len(matrix.Axes) == 0 {
		return 0, 0, fmt.Errorf("FE Parity MatrixのAtlas IDまたはAxisが不正です")
	}
	seen, gaps := map[string]bool{}, 0
	for _, axis := range matrix.Axes {
		if axis.ID == "" || seen[axis.ID] {
			return 0, 0, fmt.Errorf("FE Parity Axisが空または重複しています: %s", axis.ID)
		}
		seen[axis.ID] = true
		if axis.State != "planned" && axis.State != "partial" && axis.State != "verified" {
			return 0, 0, fmt.Errorf("FE Parity Axis stateが不正です: %s", axis.ID)
		}
		for _, path := range axis.EvidencePaths {
			if err := requirePath(root, path); err != nil {
				return 0, 0, fmt.Errorf("FE Parity %s: %w", axis.ID, err)
			}
		}
		if axis.State == "verified" {
			if axis.Gap != "" || len(axis.EvidencePaths) == 0 {
				return 0, 0, fmt.Errorf("verified FE Parity AxisにGapがあるかEvidenceがありません: %s", axis.ID)
			}
		} else {
			gaps++
			if axis.Gap == "" {
				return 0, 0, fmt.Errorf("未達FE Parity AxisにGap説明がありません: %s", axis.ID)
			}
		}
	}
	if requireComplete && (matrix.Status != "complete" || gaps != 0) {
		return len(matrix.Axes), gaps, fmt.Errorf("FE Parity Gapが未Closureです: gaps=%d", gaps)
	}
	if !requireComplete && (matrix.Status != "incomplete" || gaps == 0) {
		return len(matrix.Axes), gaps, fmt.Errorf("FE Parity incomplete状態とGapが矛盾しています")
	}
	return len(matrix.Axes), gaps, nil
}

func verifyHistorical(root, atlasID string) error {
	var registry historicalRegistry
	if err := readYAML(filepath.Join(root, "evidence/historical-certificates.yaml"), &registry); err != nil {
		return err
	}
	if registry.AtlasID != atlasID || len(registry.Certificates) == 0 {
		return fmt.Errorf("bounded historical Certificate registryが不正です")
	}
	for _, certificate := range registry.Certificates {
		if certificate.Classification != "bounded-historical" || !certificate.SupersededForDefinitive {
			return fmt.Errorf("旧Certificateがbounded historicalとして分類されていません")
		}
		digest, err := fileDigest(filepath.Join(root, certificate.Path))
		if err != nil {
			return err
		}
		if digest != certificate.FileDigest {
			return fmt.Errorf("旧Certificate Digestが一致しません: %s", certificate.Path)
		}
	}
	return nil
}

func requirePath(root, path string) error {
	if path == "" || filepath.IsAbs(path) {
		return fmt.Errorf("安全なRepository相対Pathではありません: %s", path)
	}
	clean := filepath.Clean(path)
	if clean == ".." || len(clean) > 3 && clean[:3] == "../" {
		return fmt.Errorf("安全なRepository相対Pathではありません: %s", path)
	}
	if _, err := os.Stat(filepath.Join(root, clean)); err != nil {
		return fmt.Errorf("必須Pathがありません: %s", path)
	}
	return nil
}

func stringSet(values []string) map[string]bool {
	result := map[string]bool{}
	for _, value := range values {
		result[value] = true
	}
	return result
}
