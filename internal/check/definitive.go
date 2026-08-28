// SPDX-License-Identifier: Apache-2.0

package check

import (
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
			verifiedLabs++
			if err := requirePath(root, scenario.Artifact); err != nil {
				return DefinitiveResult{}, fmt.Errorf("verified Scenario %s: %w", scenario.ID, err)
			}
		}
	}
	for _, id := range requiredScenarioIDs {
		if _, ok := scenarios[id]; !ok {
			return DefinitiveResult{}, fmt.Errorf("必須Integration Scenarioがありません: %s", id)
		}
	}
	requiredAssurances := []string{"product_comparison", "performance", "availability", "operations_exercise", "privacy_review", "control_plane_review", "skill_eval", "cloud_integration"}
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

	result := DefinitiveResult{Items: len(inventory.Items), OpenRequired: openRequired, Verified: verified, Environments: len(integration.ReferenceEnvironments), VerifiedLabs: verifiedLabs, RequiredLabs: len(requiredScenarioIDs)}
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
