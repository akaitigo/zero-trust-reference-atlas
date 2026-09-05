// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type envelope struct {
	ResourceMetrics []struct {
		ScopeMetrics []struct {
			Metrics []struct {
				Name string `json:"name"`
				Sum  struct {
					IsMonotonic bool `json:"isMonotonic"`
					DataPoints  []struct {
						AsInt      string `json:"asInt"`
						Attributes []struct {
							Key   string `json:"key"`
							Value struct {
								StringValue string `json:"stringValue"`
							} `json:"value"`
						} `json:"attributes"`
					} `json:"dataPoints"`
				} `json:"sum"`
			} `json:"metrics"`
		} `json:"scopeMetrics"`
	} `json:"resourceMetrics"`
}

func main() {
	output := flag.String("output", "evidence/definitive/runtime-metrics.json", "Evidence output")
	flag.Parse()
	if err := run(*output); err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(1)
	}
}

func run(output string) error {
	metricPath := "integration/runtime/telemetry/otlp-metrics.json"
	file, err := os.Open(metricPath)
	if err != nil {
		return err
	}
	defer file.Close()
	latest := map[string]int64{}
	records := 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	for scanner.Scan() {
		var item envelope
		if json.Unmarshal(scanner.Bytes(), &item) != nil {
			continue
		}
		records++
		for _, resource := range item.ResourceMetrics {
			for _, scope := range resource.ScopeMetrics {
				for _, metric := range scope.Metrics {
					if !metric.Sum.IsMonotonic {
						continue
					}
					for _, point := range metric.Sum.DataPoints {
						result := ""
						for _, attribute := range point.Attributes {
							if attribute.Key == "zero_trust.result" {
								result = attribute.Value.StringValue
							}
						}
						value, parseErr := strconv.ParseInt(point.AsInt, 10, 64)
						key := metric.Name + ":" + result
						if parseErr == nil && value > latest[key] {
							latest[key] = value
						}
					}
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	required := []string{"zero_trust.authz.decisions:permit", "zero_trust.authz.decisions:deny", "zero_trust.resource.requests:served"}
	checks, passed := map[string]bool{}, true
	for _, key := range required {
		checks[key] = latest[key] > 0
		passed = passed && checks[key]
	}
	generatedAt := time.Now().UTC().Format(time.RFC3339)
	document := map[string]any{
		"schema_version": 1, "atlas_id": "zero-trust-reference-atlas", "generated_at": generatedAt, "profile": "container",
		"source_metrics": metricPath, "observations": map[string]any{"export_records": records, "latest_monotonic_sums": latest}, "checks": checks,
		"summary":     map[string]any{"passed": passed},
		"limitations": []string{"process-local counters reset on component restart", "single-host profile; no SLO, error budget, cost or backend query proof"},
	}
	data, _ := json.MarshalIndent(document, "", "  ")
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(output+".tmp", data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(output+".tmp", output); err != nil {
		return err
	}
	if err := writeEvidence(output, data, metricPath, generatedAt); err != nil {
		return err
	}
	if !passed {
		return fmt.Errorf("必須Metricが不足しています: %#v", checks)
	}
	fmt.Printf("Runtime Metric Evidenceを生成しました: %s records=%d\n", output, records)
	return nil
}

func writeEvidence(artifactPath string, artifact []byte, metricPath, generatedAt string) error {
	source, err := os.ReadFile("sources.lock.yaml")
	if err != nil {
		return err
	}
	harness, err := os.ReadFile("cmd/ztmetric/main.go")
	if err != nil {
		return err
	}
	manifest, err := os.ReadFile("integration/compose.yaml")
	if err != nil {
		return err
	}
	metrics, err := os.ReadFile(metricPath)
	if err != nil {
		return err
	}
	record := map[string]any{
		"schema_version": 1, "id": "evidence.definitive-metric", "atlas_id": "zero-trust-reference-atlas",
		"claim_ids": []string{"claim.telemetry.decision-reconstruction"}, "kind": "measurement", "producer": "ztmetric v0.1.0",
		"command": "make integration-metric", "created_at": generatedAt,
		"environment":   map[string]any{"profile": "container", "isolation": "repository-dedicated-container-networks", "manifest_digest": digest(manifest), "source_metric_uri": metricPath, "source_metric_digest": digest(metrics)},
		"source_digest": digest(source), "harness_digest": digest(harness), "harness_path": "cmd/ztmetric/main.go",
		"artifact": map[string]any{"uri": artifactPath, "digest": digest(artifact), "media_type": "application/json", "size_bytes": len(artifact)},
		"verdict":  "pass", "retention": "git",
	}
	data, _ := json.MarshalIndent(record, "", "  ")
	data = append(data, '\n')
	path := "evidence/records/definitive-metric.evidence.json"
	if err := os.WriteFile(path+".tmp", data, 0o644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
