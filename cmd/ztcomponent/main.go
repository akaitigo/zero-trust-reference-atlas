// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	decisionCounter      atomic.Uint64
	authzPermitCounter   atomic.Uint64
	authzDenyCounter     atomic.Uint64
	resourceServeCounter atomic.Uint64
	runtimeInstanceID    = mustRandomHex(6)
	openFGAOnce          sync.Once
	openFGAStoreID       string
	openFGAModelID       string
	openFGAInitErr       error
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: ztcomponent authz|posture|resource")
	}
	var err error
	switch os.Args[1] {
	case "authz":
		err = runAuthz()
	case "posture":
		err = runPosture()
	case "resource":
		err = runResource()
	case "smtp":
		err = runSMTPSink()
	default:
		err = fmt.Errorf("unknown component mode: %s", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

type posture struct {
	DeviceID  string `json:"device_id"`
	Compliant bool   `json:"compliant"`
	Fresh     bool   `json:"fresh"`
	Version   string `json:"version"`
}

func runPosture() error {
	current := posture{DeviceID: "managed-001", Compliant: true, Fresh: true, Version: "posture-1"}
	var mu sync.RWMutex
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /posture/{device}", func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		value := current
		mu.RUnlock()
		if r.PathValue("device") != value.DeviceID {
			http.Error(w, `{"error":"unknown_device"}`, http.StatusNotFound)
			return
		}
		writeJSON(w, value)
	})
	mux.HandleFunc("POST /admin/{state}", func(w http.ResponseWriter, r *http.Request) {
		if !postureAdminAuthorized(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="posture-control-plane"`)
			http.Error(w, "control-plane authorization required", http.StatusUnauthorized)
			emit("posture", "admin_change_denied", map[string]any{"state": r.PathValue("state"), "reason": "invalid_admin_credential"})
			return
		}
		mu.Lock()
		switch r.PathValue("state") {
		case "fresh":
			current.Fresh, current.Compliant, current.Version = true, true, "posture-fresh"
		case "stale":
			current.Fresh, current.Version = false, "posture-stale"
		case "noncompliant":
			current.Compliant, current.Fresh, current.Version = false, true, "posture-noncompliant"
		default:
			mu.Unlock()
			http.Error(w, "unknown posture state", http.StatusBadRequest)
			return
		}
		value := current
		mu.Unlock()
		emit("posture", "posture_changed", map[string]any{"state": r.PathValue("state"), "version": value.Version})
		writeJSON(w, value)
	})
	return http.ListenAndServe(":8080", mux)
}

func postureAdminAuthorized(r *http.Request) bool {
	expected := os.Getenv("POSTURE_ADMIN_TOKEN")
	actual, err := bearer(r.Header.Get("Authorization"))
	if err != nil || expected == "" || len(actual) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) == 1
}

type introspection struct {
	Active   bool   `json:"active"`
	ClientID string `json:"client_id"`
	Subject  string `json:"sub"`
	Issuer   string `json:"iss"`
	Expiry   int64  `json:"exp"`
	ACR      string `json:"acr"`
}

type opaResponse struct {
	Result struct {
		Allow  bool   `json:"allow"`
		Reason string `json:"reason"`
	} `json:"result"`
}

type policyDecision struct {
	Allow  bool
	Reason string
}

type encryptedRecord struct {
	Key        []byte
	Nonce      []byte
	Ciphertext []byte
	Version    int
}

type dataVault struct {
	mu       sync.Mutex
	current  encryptedRecord
	previous *encryptedRecord
}

func newDataVault() (*dataVault, error) {
	record, err := encryptRecord([]byte(`{"record":"synthetic-restricted-value"}`), 1)
	if err != nil {
		return nil, err
	}
	return &dataVault{current: record}, nil
}

func encryptRecord(plaintext []byte, version int) (encryptedRecord, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return encryptedRecord{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return encryptedRecord{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return encryptedRecord{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return encryptedRecord{}, err
	}
	return encryptedRecord{Key: key, Nonce: nonce, Ciphertext: gcm.Seal(nil, nonce, plaintext, nil), Version: version}, nil
}

func decryptRecord(record encryptedRecord) ([]byte, error) {
	block, err := aes.NewCipher(record.Key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, record.Nonce, record.Ciphertext, nil)
}

func (vault *dataVault) read() ([]byte, int, string, error) {
	vault.mu.Lock()
	defer vault.mu.Unlock()
	plaintext, err := decryptRecord(vault.current)
	if err != nil {
		return nil, 0, "", err
	}
	ciphertextDigest := sha256.Sum256(vault.current.Ciphertext)
	return plaintext, vault.current.Version, hex.EncodeToString(ciphertextDigest[:]), nil
}

func (vault *dataVault) rotate() (int, int, error) {
	vault.mu.Lock()
	defer vault.mu.Unlock()
	plaintext, err := decryptRecord(vault.current)
	if err != nil {
		return 0, 0, err
	}
	previous := vault.current
	next, err := encryptRecord(plaintext, previous.Version+1)
	if err != nil {
		return 0, 0, err
	}
	vault.previous = &previous
	vault.current = next
	return previous.Version, next.Version, nil
}

func (vault *dataVault) restore() (int, error) {
	vault.mu.Lock()
	defer vault.mu.Unlock()
	if vault.previous == nil {
		return 0, errors.New("restore pointがありません")
	}
	vault.current = *vault.previous
	vault.previous = nil
	return vault.current.Version, nil
}

func runAuthz() error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/check/", authorize)
	mux.HandleFunc("/check", authorize)
	return http.ListenAndServe(":8080", mux)
}

func authorize(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	traceID, authzSpanID := traceIdentifiers()
	decisionID := fmt.Sprintf("runtime-decision-%s-%06d", runtimeInstanceID, decisionCounter.Add(1))
	path := strings.TrimPrefix(r.URL.Path, "/check")
	if path == "" {
		path = r.Header.Get("x-envoy-original-path")
	}
	if path == "" {
		path = "/"
	}
	token, err := bearer(r.Header.Get("Authorization"))
	if err != nil {
		deny(w, decisionID, "missing_or_invalid_bearer", err, traceID, authzSpanID, started)
		return
	}
	identity, err := introspect(token)
	if err != nil || !identity.Active {
		deny(w, decisionID, "inactive_or_unverifiable_token", err, traceID, authzSpanID, started)
		return
	}
	device, err := fetchPosture(r.Header.Get("x-device-id"))
	if err != nil {
		deny(w, decisionID, "posture_unavailable", err, traceID, authzSpanID, started)
		return
	}
	decision, err := evaluate(identity, device, r.Method, path, r.Header.Get("x-data-classification"), r.Header.Get("x-data-purpose"), r.Header.Get("x-egress-approved"))
	if err != nil {
		deny(w, decisionID, "policy_unavailable", err, traceID, authzSpanID, started)
		return
	}
	if !decision.Allow {
		deny(w, decisionID, decision.Reason, nil, traceID, authzSpanID, started)
		return
	}
	w.Header().Set("x-zt-subject", first(identity.Subject, identity.ClientID))
	w.Header().Set("x-zt-client-id", identity.ClientID)
	w.Header().Set("x-zt-decision-id", decisionID)
	w.Header().Set("x-zt-reason", decision.Reason)
	w.Header().Set("x-zt-trace-id", traceID)
	w.Header().Set("x-zt-authz-span-id", authzSpanID)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusOK)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	emit("authz", "decision", map[string]any{"decision_id": decisionID, "result": "permit", "reason": decision.Reason, "client_id": identity.ClientID, "device": device.DeviceID, "path": path})
	emitMetric("authz", "zero_trust.authz.decisions", "permit", decisionID, authzPermitCounter.Add(1))
	emitSpan("authz", "zero-trust.authz.permit", traceID, authzSpanID, "", decisionID, "permit", started)
}

func bearer(header string) (string, error) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", errors.New("Bearer tokenがありません")
	}
	return parts[1], nil
}

func introspect(token string) (introspection, error) {
	issuer := requiredEnv("KEYCLOAK_ISSUER")
	body := "token=" + urlEncode(token) + "&token_type_hint=access_token"
	req, err := http.NewRequest(http.MethodPost, issuer+"/protocol/openid-connect/token/introspect", strings.NewReader(body))
	if err != nil {
		return introspection{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(requiredEnv("KEYCLOAK_INTROSPECTION_CLIENT_ID"), requiredEnv("KEYCLOAK_INTROSPECTION_CLIENT_SECRET"))
	response, err := client().Do(req)
	if err != nil {
		return introspection{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return introspection{}, fmt.Errorf("introspection status=%d", response.StatusCode)
	}
	var result introspection
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil {
		return introspection{}, err
	}
	if result.Issuer != "" && result.Issuer != issuer {
		return introspection{}, fmt.Errorf("issuer mismatch")
	}
	return result, nil
}

func fetchPosture(deviceID string) (posture, error) {
	if deviceID == "" {
		return posture{}, errors.New("device idがありません")
	}
	response, err := client().Get(requiredEnv("POSTURE_URL") + "/posture/" + deviceID)
	if err != nil {
		return posture{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return posture{}, fmt.Errorf("posture status=%d", response.StatusCode)
	}
	var result posture
	return result, json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result)
}

func evaluate(identity introspection, device posture, method, path, classification, purpose, egressApproved string) (policyDecision, error) {
	if os.Getenv("POLICY_BACKEND") == "openfga" {
		return evaluateOpenFGA(identity, device, method, path, classification, purpose, egressApproved)
	}
	payload := map[string]any{"input": map[string]any{
		"token":   map[string]any{"active": identity.Active, "client_id": identity.ClientID, "subject": identity.Subject, "acr": identity.ACR},
		"device":  device,
		"request": map[string]any{"method": method, "path": path, "classification": classification, "purpose": purpose, "egress_approved": egressApproved},
	}}
	data, _ := json.Marshal(payload)
	response, err := client().Post(requiredEnv("OPA_URL"), "application/json", bytes.NewReader(data))
	if err != nil {
		return policyDecision{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return policyDecision{}, fmt.Errorf("opa status=%d", response.StatusCode)
	}
	var result opaResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil {
		return struct {
			Allow  bool
			Reason string
		}{}, err
	}
	return policyDecision{Allow: result.Result.Allow, Reason: result.Result.Reason}, nil
}

func evaluateOpenFGA(identity introspection, device posture, method, path, classification, purpose, egressApproved string) (policyDecision, error) {
	if !identity.Active || (identity.ClientID != "zt-client" && identity.ClientID != "zt-browser") {
		return policyDecision{Reason: "identity_default_deny"}, nil
	}
	if !device.Compliant || !device.Fresh {
		return policyDecision{Reason: "posture_default_deny"}, nil
	}
	if classification != "" && classification != "restricted" {
		return policyDecision{Reason: "classification_default_deny"}, nil
	}
	if purpose == "export" && egressApproved != "true" {
		return policyDecision{Reason: "egress_obligation_unsatisfied"}, nil
	}
	dataAdmin := method == http.MethodPost && identity.ClientID == "zt-client" && (path == "/admin/key/rotate" || path == "/admin/key/restore")
	continuousStream := method == http.MethodPost && path == "/protected/stream"
	if !dataAdmin && !continuousStream && (method != http.MethodGet || (path != "/protected" && path != "/phishing-resistant")) {
		return policyDecision{Reason: "request_default_deny"}, nil
	}
	if path == "/phishing-resistant" && identity.ACR != "urn:zero-trust:acr:phishing-resistant" {
		return policyDecision{Reason: "phishing_resistant_authentication_required"}, nil
	}
	openFGAOnce.Do(initializeOpenFGA)
	if openFGAInitErr != nil {
		return policyDecision{}, openFGAInitErr
	}
	body := map[string]any{
		"tuple_key":              map[string]any{"user": "user:" + identity.ClientID, "relation": "viewer", "object": "document:protected"},
		"authorization_model_id": openFGAModelID,
	}
	var result struct {
		Allowed bool `json:"allowed"`
	}
	if err := postJSON(requiredEnv("OPENFGA_URL")+"/stores/"+openFGAStoreID+"/check", body, &result); err != nil {
		return policyDecision{}, err
	}
	if !result.Allowed {
		return policyDecision{Reason: "relationship_default_deny"}, nil
	}
	return policyDecision{Allow: true, Reason: "relationship_satisfied"}, nil
}

func initializeOpenFGA() {
	var store struct {
		ID string `json:"id"`
	}
	endpoint := requiredEnv("OPENFGA_URL")
	if err := postJSON(endpoint+"/stores", map[string]any{"name": "zero-trust-authz-" + runtimeInstanceID}, &store); err != nil {
		openFGAInitErr = err
		return
	}
	model := map[string]any{"schema_version": "1.1", "type_definitions": []any{
		map[string]any{"type": "user"},
		map[string]any{"type": "document", "relations": map[string]any{"viewer": map[string]any{"this": map[string]any{}}}, "metadata": map[string]any{"relations": map[string]any{"viewer": map[string]any{"directly_related_user_types": []any{map[string]any{"type": "user"}}}}}},
	}}
	var created struct {
		AuthorizationModelID string `json:"authorization_model_id"`
	}
	if err := postJSON(endpoint+"/stores/"+store.ID+"/authorization-models", model, &created); err != nil {
		openFGAInitErr = err
		return
	}
	write := map[string]any{
		"writes": map[string]any{"tuple_keys": []any{
			map[string]any{"user": "user:zt-client", "relation": "viewer", "object": "document:protected"},
			map[string]any{"user": "user:zt-browser", "relation": "viewer", "object": "document:protected"},
		}},
		"authorization_model_id": created.AuthorizationModelID,
	}
	if err := postJSON(endpoint+"/stores/"+store.ID+"/write", write, nil); err != nil {
		openFGAInitErr = err
		return
	}
	openFGAStoreID, openFGAModelID = store.ID, created.AuthorizationModelID
}

func postJSON(endpoint string, requestBody, responseBody any) error {
	data, err := json.Marshal(requestBody)
	if err != nil {
		return err
	}
	response, err := client().Post(endpoint, "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("policy API status=%d", response.StatusCode)
	}
	if responseBody != nil && len(body) > 0 {
		return json.Unmarshal(body, responseBody)
	}
	return nil
}

func deny(w http.ResponseWriter, decisionID, reason string, cause error, traceID, spanID string, started time.Time) {
	w.Header().Set("x-zt-decision-id", decisionID)
	w.Header().Set("x-zt-reason", reason)
	w.Header().Set("x-zt-trace-id", traceID)
	w.Header().Set("x-zt-authz-span-id", spanID)
	http.Error(w, reason, http.StatusForbidden)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	fields := map[string]any{"decision_id": decisionID, "result": "deny", "reason": reason}
	if cause != nil {
		fields["error_class"] = fmt.Sprintf("%T", cause)
	}
	emit("authz", "decision", fields)
	emitMetric("authz", "zero_trust.authz.decisions", "deny", decisionID, authzDenyCounter.Add(1))
	emitSpan("authz", "zero-trust.authz.deny", traceID, spanID, "", decisionID, "deny", started)
}

func runResource() error {
	certificate, err := tls.LoadX509KeyPair(requiredEnv("TLS_CERT"), requiredEnv("TLS_KEY"))
	if err != nil {
		return err
	}
	caData, err := os.ReadFile(requiredEnv("TLS_CA"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caData) {
		return errors.New("CA certificateを読み込めません")
	}
	requiredID := requiredEnv("REQUIRED_CLIENT_SPIFFE_ID")
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("client certificateがありません")
			}
			for _, uri := range state.PeerCertificates[0].URIs {
				if uri.String() == requiredID {
					return nil
				}
			}
			return fmt.Errorf("required SPIFFE IDがありません")
		},
	}
	vault, err := newDataVault()
	if err != nil {
		return err
	}
	verifiedContext := func(w http.ResponseWriter, r *http.Request) (string, string, string, string, bool) {
		decisionID := r.Header.Get("x-zt-decision-id")
		decisionReason := r.Header.Get("x-zt-reason")
		traceID := r.Header.Get("x-zt-trace-id")
		parentSpanID := r.Header.Get("x-zt-authz-span-id")
		if decisionID == "" || decisionReason == "" || r.Header.Get("x-zt-subject") == "" || len(traceID) != 32 || len(parentSpanID) != 16 {
			http.Error(w, "verified context missing", http.StatusForbidden)
			return "", "", "", "", false
		}
		return decisionID, decisionReason, traceID, parentSpanID, true
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /protected/stream", continuousStreamHandler(productionContinuousStreamDependencies(), continuousReevaluationInterval))
	mux.HandleFunc("GET /protected", func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		decisionID, decisionReason, traceID, parentSpanID, ok := verifiedContext(w, r)
		if !ok {
			return
		}
		plaintext, keyVersion, ciphertextDigest, err := vault.read()
		if err != nil {
			http.Error(w, "encrypted record unavailable", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"resource": "synthetic-record", "value": string(plaintext), "classification": "restricted", "key_version": keyVersion, "ciphertext_digest": ciphertextDigest, "key_material_exposed": false, "decision_id": decisionID, "decision_reason": decisionReason, "subject": r.Header.Get("x-zt-subject")})
		emit("resource", "access", map[string]any{"decision_id": decisionID, "result": "served"})
		emitMetric("resource", "zero_trust.resource.requests", "served", decisionID, resourceServeCounter.Add(1))
		_, resourceSpanID := traceIdentifiers()
		emitSpan("resource", "zero-trust.resource.served", traceID, resourceSpanID, parentSpanID, decisionID, "served", started)
	})
	mux.HandleFunc("POST /admin/key/rotate", func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		decisionID, decisionReason, traceID, parentSpanID, ok := verifiedContext(w, r)
		if !ok {
			return
		}
		if r.Header.Get("x-zt-client-id") != "zt-client" {
			http.Error(w, "service identity required", http.StatusForbidden)
			return
		}
		previous, current, err := vault.rotate()
		if err != nil {
			http.Error(w, "key rotation failed", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"resource": "synthetic-record", "operation": "key-rotate", "previous_version": previous, "key_version": current, "previous_key_active": false, "key_material_exposed": false, "decision_id": decisionID, "decision_reason": decisionReason, "subject": r.Header.Get("x-zt-subject")})
		emit("resource", "key_rotated", map[string]any{"decision_id": decisionID, "previous_version": previous, "key_version": current})
		emitMetric("resource", "zero_trust.resource.key_operations", "rotated", decisionID, resourceServeCounter.Add(1))
		_, resourceSpanID := traceIdentifiers()
		emitSpan("resource", "zero-trust.resource.key-rotated", traceID, resourceSpanID, parentSpanID, decisionID, "rotated", started)
	})
	mux.HandleFunc("POST /admin/key/restore", func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		decisionID, decisionReason, traceID, parentSpanID, ok := verifiedContext(w, r)
		if !ok {
			return
		}
		if r.Header.Get("x-zt-client-id") != "zt-client" {
			http.Error(w, "service identity required", http.StatusForbidden)
			return
		}
		current, err := vault.restore()
		if err != nil {
			http.Error(w, "key restore failed", http.StatusConflict)
			return
		}
		writeJSON(w, map[string]any{"resource": "synthetic-record", "operation": "key-restore", "key_version": current, "key_material_exposed": false, "decision_id": decisionID, "decision_reason": decisionReason, "subject": r.Header.Get("x-zt-subject")})
		emit("resource", "key_restored", map[string]any{"decision_id": decisionID, "key_version": current})
		emitMetric("resource", "zero_trust.resource.key_operations", "restored", decisionID, resourceServeCounter.Add(1))
		_, resourceSpanID := traceIdentifiers()
		emitSpan("resource", "zero-trust.resource.key-restored", traceID, resourceSpanID, parentSpanID, decisionID, "restored", started)
	})
	server := &http.Server{Addr: ":8443", Handler: mux, TLSConfig: tlsConfig, ReadHeaderTimeout: 3 * time.Second}
	return server.ListenAndServeTLS("", "")
}

func emit(component, event string, fields map[string]any) {
	fields["component"], fields["event"] = component, event
	data, _ := json.Marshal(fields)
	log.Print(string(data))
	endpoint := os.Getenv("OTEL_HTTP_ENDPOINT")
	if endpoint == "" {
		return
	}
	now := fmt.Sprintf("%d", time.Now().UnixNano())
	payload := map[string]any{"resourceLogs": []any{map[string]any{
		"resource": map[string]any{"attributes": []any{attribute("service.name", component)}},
		"scopeLogs": []any{map[string]any{"scope": map[string]any{"name": "zero-trust-definitive-lab"}, "logRecords": []any{map[string]any{
			"timeUnixNano": now, "severityText": "INFO", "body": map[string]any{"stringValue": string(data)},
		}}}},
	}}}
	encoded, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(encoded))
	req.Header.Set("Content-Type", "application/json")
	setTelemetryAuthorization(req)
	response, err := client().Do(req)
	if err == nil {
		response.Body.Close()
	}
}

func setTelemetryAuthorization(req *http.Request) {
	username := os.Getenv("OTEL_BASIC_AUTH_USER")
	password := os.Getenv("OTEL_BASIC_AUTH_PASSWORD")
	if username != "" && password != "" {
		req.SetBasicAuth(username, password)
	}
}

func attribute(key, value string) map[string]any {
	return map[string]any{"key": key, "value": map[string]any{"stringValue": value}}
}

func traceIdentifiers() (string, string) {
	traceID, spanID := make([]byte, 16), make([]byte, 8)
	if _, err := rand.Read(traceID); err != nil {
		panic(err)
	}
	if _, err := rand.Read(spanID); err != nil {
		panic(err)
	}
	return hex.EncodeToString(traceID), hex.EncodeToString(spanID)
}

func mustRandomHex(size int) string {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		panic(err)
	}
	return hex.EncodeToString(value)
}

func emitSpan(component, name, traceID, spanID, parentSpanID, decisionID, result string, started time.Time) {
	endpoint := os.Getenv("OTEL_HTTP_ENDPOINT")
	if endpoint == "" {
		return
	}
	span := map[string]any{
		"traceId": traceID, "spanId": spanID, "name": name, "kind": 1,
		"startTimeUnixNano": fmt.Sprintf("%d", started.UnixNano()), "endTimeUnixNano": fmt.Sprintf("%d", time.Now().UnixNano()),
		"attributes": []any{attribute("zero_trust.decision_id", decisionID), attribute("zero_trust.result", result)},
		"status":     map[string]any{"code": 1},
	}
	if parentSpanID != "" {
		span["parentSpanId"] = parentSpanID
	}
	payload := map[string]any{"resourceSpans": []any{map[string]any{
		"resource":   map[string]any{"attributes": []any{attribute("service.name", component)}},
		"scopeSpans": []any{map[string]any{"scope": map[string]any{"name": "zero-trust-definitive-lab"}, "spans": []any{span}}},
	}}}
	encoded, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, strings.TrimSuffix(endpoint, "/v1/logs")+"/v1/traces", bytes.NewReader(encoded))
	req.Header.Set("Content-Type", "application/json")
	setTelemetryAuthorization(req)
	response, err := client().Do(req)
	if err == nil {
		response.Body.Close()
	}
}

func emitMetric(component, name, result, decisionID string, count uint64) {
	endpoint := os.Getenv("OTEL_HTTP_ENDPOINT")
	if endpoint == "" {
		return
	}
	now := fmt.Sprintf("%d", time.Now().UnixNano())
	payload := map[string]any{"resourceMetrics": []any{map[string]any{
		"resource": map[string]any{"attributes": []any{attribute("service.name", component)}},
		"scopeMetrics": []any{map[string]any{"scope": map[string]any{"name": "zero-trust-definitive-lab"}, "metrics": []any{map[string]any{
			"name": name, "unit": "1", "sum": map[string]any{"aggregationTemporality": 2, "isMonotonic": true, "dataPoints": []any{map[string]any{
				"timeUnixNano": now, "asInt": fmt.Sprintf("%d", count), "attributes": []any{attribute("zero_trust.result", result), attribute("zero_trust.decision_id", decisionID)},
			}}},
		}}}},
	}}}
	encoded, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, strings.TrimSuffix(endpoint, "/v1/logs")+"/v1/metrics", bytes.NewReader(encoded))
	req.Header.Set("Content-Type", "application/json")
	setTelemetryAuthorization(req)
	response, err := client().Do(req)
	if err == nil {
		response.Body.Close()
	}
}

type smtpMessage struct {
	Sequence   int      `json:"sequence"`
	Recipients []string `json:"recipients"`
	Digest     string   `json:"digest"`
	Bytes      int      `json:"bytes"`
}

func runSMTPSink() error {
	listener, err := net.Listen("tcp", ":1025")
	if err != nil {
		return err
	}
	var mu sync.RWMutex
	messages := make([]smtpMessage, 0)
	go func() {
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go captureSMTP(connection, &mu, &messages)
		}
	}()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /messages", func(w http.ResponseWriter, _ *http.Request) {
		mu.RLock()
		result := append([]smtpMessage(nil), messages...)
		mu.RUnlock()
		writeJSON(w, map[string]any{"messages": result, "count": len(result)})
	})
	return http.ListenAndServe(":8080", mux)
}

func captureSMTP(connection net.Conn, mu *sync.RWMutex, messages *[]smtpMessage) {
	defer connection.Close()
	reader := bufio.NewReader(connection)
	writer := bufio.NewWriter(connection)
	writeSMTP := func(value string) bool {
		if _, err := writer.WriteString(value + "\r\n"); err != nil {
			return false
		}
		return writer.Flush() == nil
	}
	if !writeSMTP("220 zero-trust-notification ESMTP") {
		return
	}
	recipients := []string{}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.TrimSpace(line)
		upper := strings.ToUpper(command)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			if _, err := writer.WriteString("250-zero-trust-notification\r\n250 8BITMIME\r\n"); err != nil || writer.Flush() != nil {
				return
			}
		case strings.HasPrefix(upper, "MAIL FROM:"):
			recipients = recipients[:0]
			if !writeSMTP("250 2.1.0 sender accepted") {
				return
			}
		case strings.HasPrefix(upper, "RCPT TO:"):
			recipients = append(recipients, strings.Trim(strings.TrimSpace(command[len("RCPT TO:"):]), "<>"))
			if !writeSMTP("250 2.1.5 recipient accepted") {
				return
			}
		case upper == "DATA":
			if !writeSMTP("354 end data with <CR><LF>.<CR><LF>") {
				return
			}
			var data bytes.Buffer
			for {
				dataLine, readErr := reader.ReadString('\n')
				if readErr != nil {
					return
				}
				if strings.TrimRight(dataLine, "\r\n") == "." {
					break
				}
				data.WriteString(dataLine)
			}
			sum := sha256.Sum256(data.Bytes())
			mu.Lock()
			*messages = append(*messages, smtpMessage{Sequence: len(*messages) + 1, Recipients: append([]string(nil), recipients...), Digest: "sha256:" + hex.EncodeToString(sum[:]), Bytes: data.Len()})
			mu.Unlock()
			if !writeSMTP("250 2.0.0 message accepted") {
				return
			}
		case upper == "RSET":
			recipients = recipients[:0]
			if !writeSMTP("250 2.0.0 reset") {
				return
			}
		case upper == "QUIT":
			writeSMTP("221 2.0.0 bye")
			return
		default:
			if !writeSMTP("250 2.0.0 ok") {
				return
			}
		}
	}
}

func requiredEnv(name string) string {
	value := os.Getenv(name)
	if value == "" {
		panic("required environment variable is empty: " + name)
	}
	return value
}

func client() *http.Client { return &http.Client{Timeout: 2 * time.Second} }

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func first(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return "unknown"
}

func urlEncode(value string) string {
	return url.QueryEscape(value)
}
