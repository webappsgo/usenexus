package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClusterAPIKeyManagementAndIdentity(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "operator-test-token"
	app.Config.Server.Cluster.PublicURL = "https://primary.example.test"
	key := strings.Repeat("k", 64)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/nodes/api-key", strings.NewReader(`{"key":"`+key+`"}`))
	request.Header.Set("Authorization", "Bearer operator-test-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("set cluster API key returned %d: %s", response.Code, response.Body.String())
	}
	digest := sha256.Sum256([]byte(key))
	stored, err := app.Store.ClusterStateString(request.Context(), "cluster.api_key_hash")
	if err != nil || stored != hex.EncodeToString(digest[:]) {
		t.Fatalf("stored cluster API key hash = %q, %v", stored, err)
	}
	if strings.Contains(response.Body.String(), key) {
		t.Fatal("cluster API key response exposed the submitted key")
	}

	identityRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil)
	identityRequest.Header.Set("Authorization", "Bearer "+key)
	identityResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(identityResponse, identityRequest)
	if identityResponse.Code != http.StatusOK {
		t.Fatalf("cluster identity returned %d: %s", identityResponse.Code, identityResponse.Body.String())
	}
	var identityEnvelope struct {
		Data struct {
			InstanceID string `json:"instance_id"`
			NodeID     string `json:"node_id"`
			ClusterID  string `json:"cluster_id"`
			Role       string `json:"role"`
			PrimaryURL string `json:"primary_url"`
			JoinURL    string `json:"join_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(identityResponse.Body.Bytes(), &identityEnvelope); err != nil {
		t.Fatal(err)
	}
	identity := identityEnvelope.Data
	if identity.InstanceID == "" || identity.NodeID == "" || identity.ClusterID == "" || identity.Role != "primary" || identity.PrimaryURL != "https://primary.example.test" || !strings.HasSuffix(identity.JoinURL, "/nodes/join") {
		t.Fatalf("cluster identity response is incomplete: %+v", identity)
	}
	if _, err := app.Store.ClusterNode(identityRequest.Context(), identity.NodeID); err != nil {
		t.Fatalf("primary node was not registered: %v", err)
	}

	if err := app.Store.DeleteClusterStateString(identityRequest.Context(), "cluster.api_key_hash"); err != nil {
		t.Fatal(err)
	}
	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, identityRequest)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("identity without cluster key returned %d", unauthorized.Code)
	}
}

func TestClusterAPIKeyFormat(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		valid bool
	}{
		{name: "minimum", value: strings.Repeat("!", 64), valid: true},
		{name: "maximum", value: strings.Repeat("~", 512), valid: true},
		{name: "too short", value: strings.Repeat("a", 63)},
		{name: "too long", value: strings.Repeat("a", 513)},
		{name: "space", value: strings.Repeat("a", 63) + " "},
	} {
		t.Run(test.name, func(t *testing.T) {
			if valid := validClusterAPIKey(test.value); valid != test.valid {
				t.Fatalf("validClusterAPIKey() = %t, want %t", valid, test.valid)
			}
		})
	}
}
