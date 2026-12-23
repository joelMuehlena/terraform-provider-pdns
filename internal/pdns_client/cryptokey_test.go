package pdns_client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/hashicorp/terraform-plugin-log/tflogtest"
)

// testPrivateKey stands in for a private key; no test output may contain it.
const testPrivateKey = "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LTEyMzQ=\n"

const cryptoKeyJSON = `{"active":true,"algorithm":"ECDSAP256SHA256","bits":256,` +
	`"dnskey":"257 3 13 cHVibGlj","ds":["1 13 2 ab","1 13 4 cd"],"flags":257,"id":7,` +
	`"keytype":"csk","privatekey":"Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LTEyMzQ=\n",` +
	`"published":true,"type":"Cryptokey"}`

// newRoutedTestClient starts a server that records every request and answers
// by the escaped path (without the query): routes maps it to a status and a
// body; other paths get 404.
func newRoutedTestClient(t *testing.T, routes map[string]struct {
	status int
	body   string
}) (*PDNSClient, *[]recordedRequest) {
	t.Helper()

	var requests []recordedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		requests = append(requests, recordedRequest{Method: r.Method, Path: r.URL.RequestURI(), Body: string(data)})
		route, ok := routes[r.URL.EscapedPath()]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"Not Found"}`)
			return
		}
		w.WriteHeader(route.status)
		_, _ = io.WriteString(w, route.body)
	}))
	t.Cleanup(srv.Close)
	return NewPDNSClient(srv.Client(), srv.URL, "localhost", testAPIKey), &requests
}

func assertNoPrivateKey(t *testing.T, key CryptoKey) {
	t.Helper()
	for _, s := range []string{fmt.Sprintf("%+v", key), fmt.Sprintf("%#v", key)} {
		if strings.Contains(s, "PrivateKey: ") || strings.Contains(s, "c2VjcmV0") {
			t.Errorf("private key retained: %s", s)
		}
	}
	data, _ := json.Marshal(key)
	if strings.Contains(string(data), "privatekey") || strings.Contains(string(data), "c2VjcmV0") {
		t.Errorf("private key retained: %s", data)
	}
}

func TestCryptoKeyHasNoPrivateKeyField(t *testing.T) {
	t.Parallel()
	typ := reflect.TypeFor[CryptoKey]()
	for f := range typ.Fields() {
		if strings.Contains(strings.ToLower(f.Name), "private") || strings.Contains(f.Tag.Get("json"), "privatekey") || strings.Contains(f.Tag.Get("json"), "content") {
			t.Errorf("CryptoKey must not hold the private key, field %s %q", f.Name, f.Tag)
		}
	}
}

func TestCreateCryptoKeyGenerate(t *testing.T) {
	t.Parallel()
	client, requests := newTestClient(t, http.StatusCreated, cryptoKeyJSON)

	key, err := client.CreateCryptoKey(context.Background(), "example.com.", CryptoKeyCreate{KeyType: "ksk", Published: true, Algorithm: "ecdsa256"})
	if err != nil {
		t.Fatal(err)
	}

	req := onlyRequest(t, requests)
	if req.Method != http.MethodPost || req.Path != "/api/v1/servers/localhost/zones/example.com./cryptokeys" {
		t.Errorf("request = %s %s", req.Method, req.Path)
	}
	// active and published are always sent, also when false.
	assertJSON(t, req.Body, `{"keytype":"ksk","active":false,"published":true,"algorithm":"ecdsa256"}`)

	want := CryptoKey{
		ID: 7, KeyType: "csk", Active: true, Published: true, Flags: 257, DNSKey: "257 3 13 cHVibGlj",
		Algorithm: "ECDSAP256SHA256", Bits: 256, DS: []string{"1 13 2 ab", "1 13 4 cd"},
	}
	if !reflect.DeepEqual(key, want) {
		t.Errorf("key = %+v, want %+v", key, want)
	}
	assertNoPrivateKey(t, key)
}

func TestCreateCryptoKeyImportSendsPrivateKey(t *testing.T) {
	t.Parallel()
	client, requests := newTestClient(t, http.StatusCreated, cryptoKeyJSON)

	key, err := client.CreateCryptoKey(context.Background(), "example.com.", CryptoKeyCreate{KeyType: "zsk", Active: true, Published: true, PrivateKey: testPrivateKey})
	if err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]any{"keytype": "zsk", "active": true, "published": true, "privatekey": testPrivateKey})
	assertJSON(t, onlyRequest(t, requests).Body, string(body))
	assertNoPrivateKey(t, key)
}

func TestCreateCryptoKeyRSASendsBits(t *testing.T) {
	t.Parallel()
	client, requests := newTestClient(t, http.StatusCreated, `{"id":1}`)

	if _, err := client.CreateCryptoKey(context.Background(), "example.com.", CryptoKeyCreate{KeyType: "zsk", Algorithm: "rsasha256", Bits: 2048}); err != nil {
		t.Fatal(err)
	}
	assertJSON(t, onlyRequest(t, requests).Body, `{"keytype":"zsk","active":false,"published":false,"algorithm":"rsasha256","bits":2048}`)
}

func TestCreateCryptoKeyErrors(t *testing.T) {
	t.Parallel()

	t.Run("zone not found", func(t *testing.T) {
		t.Parallel()
		client, _ := newTestClient(t, http.StatusNotFound, "")
		_, err := client.CreateCryptoKey(context.Background(), "gone.", CryptoKeyCreate{KeyType: "csk"})
		var e *PDNSZoneNotFoundError
		if !errors.As(err, &e) || e.ZoneID != "gone." {
			t.Fatalf("expected PDNSZoneNotFoundError, got %v", err)
		}
	})

	t.Run("validation error carries the body but not the key", func(t *testing.T) {
		t.Parallel()
		client, _ := newTestClient(t, http.StatusUnprocessableEntity, `{"error":"Key could not be parsed. Make sure your key format is correct."}`)
		_, err := client.CreateCryptoKey(context.Background(), "example.com.", CryptoKeyCreate{KeyType: "csk", PrivateKey: testPrivateKey})
		if err == nil || !strings.Contains(err.Error(), "422") || !strings.Contains(err.Error(), "could not be parsed") {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(fmt.Sprintf("%+v", err), "c2VjcmV0") {
			t.Errorf("error contains the private key: %v", err)
		}
	})

	t.Run("PowerDNS message about the privatekey field is kept", func(t *testing.T) {
		t.Parallel()
		msg := "Either you submit just the 'privatekey' field or you leave 'privatekey' empty and submit the other fields."
		client, _ := newTestClient(t, http.StatusUnprocessableEntity, `{"error":"`+msg+`"}`)
		_, err := client.CreateCryptoKey(context.Background(), "example.com.", CryptoKeyCreate{KeyType: "csk", Algorithm: "ecdsa256", PrivateKey: testPrivateKey})
		if err == nil || !strings.Contains(err.Error(), msg) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("unexpected response with a private key is withheld", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{http.StatusOK, http.StatusBadGateway} {
			client, _ := newTestClient(t, status, cryptoKeyJSON)
			_, err := client.CreateCryptoKey(context.Background(), "example.com.", CryptoKeyCreate{KeyType: "csk"})
			if err == nil || strings.Contains(err.Error(), "c2VjcmV0") || !strings.Contains(err.Error(), "withheld") || !strings.Contains(err.Error(), fmt.Sprint(status)) {
				t.Errorf("status %d: unexpected error: %v", status, err)
			}
		}
	})

	t.Run("unauthorized", func(t *testing.T) {
		t.Parallel()
		client, _ := newTestClient(t, http.StatusUnauthorized, "")
		_, err := client.CreateCryptoKey(context.Background(), "example.com.", CryptoKeyCreate{KeyType: "csk"})
		if _, ok := errors.AsType[*PDNSUnauthorizedError](err); !ok {
			t.Fatalf("expected PDNSUnauthorizedError, got %v", err)
		}
	})

	t.Run("undecodable response", func(t *testing.T) {
		t.Parallel()
		client, _ := newTestClient(t, http.StatusCreated, `not json`)
		if _, err := client.CreateCryptoKey(context.Background(), "example.com.", CryptoKeyCreate{KeyType: "csk"}); err == nil {
			t.Fatal("expected an error")
		}
	})
}

func TestGetCryptoKey(t *testing.T) {
	t.Parallel()
	client, requests := newTestClient(t, http.StatusOK, cryptoKeyJSON)

	key, err := client.GetCryptoKey(context.Background(), "example.com.", 7)
	if err != nil {
		t.Fatal(err)
	}

	req := onlyRequest(t, requests)
	if req.Method != http.MethodGet || req.Path != "/api/v1/servers/localhost/zones/example.com./cryptokeys/7" {
		t.Errorf("request = %s %s", req.Method, req.Path)
	}
	if key.ID != 7 || key.DNSKey != "257 3 13 cHVibGlj" {
		t.Errorf("unexpected key: %+v", key)
	}
	assertNoPrivateKey(t, key)
}

func TestListCryptoKeys(t *testing.T) {
	t.Parallel()
	client, requests := newTestClient(t, http.StatusOK, `[`+cryptoKeyJSON+`,{"id":8,"keytype":"csk","flags":256,"active":false,"published":true}]`)

	keys, err := client.ListCryptoKeys(context.Background(), "example.com.")
	if err != nil {
		t.Fatal(err)
	}

	req := onlyRequest(t, requests)
	if req.Method != http.MethodGet || req.Path != "/api/v1/servers/localhost/zones/example.com./cryptokeys" {
		t.Errorf("request = %s %s", req.Method, req.Path)
	}
	if len(keys) != 2 || keys[0].ID != 7 || keys[1].ID != 8 || keys[1].Flags != 256 || keys[1].DS != nil {
		t.Errorf("unexpected keys: %+v", keys)
	}
	for _, k := range keys {
		assertNoPrivateKey(t, k)
	}
}

func TestListCryptoKeysZoneNotFound(t *testing.T) {
	t.Parallel()
	client, _ := newTestClient(t, http.StatusNotFound, "")

	_, err := client.ListCryptoKeys(context.Background(), "gone.")
	var e *PDNSZoneNotFoundError
	if !errors.As(err, &e) || e.ZoneID != "gone." {
		t.Fatalf("expected PDNSZoneNotFoundError, got %v", err)
	}
}

func TestUpdateCryptoKeyAlwaysSendsBothFlags(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		active, published bool
		want              string
	}{
		{false, false, `{"active":false,"published":false}`},
		{true, false, `{"active":true,"published":false}`},
		{false, true, `{"active":false,"published":true}`},
		{true, true, `{"active":true,"published":true}`},
	} {
		client, requests := newTestClient(t, http.StatusNoContent, "")
		if err := client.UpdateCryptoKey(context.Background(), "example.com.", 7, tt.active, tt.published); err != nil {
			t.Fatal(err)
		}
		req := onlyRequest(t, requests)
		if req.Method != http.MethodPut || req.Path != "/api/v1/servers/localhost/zones/example.com./cryptokeys/7" {
			t.Errorf("request = %s %s", req.Method, req.Path)
		}
		assertJSON(t, req.Body, tt.want)
	}
}

func TestUpdateCryptoKeyBackendError(t *testing.T) {
	t.Parallel()
	client, _ := newTestClient(t, http.StatusUnprocessableEntity, `{"error":"Could not activate Key: 7 in Zone: example.com."}`)

	err := client.UpdateCryptoKey(context.Background(), "example.com.", 7, true, true)
	if err == nil || !strings.Contains(err.Error(), "Could not activate") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestDeleteCryptoKey(t *testing.T) {
	t.Parallel()
	client, requests := newTestClient(t, http.StatusNoContent, "")

	if err := client.DeleteCryptoKey(context.Background(), "example.com.", 7); err != nil {
		t.Fatal(err)
	}
	req := onlyRequest(t, requests)
	if req.Method != http.MethodDelete || req.Path != "/api/v1/servers/localhost/zones/example.com./cryptokeys/7" {
		t.Errorf("request = %s %s", req.Method, req.Path)
	}
}

// PowerDNS answers a single-key request with the same 404 for an unknown zone
// and an unknown key; the client looks up the zone to tell them apart.
func TestCryptoKeyNotFound(t *testing.T) {
	t.Parallel()

	type route = struct {
		status int
		body   string
	}
	calls := map[string]func(*PDNSClient) error{
		"get": func(c *PDNSClient) error {
			_, err := c.GetCryptoKey(context.Background(), "example.com.", 7)
			return err
		},
		"update": func(c *PDNSClient) error {
			return c.UpdateCryptoKey(context.Background(), "example.com.", 7, true, true)
		},
		"delete": func(c *PDNSClient) error { return c.DeleteCryptoKey(context.Background(), "example.com.", 7) },
	}

	for name, call := range calls {
		t.Run(name+" key", func(t *testing.T) {
			t.Parallel()
			client, requests := newRoutedTestClient(t, map[string]route{
				"/api/v1/servers/localhost/zones/example.com.": {http.StatusOK, `{"name":"example.com."}`},
			})
			err := call(client)
			var e *PDNSCryptoKeyNotFoundError
			if !errors.As(err, &e) || e.ZoneID != "example.com." || e.KeyID != 7 {
				t.Fatalf("expected PDNSCryptoKeyNotFoundError, got %v", err)
			}
			if !strings.Contains(e.Error(), "7") || !strings.Contains(e.Error(), "example.com.") {
				t.Errorf("message = %q", e.Error())
			}
			if len(*requests) != 2 || (*requests)[1].Path != "/api/v1/servers/localhost/zones/example.com.?rrsets=false" {
				t.Errorf("requests = %+v", *requests)
			}
		})

		t.Run(name+" zone", func(t *testing.T) {
			t.Parallel()
			client, _ := newRoutedTestClient(t, nil)
			err := call(client)
			var e *PDNSZoneNotFoundError
			if !errors.As(err, &e) || e.ZoneID != "example.com." {
				t.Fatalf("expected PDNSZoneNotFoundError, got %v", err)
			}
			if errors.Is(err, errCryptoKey404) {
				t.Error("internal sentinel leaked")
			}
		})
	}
}

func TestCryptoKeyPathIsEscaped(t *testing.T) {
	t.Parallel()
	client, requests := newTestClient(t, http.StatusOK, `{}`)

	if _, err := client.GetCryptoKey(context.Background(), "a/b?c.", 7); err != nil {
		t.Fatal(err)
	}
	if got := onlyRequest(t, requests).Path; got != "/api/v1/servers/localhost/zones/a%2Fb%3Fc./cryptokeys/7" {
		t.Errorf("path = %q", got)
	}
}

func TestRectifyZone(t *testing.T) {
	t.Parallel()

	t.Run("ok", func(t *testing.T) {
		t.Parallel()
		client, requests := newTestClient(t, http.StatusOK, `{"result":"Rectified"}`)
		if err := client.RectifyZone(context.Background(), "example.com."); err != nil {
			t.Fatal(err)
		}
		req := onlyRequest(t, requests)
		if req.Method != http.MethodPut || req.Path != "/api/v1/servers/localhost/zones/example.com./rectify" {
			t.Errorf("request = %s %s", req.Method, req.Path)
		}
	})

	t.Run("pre-signed", func(t *testing.T) {
		t.Parallel()
		client, _ := newTestClient(t, http.StatusUnprocessableEntity, `{"error":"Zone 'example.com.' is pre-signed, not rectifying."}`)
		err := client.RectifyZone(context.Background(), "example.com.")
		var e *PDNSZonePresignedError
		if !errors.As(err, &e) || e.ZoneID != "example.com." || e.Error() == "" {
			t.Fatalf("expected PDNSZonePresignedError, got %v", err)
		}
	})

	t.Run("other 422", func(t *testing.T) {
		t.Parallel()
		client, _ := newTestClient(t, http.StatusUnprocessableEntity, `{"error":"Failed to rectify 'example.com.' boom"}`)
		err := client.RectifyZone(context.Background(), "example.com.")
		if _, ok := errors.AsType[*PDNSZonePresignedError](err); ok || err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("zone not found", func(t *testing.T) {
		t.Parallel()
		client, _ := newTestClient(t, http.StatusNotFound, "")
		err := client.RectifyZone(context.Background(), "gone.")
		var e *PDNSZoneNotFoundError
		if !errors.As(err, &e) || e.ZoneID != "gone." {
			t.Fatalf("expected PDNSZoneNotFoundError, got %v", err)
		}
	})
}

func TestCryptoKeyCreateRedactsPrivateKey(t *testing.T) {
	t.Parallel()
	req := CryptoKeyCreate{KeyType: "csk", Active: true, Published: true, PrivateKey: testPrivateKey}

	var slogOut bytes.Buffer
	slog.New(slog.NewJSONHandler(&slogOut, nil)).Info("create", "req", req)
	jsonOut, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}

	outputs := map[string]string{
		"%v":      fmt.Sprintf("%v", req),
		"%+v":     fmt.Sprintf("%+v", req),
		"%s %q":   fmt.Sprintf("%s %q", req, req),
		"%#v":     fmt.Sprintf("%#v", req),
		"pointer": fmt.Sprintf("%+v", &req),
		"nested":  fmt.Sprintf("%+v", struct{ R CryptoKeyCreate }{req}),
		"wrapped": fmt.Errorf("creating %v: %w", req, errors.New("boom")).Error(),
		"slog":    slogOut.String(),
		"json":    string(jsonOut),
	}
	for name, out := range outputs {
		if strings.Contains(out, "c2VjcmV0") || strings.Contains(out, "PrivateKey: ") {
			t.Errorf("%s leaks the private key: %s", name, out)
		}
		if !strings.Contains(out, "csk") || !strings.Contains(out, redacted) {
			t.Errorf("%s lost the non-secret fields or the redaction marker: %s", name, out)
		}
	}

	// Verbs that do not use String print the fields; the format is a variable
	// because vet rejects these verbs for a struct.
	hexKey := fmt.Sprintf("%x", testPrivateKey)
	for _, format := range []string{"%d", "%x", "%X", "%t", "%10.3v", "%-8s"} {
		out := fmt.Sprintf(format, req)
		if strings.Contains(out, "c2VjcmV0") || strings.Contains(out, "PrivateKey: ") || strings.Contains(strings.ToLower(out), hexKey[:40]) {
			t.Errorf("%s leaks the private key: %s", format, out)
		}
	}

	// Without a private key there is nothing to redact.
	if s := (CryptoKeyCreate{KeyType: "zsk"}).String(); strings.Contains(s, redacted) {
		t.Errorf("String() = %s", s)
	}
}

// The debug logs of a request carry the URL and headers but never the body,
// so an imported private key, and the API key, do not reach the logs.
func TestCreateCryptoKeyDoesNotLogSecrets(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusCreated, http.StatusUnprocessableEntity} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/servers/localhost" {
				_, _ = io.WriteString(w, `{"id":"localhost","daemon_type":"authoritative","version":"5.1.7"}`)
				return
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, cryptoKeyJSON)
		}))
		t.Cleanup(srv.Close)
		client := NewPDNSClient(srv.Client(), srv.URL, "localhost", testAPIKey, WithServerCheck())

		var out bytes.Buffer
		ctx := tflogtest.RootLogger(context.Background(), &out)
		req := CryptoKeyCreate{KeyType: "csk", Active: true, Published: true, PrivateKey: testPrivateKey}
		key, err := client.CreateCryptoKey(ctx, "example.com.", req)
		// What a caller would plausibly log.
		tflog.Debug(ctx, "created", map[string]any{"request": req, "key": key, "error": fmt.Sprint(err)})

		raw := out.String()
		if !strings.Contains(raw, "Constructed HTTP Request") {
			t.Fatalf("status %d: request log missing: %s", status, raw)
		}
		for _, secret := range []string{"c2VjcmV0", "PrivateKey: ", testAPIKey} {
			if strings.Contains(raw, secret) {
				t.Errorf("status %d: log contains %q: %s", status, secret, raw)
			}
		}
	}
}
