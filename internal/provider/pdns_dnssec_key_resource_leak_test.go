package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	tfresource "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

// These tests check that privatekey_wo never reaches state, plan, logs or
// diagnostics. The keys are random, so any occurrence of one of their
// values is a leak.

// noLeak fails if the JSON of v contains a value of one of the keys.
func noLeak(what string, v any, keys []testISCKey) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if value, ok := k.leaks(string(data)); ok {
			return errors.New(what + " contains the private key value " + value)
		}
	}
	// JSON escapes the newlines of the key text; look for its lines too.
	for _, k := range keys {
		for line := range strings.SplitSeq(k.text, "\n") {
			if strings.HasPrefix(line, "PrivateKey:") || strings.HasPrefix(line, "Modulus:") {
				if strings.Contains(string(data), line) {
					return errors.New(what + " contains a line of the private key")
				}
			}
		}
	}
	return nil
}

// The checks find a key in what they scan.
func TestNoLeakDetects(t *testing.T) {
	t.Parallel()
	k := newTestISCKey(t, 13)
	for _, v := range []any{k.text, map[string]string{"privatekey": k.text}, "x" + k.values[0] + "y"} {
		if noLeak("v", v, []testISCKey{k}) == nil {
			t.Errorf("no leak found in %T", v)
		}
	}
	if err := noLeak("v", map[string]string{"dnskey": k.dnskey(257)}, []testISCKey{k}); err != nil {
		t.Error(err)
	}
}

type planNoLeak struct{ keys []testISCKey }

func (c planNoLeak) CheckPlan(_ context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	resp.Error = noLeak("the plan", req.Plan, c.keys)
}

type stateNoLeak struct{ keys []testISCKey }

func (c stateNoLeak) CheckState(_ context.Context, req statecheck.CheckStateRequest, resp *statecheck.CheckStateResponse) {
	resp.Error = noLeak("the state", req.State, c.keys)
}

// TestDNSSECKeyPrivateKeyNeverLeaks runs imports, an update, a replacement
// and an import that PowerDNS mangles, with TRACE logs of Terraform, the
// test framework and the provider, and checks the plans (JSON, including the
// prior state and the configuration), the states and the logs for the keys.
// It sets environment variables, so it does not run in parallel.
func TestDNSSECKeyPrivateKeyNeverLeaks(t *testing.T) {
	logDir := t.TempDir()
	t.Setenv("TF_LOG", "TRACE")
	t.Setenv("TF_LOG_PATH_MASK", filepath.Join(logDir, "%s.log"))

	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	keys := []testISCKey{newTestISCKey(t, 13), newTestISCKey(t, 8), newTestISCKey(t, 15)}
	// The keys are read with file(), as in practice: the test framework
	// logs the configuration, which would otherwise contain them.
	keyDir := t.TempDir()
	body := func(i, version int, extra string) string {
		file := filepath.Join(keyDir, fmt.Sprintf("key%d.private", i))
		if err := os.WriteFile(file, []byte(keys[i].text), 0o600); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf(`
  key_type              = "ksk"
  privatekey_wo         = file(%q)
  privatekey_wo_version = %d
%s`, file, version, extra)
	}
	checks := func() tfresource.ConfigPlanChecks {
		c := []plancheck.PlanCheck{planNoLeak{keys}}
		return tfresource.ConfigPlanChecks{PreApply: c, PostApplyPreRefresh: c, PostApplyPostRefresh: c}
	}
	stateChecks := []statecheck.StateCheck{stateNoLeak{keys}}

	tfresource.UnitTest(t, tfresource.TestCase{
		TerraformVersionChecks:   skipBelowWriteOnly,
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config:            dnssecKeyConfig(fake, body(0, 1, "  active = true")),
				ConfigPlanChecks:  checks(),
				ConfigStateChecks: stateChecks,
			},
			{
				Config:            dnssecKeyConfig(fake, body(0, 1, "")),
				ConfigPlanChecks:  checks(),
				ConfigStateChecks: stateChecks,
			},
			{
				Config:            dnssecKeyConfig(fake, body(1, 2, "")),
				ConfigPlanChecks:  checks(),
				ConfigStateChecks: stateChecks,
			},
			{
				PreConfig:   func() { fake.mutate(func(f *fakePDNS) { f.mangleImports = true }) },
				Config:      dnssecKeyConfig(fake, body(2, 3, "")),
				ExpectError: regexp.MustCompile(`Private key not imported`),
			},
			{
				PreConfig:         func() { fake.mutate(func(f *fakePDNS) { f.mangleImports = false }) },
				Config:            dnssecKeyConfig(fake, body(2, 3, "")),
				ConfigPlanChecks:  checks(),
				ConfigStateChecks: stateChecks,
			},
		},
	})

	// The keys did reach PowerDNS, so the scans above looked at a run
	// that handled them.
	for _, k := range keys {
		if !strings.Contains(strings.Join(fake.privateKeys, "\n"), k.values[0]) {
			t.Errorf("key of algorithm %d not sent to the server", k.algorithm)
		}
	}

	logs, err := os.ReadFile(filepath.Join(logDir, t.Name()+".log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logs), "pdns_dnssec_key") || !strings.Contains(string(logs), "Constructed HTTP Request for PDNS API") {
		t.Fatalf("the log of %d bytes misses Terraform's or the provider's entries", len(logs))
	}
	for _, k := range keys {
		if v, ok := k.leaks(string(logs)); ok {
			t.Errorf("the log contains the private key value %s", v)
			for line := range strings.SplitSeq(string(logs), "\n") {
				if strings.Contains(line, v) {
					t.Log(strings.ReplaceAll(line, v, "<KEY>"))
				}
			}
		}
	}
}

// echoServer forwards to the fake, but answers every cryptokey POST with a
// 400 that echoes the request, as a proxy or a future PowerDNS could.
func echoServer(t *testing.T, fake *fakePDNS, status int) *pdns_client.PDNSClient {
	t.Helper()
	target, _ := url.Parse(fake.srv.URL)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = fake.client.Transport
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cryptokeys") {
			body, _ := io.ReadAll(r.Body)
			var in map[string]string
			_ = json.Unmarshal(body, &in)
			// Echo the key without its field names, which the client
			// recognises, and line by line.
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "cannot parse "+strings.NewReplacer("Private-key-format", "", "\n", " ").Replace(in["privatekey"]))
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return pdns_client.NewPDNSClient(srv.Client(), srv.URL, "localhost", fakeAPIKey)
}

// Create's diagnostics and logs never contain the key: for an invalid key,
// a server error that echoes it, a mangled import and a successful one.
func TestDNSSECKeyCreateDiagnosticsAndLogsNoLeak(t *testing.T) {
	t.Parallel()
	k := newTestISCKey(t, 13)
	invalid := strings.Replace(k.text, "Algorithm: 13", "Algorithm: 14", 1) + "Modulus: " + k.values[0] + "\n"

	tests := map[string]struct {
		text    string
		setup   func(fake *fakePDNS, r *DNSSECKeyResource)
		wantErr string
	}{
		"success": {k.text, nil, ""},
		"invalid": {invalid, nil, "Invalid private key"},
		"mangled": {k.text, func(fake *fakePDNS, _ *DNSSECKeyResource) { fake.mangleImports = true }, "Private key not imported"},
		"echo 400": {k.text, func(fake *fakePDNS, r *DNSSECKeyResource) {
			r.providerData.pdnsClient = echoServer(t, fake, http.StatusBadRequest)
		}, "Client Error"},
		"echo 500": {k.text, func(fake *fakePDNS, r *DNSSECKeyResource) {
			r.providerData.pdnsClient = echoServer(t, fake, http.StatusInternalServerError)
		}, "Client Error"},
		"activation fails": {k.text, func(fake *fakePDNS, _ *DNSSECKeyResource) {
			fake.reject = func(r *http.Request) bool {
				return r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/cryptokeys/")
			}
		}, "DNSSEC key not activated"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			fake.addZone("example.com.")
			r, _ := newTestDNSSECKeyResource(fake)
			if tt.setup != nil {
				tt.setup(fake, r)
			}

			plan := DNSSECKeyResourceModel{
				Zone: types.StringValue("example.com."), KeyType: types.StringValue("ksk"), Algorithm: types.StringUnknown(),
				Bits: types.Int64Unknown(), Active: types.BoolValue(true), Published: types.BoolValue(true),
				ID: types.StringUnknown(), KeyID: types.Int64Unknown(), Flags: types.Int64Unknown(), DNSKey: types.StringUnknown(),
				ServerKeyType: types.StringUnknown(), DS: types.ListUnknown(types.StringType), CDS: types.ListUnknown(types.StringType),
				PrivateKeyWO: types.StringNull(), PrivateKeyWOVersion: types.Int64Value(1),
			}
			config := plan
			config.PrivateKeyWO = types.StringValue(tt.text)
			resp := resource.CreateResponse{State: tfsdk.State{Schema: dnssecKeySchema(t, r), Raw: tftypes.NewValue(dnssecKeySchema(t, r).Type().TerraformType(context.Background()), nil)}}
			_, logs := logEntries(t, func(ctx context.Context) {
				r.Create(ctx, resource.CreateRequest{Plan: planOf(t, r, plan), Config: configOf(t, r, config)}, &resp)
			})

			if tt.wantErr == "" {
				if resp.Diagnostics.HasError() {
					t.Fatal(resp.Diagnostics)
				}
				var state DNSSECKeyResourceModel
				resp.Diagnostics.Append(resp.State.Get(context.Background(), &state)...)
				if state.DNSKey.ValueString() != k.dnskey(257) || !state.PrivateKeyWO.IsNull() || !state.Active.ValueBool() {
					t.Errorf("state = %+v", state)
				}
			} else if !hasError(resp.Diagnostics, tt.wantErr) {
				t.Errorf("diags = %v, want %s", resp.Diagnostics, tt.wantErr)
			}
			if err := noLeak("the diagnostics", diagnosticTexts(resp.Diagnostics), []testISCKey{k}); err != nil {
				t.Error(err)
			}
			if err := noLeak("the state", resp.State.Raw.String(), []testISCKey{k}); err != nil {
				t.Error(err)
			}
			if v, ok := k.leaks(logs); ok {
				t.Errorf("the logs contain %s", v)
			}
			if name != "invalid" && !strings.Contains(logs, "cryptokeys") {
				t.Errorf("no request logged: %s", logs)
			}
			// A failed import leaves no key behind.
			if keys := fakeCryptoKeys(t, fake, "example.com."); tt.wantErr != "" && len(keys) != 0 {
				t.Errorf("keys left: %+v", keys)
			}
		})
	}
}

func diagnosticTexts(diags diag.Diagnostics) []string {
	var out []string
	for _, d := range diags {
		out = append(out, d.Summary(), d.Detail())
	}
	return out
}

// Terraform and OpenTofu before 1.11 do not support write-only attributes;
// they would store privatekey_wo in plan and state. The framework rejects
// the configuration then, without echoing the value.
func TestDNSSECKeyWriteOnlyUnsupportedClient(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k := newTestISCKey(t, 13)
	server, err := providerserver.NewProtocol6WithError(New(testBuild)())()
	if err != nil {
		t.Fatal(err)
	}
	r, _ := newTestDNSSECKeyResource(newFakePDNS(t))
	config := configOf(t, r, DNSSECKeyResourceModel{
		Zone: types.StringValue("example.com."), KeyType: types.StringValue("ksk"),
		PrivateKeyWO: types.StringValue(k.text), PrivateKeyWOVersion: types.Int64Value(1),
		Algorithm: types.StringNull(), Bits: types.Int64Null(), Active: types.BoolNull(), Published: types.BoolNull(),
		ID: types.StringNull(), KeyID: types.Int64Null(), Flags: types.Int64Null(), DNSKey: types.StringNull(),
		ServerKeyType: types.StringNull(), DS: types.ListNull(types.StringType), CDS: types.ListNull(types.StringType),
	})
	value, err := tfprotov6.NewDynamicValue(config.Raw.Type(), config.Raw)
	if err != nil {
		t.Fatal(err)
	}

	for _, allowed := range []bool{false, true} {
		resp, err := server.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
			TypeName:           "pdns_dnssec_key",
			Config:             &value,
			ClientCapabilities: &tfprotov6.ValidateResourceConfigClientCapabilities{WriteOnlyAttributesAllowed: allowed},
		})
		if err != nil {
			t.Fatal(err)
		}
		var summaries []string
		for _, d := range resp.Diagnostics {
			summaries = append(summaries, d.Summary)
			if _, leaks := k.leaks(d.Summary + d.Detail); leaks {
				t.Errorf("diagnostic %q contains the key", d.Detail)
			}
		}
		want := ""
		if !allowed {
			want = "WriteOnly Attribute Not Allowed"
		}
		if strings.Join(summaries, ",") != want {
			t.Errorf("write-only allowed=%t: diagnostics %v, want %q", allowed, summaries, want)
		}
	}
}
