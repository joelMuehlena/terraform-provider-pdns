package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	tfresource "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

// Tests of the import mode of pdns_dnssec_key (privatekey_wo). Write-only
// attributes need Terraform >= 1.11.

var skipBelowWriteOnly = []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_11_0)}

// importKeyBody returns the arguments of a key imported from k.
func importKeyBody(k testISCKey, keyType string, version int, extra string) string {
	return fmt.Sprintf(`
  key_type              = %q
  privatekey_wo         = %q
  privatekey_wo_version = %d
%s`, keyType, k.text, version, extra)
}

// checkDNSKey asserts the dnskey of the key in state and on the server.
func checkDNSKey(t *testing.T, fake *fakePDNS, name, want string) tfresource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not in state", name)
		}
		if got := rs.Primary.Attributes["dnskey"]; got != want {
			return fmt.Errorf("dnskey = %q, want %q", got, want)
		}
		zone, _ := fake.zone(rs.Primary.Attributes["zone"])
		id, _ := strconv.Atoi(rs.Primary.Attributes["key_id"])
		for _, k := range zone.cryptoKeys {
			if k.id == id {
				if got := zone.cryptoKeyView(k, false)["dnskey"]; got != want {
					return fmt.Errorf("server dnskey = %q, want %q", got, want)
				}
				return nil
			}
		}
		return fmt.Errorf("key %d not on the server", id)
	}
}

func TestDNSSECKeyResourceImportMode(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	first, second := newTestISCKey(t, 13), newTestISCKey(t, 13)
	var keyID string

	tfresource.UnitTest(t, tfresource.TestCase{
		TerraformVersionChecks:   skipBelowWriteOnly,
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if keys := fakeCryptoKeys(t, fake, "example.com."); len(keys) != 0 {
				return fmt.Errorf("keys left: %+v", keys)
			}
			return nil
		},
		Steps: []tfresource.TestStep{
			{
				Config: dnssecKeyConfig(fake, importKeyBody(first, "ksk", 1, "  active = true")),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectUnknownValue("pdns_dnssec_key.k", tfjsonpath.New("algorithm")),
						plancheck.ExpectKnownValue("pdns_dnssec_key.k", tfjsonpath.New("privatekey_wo"), knownvalue.Null()),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					rememberKeyID("pdns_dnssec_key.k", &keyID),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "algorithm", "ecdsap256sha256"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "bits", "256"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "flags", "257"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "server_key_type", "csk"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "ds.#", "2"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "privatekey_wo_version", "1"),
					tfresource.TestCheckNoResourceAttr("pdns_dnssec_key.k", "privatekey_wo"),
					checkDNSKey(t, fake, "pdns_dnssec_key.k", first.dnskey(257)),
					checkFakeCryptoKeys(t, fake, "example.com.", "257/13/256 active=true published=true"),
					checkNoPrivateKey,
				),
			},
			{
				// The same key in another layout is no change.
				Config: dnssecKeyConfig(fake, importKeyBody(testISCKey{text: strings.ReplaceAll(first.text, "\n", "\r\n")}, "ksk", 1, "  active = true")),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// active and published change in place.
				Config: dnssecKeyConfig(fake, importKeyBody(first, "csk", 1, "  published = false")),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					rememberKeyID("pdns_dnssec_key.k", &keyID),
					checkFakeCryptoKeys(t, fake, "example.com.", "257/13/256 active=false published=false"),
				),
			},
			{
				// Another key without a new version is not imported.
				Config: dnssecKeyConfig(fake, importKeyBody(second, "csk", 1, "  published = false")),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: checkDNSKey(t, fake, "pdns_dnssec_key.k", first.dnskey(257)),
			},
			{
				// A new version imports it, replacing the key.
				Config: dnssecKeyConfig(fake, importKeyBody(second, "csk", 2, "  published = false")),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionDestroyBeforeCreate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					checkDNSKey(t, fake, "pdns_dnssec_key.k", second.dnskey(257)),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "privatekey_wo_version", "2"),
					checkFakeCryptoKeys(t, fake, "example.com.", "257/13/256 active=false published=false"),
				),
			},
			{
				// So does a new version of the same key: it is not taken
				// over, as the key it replaces was another one.
				Config: dnssecKeyConfig(fake, importKeyBody(first, "csk", 3, "  published = false")),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionDestroyBeforeCreate)},
				},
				Check: checkDNSKey(t, fake, "pdns_dnssec_key.k", first.dnskey(257)),
			},
			{
				// A new version of the key the resource has updates only the
				// state.
				Config: dnssecKeyConfig(fake, importKeyBody(first, "csk", 4, "  published = false")),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionUpdate)},
				},
				Check: tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "privatekey_wo_version", "4"),
			},
			{
				// Switching to a generated key replaces it.
				Config: dnssecKeyConfig(fake, `
  key_type  = "csk"
  algorithm = "ecdsa256"`),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionDestroyBeforeCreate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckNoResourceAttr("pdns_dnssec_key.k", "privatekey_wo_version"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "algorithm", "ecdsa256"),
					checkFakeCryptoKeys(t, fake, "example.com.", "257/13/256 active=false published=true"),
				),
			},
		},
	})
}

// Every algorithm imports with the DNSKEY computed from the private key.
func TestDNSSECKeyResourceImportAlgorithms(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		algorithm  int
		name, bits string
	}{
		{8, "rsasha256", "2048"},
		{10, "rsasha512", "2048"},
		{5, "rsasha1", "2048"},
		// PowerDNS stores algorithm 7 as 5.
		{7, "rsasha1", "2048"},
		{13, "ecdsap256sha256", "256"},
		{14, "ecdsap384sha384", "384"},
		{15, "ed25519", "256"},
		{16, "ed448", "456"},
	} {
		t.Run(strconv.Itoa(tt.algorithm), func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			fake.addZone("example.com.")
			k := newTestISCKey(t, tt.algorithm)
			dnskey := regexp.MustCompile("^" + regexp.QuoteMeta(k.dnskey(256)) + "$")
			switch tt.algorithm {
			case 7:
				// PowerDNS returns 7, or 5 as which it stores the key.
				dnskey = regexp.MustCompile(`^256 3 [57] ` + regexp.QuoteMeta(k.publicKey) + "$")
			case 16:
				dnskey = regexp.MustCompile(`^256 3 16 \S{76}$`)
			}

			tfresource.UnitTest(t, tfresource.TestCase{
				TerraformVersionChecks:   skipBelowWriteOnly,
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []tfresource.TestStep{{
					Config: dnssecKeyConfig(fake, importKeyBody(k, "zsk", 1, "")),
					ConfigPlanChecks: tfresource.ConfigPlanChecks{
						PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
					},
					Check: tfresource.ComposeAggregateTestCheckFunc(
						tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "algorithm", tt.name),
						tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "bits", tt.bits),
						tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "flags", "256"),
						tfresource.TestMatchResourceAttr("pdns_dnssec_key.k", "dnskey", dnskey),
						checkNoPrivateKey,
					),
				}},
			})
		})
	}
}

// After `terraform import` of a key that the configuration imports with
// privatekey_wo, the next apply only sets privatekey_wo_version in state.
func TestDNSSECKeyResourceImportStateOfImportedKey(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		algorithm int
		action    plancheck.ResourceActionType
	}{
		{13, plancheck.ResourceActionUpdate},
		{15, plancheck.ResourceActionUpdate},
		{8, plancheck.ResourceActionUpdate},
		// Ed448 cannot be compared and is replaced, unless the version is
		// ignored.
		{16, plancheck.ResourceActionDestroyBeforeCreate},
		{-16, plancheck.ResourceActionUpdate},
	} {
		t.Run(strconv.Itoa(tt.algorithm), func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			fake.addZone("example.com.")
			client := pdns_client.NewPDNSClient(fake.client, fake.srv.URL, "localhost", fakeAPIKey)
			extra := "  active = true"
			version := "1"
			if tt.algorithm < 0 {
				tt.algorithm = -tt.algorithm
				extra += "\n  lifecycle {\n    ignore_changes = [privatekey_wo_version]\n  }"
				version = ""
			}
			k := newTestISCKey(t, tt.algorithm)
			key := mustCreateCryptoKey(t, client, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "ksk", Active: true, Published: true, PrivateKey: k.text})
			config := dnssecKeyConfig(fake, importKeyBody(k, "ksk", 1, extra))
			keyID := strconv.Itoa(key.ID)

			tfresource.UnitTest(t, tfresource.TestCase{
				TerraformVersionChecks:   skipBelowWriteOnly,
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []tfresource.TestStep{
					{
						Config:             config,
						ResourceName:       "pdns_dnssec_key.k",
						ImportState:        true,
						ImportStateId:      "example.com./" + keyID,
						ImportStatePersist: true,
					},
					{
						Config: config,
						ConfigPlanChecks: tfresource.ConfigPlanChecks{
							PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", tt.action)},
							PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
						},
						Check: tfresource.ComposeAggregateTestCheckFunc(
							func(s *terraform.State) error {
								attrs := s.RootModule().Resources["pdns_dnssec_key.k"].Primary.Attributes
								if attrs["privatekey_wo_version"] != version || attrs["dnskey"] != key.DNSKey {
									return fmt.Errorf("version %q, dnskey %q", attrs["privatekey_wo_version"], attrs["dnskey"])
								}
								return nil
							},
							func(s *terraform.State) error {
								got := s.RootModule().Resources["pdns_dnssec_key.k"].Primary.Attributes["key_id"]
								if replaced := got != keyID; replaced != (tt.action == plancheck.ResourceActionDestroyBeforeCreate) {
									return fmt.Errorf("key_id %s, imported %s, action %s", got, keyID, tt.action)
								}
								return nil
							},
						),
					},
				},
			})
		})
	}
}

// A key that PowerDNS accepts but stores with an empty public key is
// deleted again, and the apply fails.
func TestDNSSECKeyResourceImportMangled(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	fake.mangleImports = true
	k := newTestISCKey(t, 13)

	tfresource.UnitTest(t, tfresource.TestCase{
		TerraformVersionChecks:   skipBelowWriteOnly,
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{{
			Config:      dnssecKeyConfig(fake, importKeyBody(k, "ksk", 1, "  active = true")),
			ExpectError: regexp.MustCompile(`(?s)Private key not imported.*it has no public key.*was deleted again`),
		}},
	})
	if keys := fakeCryptoKeys(t, fake, "example.com."); len(keys) != 0 {
		t.Errorf("keys left: %+v", keys)
	}
	if len(fake.privateKeys) != 1 {
		t.Errorf("%d imports, want 1", len(fake.privateKeys))
	}
}

func TestDNSSECKeyResourceImportValidation(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	k := newTestISCKey(t, 13)
	broken := strings.Replace(k.text, k.values[0], "!!!notbase64", 1)

	tests := map[string]struct {
		body    string
		wantErr string
	}{
		"algorithm and key":     {importKeyBody(k, "ksk", 1, `algorithm = "ecdsa256"`), `Conflicting key arguments`},
		"bits and key":          {importKeyBody(k, "ksk", 1, `bits = 256`), `(?s)Key size not allowed.*together with .privatekey_wo`},
		"key without version":   {`key_type = "ksk"` + "\n" + fmt.Sprintf(`privatekey_wo = %q`, k.text), `Missing privatekey_wo_version`},
		"version without key":   {`key_type = "ksk"` + "\n" + `algorithm = "ecdsa256"` + "\n" + `privatekey_wo_version = 1`, `Invalid Attribute Combination`},
		"neither":               {`key_type = "ksk"`, `Missing key arguments`},
		"invalid key":           {importKeyBody(testISCKey{text: broken}, "ksk", 1, ""), `(?s)Invalid private key.*the field\s+PrivateKey\s+is\s+not\s+valid\s+base64`},
		"unsupported algorithm": {importKeyBody(testISCKey{text: strings.Replace(k.text, "Algorithm: 13", "Algorithm: 12", 1)}, "ksk", 1, ""), `the algorithm 12 is\s+not\s+supported`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tfresource.UnitTest(t, tfresource.TestCase{
				TerraformVersionChecks:   skipBelowWriteOnly,
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []tfresource.TestStep{{
					Config:      dnssecKeyConfig(fake, tt.body),
					PlanOnly:    true,
					ExpectError: regexp.MustCompile(tt.wantErr),
				}},
			})
		})
	}
}

// A key whose value is only known at apply time is checked then.
func TestDNSSECKeyResourceImportUnknownAtPlan(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	k := newTestISCKey(t, 15)
	config := func(text string) string {
		return fake.providerConfig() + fmt.Sprintf(`
resource "terraform_data" "key" {
  input = %q
}

resource "pdns_dnssec_key" "k" {
  zone                  = "example.com."
  key_type              = "csk"
  privatekey_wo         = terraform_data.key.output
  privatekey_wo_version = 1
}
`, text)
	}

	tfresource.UnitTest(t, tfresource.TestCase{
		TerraformVersionChecks:   skipBelowWriteOnly,
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config:      config(strings.Replace(k.text, "Algorithm: 15", "Algorithm: 99", 1)),
				ExpectError: regexp.MustCompile(`the algorithm 99 is\s+not\s+supported`),
			},
			{
				Config: config(k.text),
				Check:  tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "dnskey", k.dnskey(257)),
			},
		},
	})
}

// The plan warns when privatekey_wo is not the key in state while its
// version is unchanged, and when an active key is replaced by a new version.
func TestDNSSECKeyResourceImportPlanWarnings(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	r, _ := newTestDNSSECKeyResource(fake)
	ctx := context.Background()
	k, other := newTestISCKey(t, 13), newTestISCKey(t, 13)

	state := DNSSECKeyResourceModel{
		ID: types.StringValue("example.com./1"), Zone: types.StringValue("example.com."), KeyType: types.StringValue("ksk"),
		Algorithm: types.StringValue("ecdsap256sha256"), Bits: types.Int64Value(256), Active: types.BoolValue(true), Published: types.BoolValue(true),
		KeyID: types.Int64Value(1), Flags: types.Int64Value(257), DNSKey: types.StringValue(k.dnskey(257)), ServerKeyType: types.StringValue("csk"),
		DS: stringList(nil), CDS: stringList(nil), PrivateKeyWO: types.StringNull(), PrivateKeyWOVersion: types.Int64Value(1),
	}

	tests := map[string]struct {
		key      string
		version  types.Int64
		warnings []string
	}{
		"same key":                     {k.text, types.Int64Value(1), nil},
		"same key, new version":        {k.text, types.Int64Value(2), nil},
		"other key":                    {other.text, types.Int64Value(1), []string{"Private key not imported"}},
		"other key, new version":       {other.text, types.Int64Value(2), []string{"Replacing an active DNSSEC key"}},
		"invalid key":                  {"garbage", types.Int64Value(1), nil},
		"after import, same key":       {k.text, types.Int64Value(1), nil},
		"generated, version unchanged": {"", types.Int64Null(), nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			prior := state
			if name == "after import, same key" || name == "generated, version unchanged" {
				prior.PrivateKeyWOVersion = types.Int64Null()
			}
			plan := prior
			plan.PrivateKeyWOVersion = tt.version
			config := plan
			config.PrivateKeyWO = types.StringValue(tt.key)
			if tt.key == "" {
				config.PrivateKeyWO = types.StringNull()
			}
			resp := resource.ModifyPlanResponse{Plan: planOf(t, r, plan)}
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: stateOf(t, r, prior), Plan: planOf(t, r, plan), Config: configOf(t, r, config)}, &resp)
			var got []string
			for _, d := range resp.Diagnostics {
				got = append(got, d.Summary())
				if _, leaks := k.leaks(d.Detail()); leaks {
					t.Errorf("diagnostic %q contains the key", d.Detail())
				}
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.warnings) || resp.Diagnostics.HasError() {
				t.Errorf("diags = %v, want warnings %v", resp.Diagnostics, tt.warnings)
			}
			if name == "other key, new version" && !strings.Contains(resp.Diagnostics[0].Detail(), "The change of privatekey_wo_version replaces") {
				t.Errorf("detail = %s", resp.Diagnostics[0].Detail())
			}
		})
	}
}

// lostResponseTransport sends every request, but for a cryptokey POST it
// drops the answer and fails, as a timeout or a lost connection after
// PowerDNS created the key would. With cancel set, it also cancels the
// request's context, as an interrupted apply would.
type lostResponseTransport struct {
	next   http.RoundTripper
	cancel context.CancelFunc
}

func (l lostResponseTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.next.RoundTrip(r)
	if err != nil || r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/cryptokeys") {
		return resp, err
	}
	_ = resp.Body.Close()
	if l.cancel != nil {
		l.cancel()
		return nil, context.Canceled
	}
	return nil, errors.New("connection reset by peer")
}

// A POST that fails after PowerDNS created the key leaves no key behind:
// the key it created is found by its DNSKEY and deleted, and a key that was
// there before is left alone. An Ed448 key, whose public key the provider
// cannot derive, is only reported.
func TestDNSSECKeyImportUnconfirmedCreate(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		algorithm  int
		cancel     bool
		preexists  bool
		reject     bool
		wantWarn   string
		wantRemain int
	}{
		"response lost":          {algorithm: 13, wantWarn: "Incomplete import removed"},
		"rsa response lost":      {algorithm: 8, wantWarn: "Incomplete import removed"},
		"apply cancelled":        {algorithm: 15, cancel: true, wantWarn: "Incomplete import removed"},
		"same key already there": {algorithm: 13, preexists: true, wantWarn: "Incomplete import removed", wantRemain: 1},
		"ed448":                  {algorithm: 16, wantWarn: "DNSSEC key possibly left behind", wantRemain: 1},
		"rejected":               {algorithm: 13, reject: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			fake.addZone("example.com.")
			k := newTestISCKey(t, tt.algorithm)
			r, providerData := newTestDNSSECKeyResource(fake)
			if tt.preexists {
				mustCreateCryptoKey(t, providerData.pdnsClient, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "ksk", PrivateKey: k.text})
			}
			before := fakeCryptoKeys(t, fake, "example.com.")

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			transport := lostResponseTransport{next: fake.client.Transport}
			if tt.cancel {
				transport.cancel = cancel
			}
			if tt.reject {
				fake.reject = func(r *http.Request) bool { return r.Method == http.MethodPost }
			}
			providerData.pdnsClient = pdns_client.NewPDNSClient(&http.Client{Transport: transport}, fake.srv.URL, "localhost", fakeAPIKey)

			plan := DNSSECKeyResourceModel{
				Zone: types.StringValue("example.com."), KeyType: types.StringValue("ksk"), Algorithm: types.StringUnknown(),
				Bits: types.Int64Unknown(), Active: types.BoolValue(true), Published: types.BoolValue(true),
				ID: types.StringUnknown(), KeyID: types.Int64Unknown(), Flags: types.Int64Unknown(), DNSKey: types.StringUnknown(),
				ServerKeyType: types.StringUnknown(), DS: types.ListUnknown(types.StringType), CDS: types.ListUnknown(types.StringType),
				PrivateKeyWO: types.StringNull(), PrivateKeyWOVersion: types.Int64Value(1),
			}
			config := plan
			config.PrivateKeyWO = types.StringValue(k.text)
			schema := dnssecKeySchema(t, r)
			resp := resource.CreateResponse{State: tfsdk.State{Schema: schema, Raw: tftypes.NewValue(schema.Type().TerraformType(ctx), nil)}}
			r.Create(ctx, resource.CreateRequest{Plan: planOf(t, r, plan), Config: configOf(t, r, config)}, &resp)

			if !resp.Diagnostics.HasError() {
				t.Fatalf("no error: %v", resp.Diagnostics)
			}
			if tt.wantWarn == "" && len(resp.Diagnostics.Warnings()) != 0 || tt.wantWarn != "" && !hasWarning(resp.Diagnostics, tt.wantWarn) {
				t.Errorf("diags = %v, want warning %q", resp.Diagnostics, tt.wantWarn)
			}
			if err := noLeak("the diagnostics", diagnosticTexts(resp.Diagnostics), []testISCKey{k}); err != nil {
				t.Error(err)
			}
			if !tt.reject && len(fake.privateKeys) != len(before)+1 {
				t.Fatalf("the POST did not reach the fake: %d imports", len(fake.privateKeys))
			}
			keys := fakeCryptoKeys(t, fake, "example.com.")
			if len(keys) != tt.wantRemain {
				t.Errorf("%d keys left, want %d", len(keys), tt.wantRemain)
			}
			if tt.preexists && (len(keys) != 1 || keys[0].id != before[0].id) {
				t.Errorf("the key that was there before was deleted: %+v", keys)
			}
		})
	}
}

// Create repeats the checks of ValidateConfig that it skips while
// privatekey_wo is unknown: without them, a key could be generated with
// PowerDNS's default algorithm, or algorithm and bits sent with a key.
func TestDNSSECKeyCreateChecksArguments(t *testing.T) {
	t.Parallel()
	k := newTestISCKey(t, 13)
	tests := map[string]struct {
		privateKey types.String
		algorithm  types.String
		bits       types.Int64
		wantErr    string
	}{
		"no algorithm":         {types.StringNull(), types.StringUnknown(), types.Int64Unknown(), "Missing key arguments"},
		"algorithm and key":    {types.StringValue(k.text), types.StringValue("ecdsa256"), types.Int64Unknown(), "Conflicting key arguments"},
		"bits and key":         {types.StringValue(k.text), types.StringUnknown(), types.Int64Value(256), "Conflicting key arguments"},
		"algorithm, no key ok": {types.StringNull(), types.StringValue("ecdsa256"), types.Int64Unknown(), ""},
		"key ok":               {types.StringValue(k.text), types.StringUnknown(), types.Int64Unknown(), ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			fake.addZone("example.com.")
			r, _ := newTestDNSSECKeyResource(fake)
			plan := DNSSECKeyResourceModel{
				Zone: types.StringValue("example.com."), KeyType: types.StringValue("ksk"), Algorithm: tt.algorithm,
				Bits: tt.bits, Active: types.BoolValue(false), Published: types.BoolValue(true),
				ID: types.StringUnknown(), KeyID: types.Int64Unknown(), Flags: types.Int64Unknown(), DNSKey: types.StringUnknown(),
				ServerKeyType: types.StringUnknown(), DS: types.ListUnknown(types.StringType), CDS: types.ListUnknown(types.StringType),
				PrivateKeyWO: types.StringNull(), PrivateKeyWOVersion: types.Int64Null(),
			}
			config := plan
			config.PrivateKeyWO = tt.privateKey
			ctx := context.Background()
			schema := dnssecKeySchema(t, r)
			resp := resource.CreateResponse{State: tfsdk.State{Schema: schema, Raw: tftypes.NewValue(schema.Type().TerraformType(ctx), nil)}}
			r.Create(ctx, resource.CreateRequest{Plan: planOf(t, r, plan), Config: configOf(t, r, config)}, &resp)

			keys := fakeCryptoKeys(t, fake, "example.com.")
			if tt.wantErr == "" {
				if resp.Diagnostics.HasError() || len(keys) != 1 {
					t.Errorf("diags = %v, %d keys", resp.Diagnostics, len(keys))
				}
				return
			}
			if !hasError(resp.Diagnostics, tt.wantErr) || len(keys) != 0 {
				t.Errorf("diags = %v, %d keys; want %s and no key", resp.Diagnostics, len(keys), tt.wantErr)
			}
		})
	}
}
