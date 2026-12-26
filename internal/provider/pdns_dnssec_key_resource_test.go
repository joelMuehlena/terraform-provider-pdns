package provider

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	tfresource "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

func dnssecKeyConfig(fake *fakePDNS, body string) string {
	return fake.providerConfig() + `
resource "pdns_dnssec_key" "k" {
  zone = "example.com."
` + body + `
}
`
}

// fakeCryptoKeys returns the keys of a zone on the fake server.
func fakeCryptoKeys(t *testing.T, fake *fakePDNS, zone string) []fakeCryptoKey {
	t.Helper()
	z, ok := fake.zone(zone)
	if !ok {
		t.Fatalf("zone %s does not exist", zone)
	}
	out := make([]fakeCryptoKey, 0, len(z.cryptoKeys))
	for _, k := range z.cryptoKeys {
		out = append(out, *k)
	}
	return out
}

// checkFakeCryptoKeys asserts the keys of a zone on the fake server as
// "flags/algorithm/bits active=.. published=.." in creation order.
func checkFakeCryptoKeys(t *testing.T, fake *fakePDNS, zone string, want ...string) tfresource.TestCheckFunc {
	return func(*terraform.State) error {
		var got []string
		for _, k := range fakeCryptoKeys(t, fake, zone) {
			got = append(got, fmt.Sprintf("%d/%d/%d active=%t published=%t", k.flags, k.algorithm, k.bits, k.active, k.published))
		}
		if !slices.Equal(got, want) {
			return fmt.Errorf("keys of %s = %q, want %q", zone, got, want)
		}
		return nil
	}
}

// rememberKeyID stores the key_id in state in *id, and fails if a key_id
// stored by an earlier step differs, i.e. the key was replaced.
func rememberKeyID(name string, id *string) tfresource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not in state", name)
		}
		if *id != "" && rs.Primary.Attributes["key_id"] != *id {
			return fmt.Errorf("key_id = %s, want the unchanged %s", rs.Primary.Attributes["key_id"], *id)
		}
		*id = rs.Primary.Attributes["key_id"]
		return nil
	}
}

// checkNoPrivateKey asserts that no attribute in state holds a private key.
func checkNoPrivateKey(s *terraform.State) error {
	for name, rs := range s.RootModule().Resources {
		for attr, v := range rs.Primary.Attributes {
			if strings.Contains(strings.ToLower(v), "private") {
				return fmt.Errorf("%s.%s = %q looks like a private key", name, attr, v)
			}
		}
	}
	return nil
}

func TestDNSSECKeyResource(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	var keyID string

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy: func(*terraform.State) error {
			if keys := fakeCryptoKeys(t, fake, "example.com."); len(keys) != 0 {
				return fmt.Errorf("keys left: %+v", keys)
			}
			return nil
		},
		Steps: []tfresource.TestStep{
			{
				Config: dnssecKeyConfig(fake, `
  key_type  = "ksk"
  algorithm = "ecdsa256"
  active    = true`),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					rememberKeyID("pdns_dnssec_key.k", &keyID),
					tfresource.TestMatchResourceAttr("pdns_dnssec_key.k", "id", regexp.MustCompile(`^example\.com\./\d+$`)),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "algorithm", "ecdsa256"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "bits", "256"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "active", "true"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "published", "true"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "flags", "257"),
					tfresource.TestMatchResourceAttr("pdns_dnssec_key.k", "dnskey", regexp.MustCompile(`^257 3 13 \S+$`)),
					// A lone KSK is reported as csk.
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "server_key_type", "csk"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "ds.#", "2"),
					tfresource.TestMatchResourceAttr("pdns_dnssec_key.k", "ds.0", regexp.MustCompile(`^\d+ 13 2 [0-9a-f]{64}$`)),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "cds.#", "0"),
					checkFakeCryptoKeys(t, fake, "example.com.", "257/13/256 active=true published=true"),
					checkNoPrivateKey,
					func(*terraform.State) error {
						if z, _ := fake.zone("example.com."); z.rectified != 1 {
							return fmt.Errorf("zone rectified %d times, want 1", z.rectified)
						}
						return nil
					},
				),
			},
			{
				// Unchanged: no plan.
				Config: dnssecKeyConfig(fake, `
  key_type  = "ksk"
  algorithm = "ecdsa256"
  active    = true`),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// active and published change in place.
				Config: dnssecKeyConfig(fake, `
  key_type  = "ksk"
  algorithm = "ecdsa256"
  published = false`),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					rememberKeyID("pdns_dnssec_key.k", &keyID),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "active", "false"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "published", "false"),
					checkFakeCryptoKeys(t, fake, "example.com.", "257/13/256 active=false published=false"),
					func(*terraform.State) error {
						if z, _ := fake.zone("example.com."); z.rectified != 2 {
							return fmt.Errorf("zone rectified %d times, want 2", z.rectified)
						}
						return nil
					},
				),
			},
			{
				// ksk and csk, and the spellings of an algorithm, are the
				// same key: changed in place, without a request.
				Config: dnssecKeyConfig(fake, `
  key_type  = "csk"
  algorithm = "ECDSAP256SHA256"
  published = false`),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					rememberKeyID("pdns_dnssec_key.k", &keyID),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "key_type", "csk"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "algorithm", "ECDSAP256SHA256"),
					func(*terraform.State) error {
						if z, _ := fake.zone("example.com."); z.rectified != 2 {
							return fmt.Errorf("zone rectified %d times, want still 2", z.rectified)
						}
						return nil
					},
				),
			},
			{
				// A ZSK replaces the key.
				Config: dnssecKeyConfig(fake, `
  key_type  = "zsk"
  algorithm = "ed25519"`),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionDestroyBeforeCreate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "flags", "256"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "bits", "256"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "server_key_type", "csk"),
					checkFakeCryptoKeys(t, fake, "example.com.", "256/15/256 active=false published=true"),
				),
			},
			{
				// RSA with a size.
				Config: dnssecKeyConfig(fake, `
  key_type  = "zsk"
  algorithm = "rsasha256"
  bits      = 2048`),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionDestroyBeforeCreate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "bits", "2048"),
					checkFakeCryptoKeys(t, fake, "example.com.", "256/8/2048 active=false published=true"),
				),
			},
			{
				// Another size replaces the key.
				Config: dnssecKeyConfig(fake, `
  key_type  = "zsk"
  algorithm = "rsasha256"
  bits      = 3072`),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionDestroyBeforeCreate)},
				},
				Check: checkFakeCryptoKeys(t, fake, "example.com.", "256/8/3072 active=false published=true"),
			},
			{
				ResourceName:      "pdns_dnssec_key.k",
				ImportState:       true,
				ImportStateIdFunc: importStateID("pdns_dnssec_key.k"),
				ImportStateVerify: true,
			},
		},
	})
}

func importStateID(name string) tfresource.ImportStateIdFunc {
	return func(s *terraform.State) (string, error) {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return "", fmt.Errorf("%s not in state", name)
		}
		return rs.Primary.ID, nil
	}
}

// An imported key gets the canonical algorithm name and, for a flags-257
// key, the key type PowerDNS reports; a config with another spelling or with
// ksk instead of csk then only updates the state.
func TestDNSSECKeyResourceImport(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	client := pdns_client.NewPDNSClient(fake.client, fake.srv.URL, "localhost", fakeAPIKey)
	key := mustCreateCryptoKey(t, client, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "ksk", Active: true, Published: true, Algorithm: "ecdsa256"})
	config := dnssecKeyConfig(fake, `
  key_type  = "ksk"
  algorithm = "ecdsa256"
  active    = true`)

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config:             config,
				ResourceName:       "pdns_dnssec_key.k",
				ImportState:        true,
				ImportStateId:      "example.com/" + strconv.Itoa(key.ID),
				ImportStatePersist: true,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 {
						return fmt.Errorf("imported %d resources", len(states))
					}
					want := map[string]string{
						"id":        "example.com./" + strconv.Itoa(key.ID),
						"zone":      "example.com.",
						"key_type":  "csk",
						"algorithm": "ecdsap256sha256",
						"bits":      "256",
						"active":    "true",
						"published": "true",
						"dnskey":    key.DNSKey,
					}
					for k, v := range want {
						if got := states[0].Attributes[k]; got != v {
							return fmt.Errorf("%s = %q, want %q", k, got, v)
						}
					}
					return nil
				},
			},
			{
				Config: config,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue("pdns_dnssec_key.k", tfjsonpath.New("key_id"), knownvalue.Int64Exact(int64(key.ID))),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "key_type", "ksk"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "algorithm", "ecdsa256"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "key_id", strconv.Itoa(key.ID)),
				),
			},
		},
	})
}

func TestDNSSECKeyResourceImportInvalidID(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")

	for _, id := range []string{"example.com.", "example.com./", "/1", "example.com./-1", "example.com./+1", "example.com./x"} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			tfresource.UnitTest(t, tfresource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []tfresource.TestStep{{
					Config:        dnssecKeyConfig(fake, `key_type = "ksk"`+"\n"+`algorithm = "ecdsa256"`),
					ResourceName:  "pdns_dnssec_key.k",
					ImportState:   true,
					ImportStateId: id,
					ExpectError:   regexp.MustCompile(`Invalid import ID`),
				}},
			})
		})
	}
}

func TestParseDNSSECKeyID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		id       string
		wantZone string
		wantKey  int
		wantErr  bool
	}{
		{id: "example.com./3", wantZone: "example.com.", wantKey: 3},
		{id: "example.com/3", wantZone: "example.com.", wantKey: 3},
		{id: "./0", wantZone: ".", wantKey: 0},
		{id: "0/26.2.0.192.in-addr.arpa./12", wantZone: "0/26.2.0.192.in-addr.arpa.", wantKey: 12},
		{id: "example.com./007", wantZone: "example.com.", wantKey: 7},
		{id: "example.com.", wantErr: true},
		{id: "example.com./", wantErr: true},
		{id: "/3", wantErr: true},
		{id: "example.com./-3", wantErr: true},
		{id: "example.com./+3", wantErr: true},
		{id: "example.com./3a", wantErr: true},
		// Not in the import test: OpenTofu >= 1.13 trims the id on the command line.
		{id: "example.com./3 ", wantErr: true},
		{id: "example.com./ 3", wantErr: true},
		{id: "example.com./99999999999999999999", wantErr: true},
	}
	for _, tt := range tests {
		zone, key, err := parseDNSSECKeyID(tt.id)
		if (err != nil) != tt.wantErr || zone != tt.wantZone || key != tt.wantKey {
			t.Errorf("parseDNSSECKeyID(%q) = %q, %d, %v; want %q, %d, error %t", tt.id, zone, key, err, tt.wantZone, tt.wantKey, tt.wantErr)
		}
	}
}

// Two active keys of one algorithm split it into a KSK and a ZSK; the ZSK
// has no DS then. Other keys' changes reach the state on refresh, without a
// plan.
func TestDNSSECKeyResourceKSKAndZSK(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	fake.mutate(func(f *fakePDNS) { f.zones["example.com"].metadata["PUBLISH-CDS"] = []string{"2"} })
	config := fake.providerConfig() + `
resource "pdns_dnssec_key" "ksk" {
  zone      = "example.com."
  key_type  = "ksk"
  algorithm = "ecdsa256"
  active    = true
}

resource "pdns_dnssec_key" "zsk" {
  zone      = "example.com."
  key_type  = "zsk"
  algorithm = "ecdsa256"
  active    = true
  depends_on = [pdns_dnssec_key.ksk]
}
`

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config: config,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: config,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.ksk", "server_key_type", "ksk"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.ksk", "ds.#", "2"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.ksk", "cds.#", "1"),
					tfresource.TestMatchResourceAttr("pdns_dnssec_key.ksk", "cds.0", regexp.MustCompile(`^\d+ 13 2 `)),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.zsk", "server_key_type", "zsk"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.zsk", "ds.#", "0"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.zsk", "cds.#", "0"),
				),
			},
			{
				// Deactivating the ZSK makes both csk again; the ZSK's
				// computed attributes are unknown in the plan.
				Config: strings.Replace(config, "active    = true\n  depends_on", "active    = false\n  depends_on", 1),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("pdns_dnssec_key.zsk", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("pdns_dnssec_key.ksk", plancheck.ResourceActionNoop),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.zsk", "server_key_type", "csk"),
					tfresource.TestCheckResourceAttr("pdns_dnssec_key.zsk", "ds.#", "2"),
					checkFakeCryptoKeys(t, fake, "example.com.",
						"257/13/256 active=true published=true",
						"256/13/256 active=false published=true"),
				),
			},
		},
	})
}

func TestDNSSECKeyResourceDrift(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.reuseCryptoKeyIDs = true
	fake.addZone("example.com.")
	config := dnssecKeyConfig(fake, `
  key_type  = "csk"
  algorithm = "ed25519"
  active    = true`)
	setActive := func(active bool) func() {
		return func() {
			fake.mutate(func(f *fakePDNS) {
				for _, k := range f.zones["example.com"].cryptoKeys {
					k.active = active
				}
			})
		}
	}
	var otherMaterial string

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{Config: config},
			{
				// Deactivated out of band: activated again in place.
				PreConfig: setActive(false),
				Config:    config,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionUpdate)},
				},
				Check: checkFakeCryptoKeys(t, fake, "example.com.", "257/15/256 active=true published=true"),
			},
			{
				// Deleted out of band and its id given to another key:
				// removed from state and created anew; the other key is
				// left alone.
				PreConfig: func() {
					fake.mutate(func(f *fakePDNS) {
						z := f.zones["example.com"]
						z.cryptoKeys[0].material = "another key"
					})
					z, _ := fake.zone("example.com.")
					otherMaterial = z.cryptoKeys[0].material
				},
				Config: config,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionCreate)},
				},
				Check: func(*terraform.State) error {
					keys := fakeCryptoKeys(t, fake, "example.com.")
					if len(keys) != 2 || keys[0].material != otherMaterial {
						return fmt.Errorf("keys = %+v, want the other key and a new one", keys)
					}
					return nil
				},
			},
			{
				// Deleted out of band: created anew.
				PreConfig: func() {
					fake.mutate(func(f *fakePDNS) { f.zones["example.com"].cryptoKeys = f.zones["example.com"].cryptoKeys[:1] })
				},
				Config: config,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionCreate)},
				},
				Check: checkFakeCryptoKeys(t, fake, "example.com.",
					"257/15/256 active=true published=true",
					"257/15/256 active=true published=true"),
			},
			{
				// Zone deleted out of band: removed from state, and the
				// create fails.
				PreConfig: func() {
					fake.mutate(func(f *fakePDNS) { delete(f.zones, "example.com") })
				},
				Config:      config,
				ExpectError: regexp.MustCompile(`Zone not found`),
			},
		},
	})
}

// A key that is replaced on the server (its id reused) when Terraform
// destroys it without a refresh is not deleted.
func TestDNSSECKeyResourceDeleteReusedID(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	r, providerData := newTestDNSSECKeyResource(fake)
	ctx := context.Background()

	key := mustCreateCryptoKey(t, providerData.pdnsClient, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "zsk", Algorithm: "ecdsa256"})
	state := dnssecKeyModel("example.com.", key)
	state.DNSKey = types.StringValue("256 3 13 other")

	diags := callDNSSECKeyDelete(t, r, state)
	if diags.HasError() || !hasWarning(diags, "DNSSEC key not deleted") {
		t.Errorf("diags = %v", diags)
	}
	if keys := fakeCryptoKeys(t, fake, "example.com."); len(keys) != 1 {
		t.Errorf("keys = %+v, want the key kept", keys)
	}

	// The same for an update.
	var resp resource.UpdateResponse
	resp.State = tfsdk.State{Schema: dnssecKeySchema(t, r)}
	plan := state
	plan.Active = types.BoolValue(true)
	r.Update(ctx, resource.UpdateRequest{Plan: planOf(t, r, plan), State: stateOf(t, r, state)}, &resp)
	if !hasError(resp.Diagnostics, "DNSSEC key replaced") {
		t.Errorf("diags = %v", resp.Diagnostics)
	}
	if keys := fakeCryptoKeys(t, fake, "example.com."); keys[0].active {
		t.Errorf("keys = %+v, want the key unchanged", keys)
	}

	// And for an update that only changes the state (another spelling of
	// the algorithm), which would otherwise take over the other key.
	resp = resource.UpdateResponse{State: tfsdk.State{Schema: dnssecKeySchema(t, r)}}
	plan = state
	plan.Algorithm = types.StringValue("ecdsap256sha256")
	r.Update(ctx, resource.UpdateRequest{Plan: planOf(t, r, plan), State: stateOf(t, r, state)}, &resp)
	if !hasError(resp.Diagnostics, "DNSSEC key replaced") {
		t.Errorf("diags = %v", resp.Diagnostics)
	}
}

// Deleting or deactivating the only active key of a zone warns.
func TestDNSSECKeyResourceLastActiveKeyWarning(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	r, providerData := newTestDNSSECKeyResource(fake)
	client := providerData.pdnsClient
	ctx := context.Background()

	a := mustCreateCryptoKey(t, client, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "csk", Active: true, Published: true, Algorithm: "ecdsa256"})
	b := mustCreateCryptoKey(t, client, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "csk", Active: true, Published: true, Algorithm: "ecdsa256"})
	inactive := mustCreateCryptoKey(t, client, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "zsk", Published: true, Algorithm: "ecdsa256"})

	// Another key is active: no warning.
	if diags := callDNSSECKeyDelete(t, r, dnssecKeyModel("example.com.", a)); diags.HasError() || len(diags) != 0 {
		t.Errorf("delete with another active key: %v", diags)
	}

	// An inactive key: no warning.
	if diags := callDNSSECKeyDelete(t, r, dnssecKeyModel("example.com.", inactive)); diags.HasError() || len(diags) != 0 {
		t.Errorf("delete of an inactive key: %v", diags)
	}

	// Deactivating the last one warns.
	state := dnssecKeyModel("example.com.", b)
	plan := state
	plan.Active = types.BoolValue(false)
	resp := resource.UpdateResponse{State: tfsdk.State{Schema: dnssecKeySchema(t, r)}}
	r.Update(ctx, resource.UpdateRequest{Plan: planOf(t, r, plan), State: stateOf(t, r, state)}, &resp)
	if resp.Diagnostics.HasError() || !hasWarning(resp.Diagnostics, "Zone no longer signed") {
		t.Errorf("deactivate the last active key: %v", resp.Diagnostics)
	}

	// Activate it again and delete it: warns.
	if err := client.UpdateCryptoKey(ctx, "example.com.", b.ID, true, true); err != nil {
		t.Fatal(err)
	}
	if diags := callDNSSECKeyDelete(t, r, state); diags.HasError() || !hasWarning(diags, "Zone no longer signed") {
		t.Errorf("delete the last active key: %v", diags)
	}
	if keys := fakeCryptoKeys(t, fake, "example.com."); len(keys) != 0 {
		t.Errorf("keys = %+v, want none", keys)
	}

	// Gone already, or the zone gone: no error.
	if diags := callDNSSECKeyDelete(t, r, state); len(diags) != 0 {
		t.Errorf("delete a deleted key: %v", diags)
	}
	fake.mutate(func(f *fakePDNS) { delete(f.zones, "example.com") })
	if diags := callDNSSECKeyDelete(t, r, state); len(diags) != 0 {
		t.Errorf("delete in a deleted zone: %v", diags)
	}
}

// A pre-signed zone is not rectified, without a diagnostic; another rectify
// failure is a warning.
func TestDNSSECKeyResourceRectify(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	fake.mutate(func(f *fakePDNS) { f.zones["example.com"].metadata["PRESIGNED"] = []string{"1"} })
	config := dnssecKeyConfig(fake, `
  key_type  = "csk"
  algorithm = "ecdsa256"`)

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{{
			Config: config,
			Check:  checkFakeCryptoKeys(t, fake, "example.com.", "257/13/256 active=false published=true"),
		}},
	})

	r, _ := newTestDNSSECKeyResource(fake)
	fake.mutate(func(f *fakePDNS) {
		f.reject = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/rectify") }
	})
	var diags diag.Diagnostics
	r.rectify(context.Background(), &diags, "example.com.")
	if diags.HasError() || !hasWarning(diags, "Zone not rectified") {
		t.Errorf("diags = %v", diags)
	}
}

// Replacing an active key warns at plan time; an inactive one or an
// in-place change does not.
func TestDNSSECKeyResourceReplaceWarning(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	r, _ := newTestDNSSECKeyResource(fake)
	ctx := context.Background()

	state := DNSSECKeyResourceModel{
		ID: types.StringValue("example.com./1"), Zone: types.StringValue("example.com."), KeyType: types.StringValue("ksk"),
		Algorithm: types.StringValue("ecdsa256"), Bits: types.Int64Value(256), Active: types.BoolValue(true), Published: types.BoolValue(true),
		KeyID: types.Int64Value(1), Flags: types.Int64Value(257), DNSKey: types.StringValue("257 3 13 x"), ServerKeyType: types.StringValue("csk"),
		DS: stringList(nil), CDS: stringList(nil),
	}

	tests := map[string]struct {
		change func(m *DNSSECKeyResourceModel)
		want   string
	}{
		"in place":          {func(m *DNSSECKeyResourceModel) { m.Active = types.BoolValue(false) }, ""},
		"csk":               {func(m *DNSSECKeyResourceModel) { m.KeyType = types.StringValue("csk") }, ""},
		"algorithm alias":   {func(m *DNSSECKeyResourceModel) { m.Algorithm = types.StringValue("ECDSAP256SHA256") }, ""},
		"zsk":               {func(m *DNSSECKeyResourceModel) { m.KeyType = types.StringValue("zsk") }, "key_type"},
		"algorithm":         {func(m *DNSSECKeyResourceModel) { m.Algorithm = types.StringValue("ed25519") }, "algorithm"},
		"unknown algorithm": {func(m *DNSSECKeyResourceModel) { m.Algorithm = types.StringUnknown() }, "algorithm"},
		"zone and algorithm": {func(m *DNSSECKeyResourceModel) {
			m.Zone = types.StringValue("example.org.")
			m.Algorithm = types.StringValue("ed448")
		}, "zone, algorithm"},
		"bits": {func(m *DNSSECKeyResourceModel) { m.Bits = types.Int64Value(384) }, "bits"},
		"zone": {func(m *DNSSECKeyResourceModel) { m.Zone = types.StringValue("example.org.") }, "zone"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			plan := state
			tt.change(&plan)
			resp := resource.ModifyPlanResponse{Plan: planOf(t, r, plan)}
			r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: stateOf(t, r, state), Plan: planOf(t, r, plan), Config: configOf(t, r, plan)}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			if tt.want == "" {
				if len(resp.Diagnostics) != 0 {
					t.Errorf("diags = %v, want none", resp.Diagnostics)
				}
				return
			}
			if !hasWarning(resp.Diagnostics, "Replacing an active DNSSEC key") || !strings.Contains(resp.Diagnostics[0].Detail(), "The change of "+tt.want+" replaces") {
				t.Errorf("diags = %v, want a warning about %s", resp.Diagnostics, tt.want)
			}
		})
	}

	// An inactive key is replaced without a warning, as is a key on destroy.
	inactive := state
	inactive.Active = types.BoolValue(false)
	plan := inactive
	plan.Zone = types.StringValue("example.org.")
	resp := resource.ModifyPlanResponse{Plan: planOf(t, r, plan)}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{State: stateOf(t, r, inactive), Plan: planOf(t, r, plan), Config: configOf(t, r, plan)}, &resp)
	if len(resp.Diagnostics) != 0 {
		t.Errorf("inactive key: diags = %v", resp.Diagnostics)
	}
}

func TestDNSSECKeyResourceValidation(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)

	tests := map[string]struct {
		body    string
		wantErr string
	}{
		"no dot":            {`key_type = "ksk"` + "\n" + `algorithm = "ecdsa256"`, ``},
		"bad key type":      {`key_type = "KSK"` + "\n" + `algorithm = "ecdsa256"`, `Invalid Attribute Value Match`},
		"bad algorithm":     {`key_type = "ksk"` + "\n" + `algorithm = "13"`, `Invalid Attribute Value Match`},
		"gost":              {`key_type = "ksk"` + "\n" + `algorithm = "ecc-gost"`, `Invalid Attribute Value Match`},
		"no algorithm":      {`key_type = "ksk"`, `Missing key arguments`},
		"rsa without bits":  {`key_type = "ksk"` + "\n" + `algorithm = "RSASHA256"`, `Missing key size`},
		"bits for ecdsa":    {`key_type = "ksk"` + "\n" + `algorithm = "ecdsa256"` + "\n" + `bits = 256`, `Key size not allowed`},
		"bits out of range": {`key_type = "ksk"` + "\n" + `algorithm = "rsasha512"` + "\n" + `bits = 512`, `Invalid Attribute Value`},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			config := dnssecKeyConfig(fake, tt.body)
			wantErr := tt.wantErr
			if name == "no dot" {
				config = strings.Replace(config, `"example.com."`, `"example.com"`, 1)
				wantErr = `Name must end with a dot`
			}
			tfresource.UnitTest(t, tfresource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []tfresource.TestStep{{
					Config:      config,
					PlanOnly:    true,
					ExpectError: regexp.MustCompile(wantErr),
				}},
			})
		})
	}
}

// An error of PowerDNS on create is reported, here a missing zone.
func TestDNSSECKeyResourceServerError(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{{
			Config:      dnssecKeyConfig(fake, `key_type = "ksk"`+"\n"+`algorithm = "ecdsa256"`),
			ExpectError: regexp.MustCompile(`Zone not found`),
		}},
	})
}

func TestSameDNSSECAlgorithm(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"ecdsa256", "ECDSAP256SHA256", true},
		{"ecdsap256sha256", "ecdsa256", true},
		{"ECDSA384", "ecdsap384sha384", true},
		{"ed25519", "ED25519", true},
		{"rsasha1", "RSASHA1-NSEC3-SHA1", false},
		{"ecdsa256", "ecdsa384", false},
		{"rsamd5", "RSAMD5", true},
		{"", "ED25519", false},
	} {
		if got := sameDNSSECAlgorithm(tt.a, tt.b); got != tt.want {
			t.Errorf("sameDNSSECAlgorithm(%q, %q) = %t, want %t", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestKeyTypeForFlags(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		prior, server string
		flags         int
		want          string
	}{
		{"ksk", "csk", 257, "ksk"},
		{"csk", "ksk", 257, "csk"},
		{"zsk", "csk", 256, "zsk"},
		{"", "csk", 257, "csk"},
		{"", "ksk", 257, "ksk"},
		{"", "csk", 256, "zsk"},
		{"zsk", "csk", 257, "csk"},
		{"ksk", "zsk", 256, "zsk"},
	} {
		if got := keyTypeForFlags(tt.prior, tt.flags, tt.server); got != tt.want {
			t.Errorf("keyTypeForFlags(%q, %d, %q) = %q, want %q", tt.prior, tt.flags, tt.server, got, tt.want)
		}
	}
}

// Helpers to call the resource's methods directly, for the diagnostics the
// test framework does not expose (warnings).

func newTestDNSSECKeyResource(fake *fakePDNS) (*DNSSECKeyResource, *PDNSProviderData) {
	providerData := &PDNSProviderData{pdnsClient: pdns_client.NewPDNSClient(fake.client, fake.srv.URL, "localhost", fakeAPIKey)}
	return &DNSSECKeyResource{providerData: providerData}, providerData
}

func dnssecKeySchema(t *testing.T, r *DNSSECKeyResource) schema.Schema {
	t.Helper()
	var resp resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &resp)
	return resp.Schema
}

func dnssecKeyModel(zone string, k pdns_client.CryptoKey) DNSSECKeyResourceModel {
	m := DNSSECKeyResourceModel{KeyType: types.StringValue(k.KeyType), Algorithm: types.StringValue(k.Algorithm)}
	m.Zone = types.StringValue(zone)
	m.setFromServer(zone, k)
	return m
}

func stateOf(t *testing.T, r *DNSSECKeyResource, m DNSSECKeyResourceModel) tfsdk.State {
	t.Helper()
	s := tfsdk.State{Schema: dnssecKeySchema(t, r)}
	if diags := s.Set(context.Background(), &m); diags.HasError() {
		t.Fatal(diags)
	}
	return s
}

func planOf(t *testing.T, r *DNSSECKeyResource, m DNSSECKeyResourceModel) tfsdk.Plan {
	t.Helper()
	p := tfsdk.Plan{Schema: dnssecKeySchema(t, r)}
	if diags := p.Set(context.Background(), &m); diags.HasError() {
		t.Fatal(diags)
	}
	return p
}

// configOf returns a config with the values of m.
func configOf(t *testing.T, r *DNSSECKeyResource, m DNSSECKeyResourceModel) tfsdk.Config {
	t.Helper()
	p := planOf(t, r, m)
	return tfsdk.Config(p)
}

func callDNSSECKeyDelete(t *testing.T, r *DNSSECKeyResource, m DNSSECKeyResourceModel) diag.Diagnostics {
	t.Helper()
	resp := resource.DeleteResponse{State: stateOf(t, r, m)}
	r.Delete(context.Background(), resource.DeleteRequest{State: stateOf(t, r, m)}, &resp)
	return resp.Diagnostics
}

func hasWarning(diags diag.Diagnostics, summary string) bool {
	return slices.ContainsFunc(diags.Warnings(), func(d diag.Diagnostic) bool { return d.Summary() == summary })
}

func hasError(diags diag.Diagnostics, summary string) bool {
	return slices.ContainsFunc(diags.Errors(), func(d diag.Diagnostic) bool { return d.Summary() == summary })
}

// recordingTransport records the method, path and body of every request
// and calls beforePost, if set, before it sends a cryptokey POST.
type recordingTransport struct {
	next       http.RoundTripper
	mu         *sync.Mutex
	requests   *[]string
	beforePost func()
}

func (rt recordingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	rt.mu.Lock()
	*rt.requests = append(*rt.requests, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
	rt.mu.Unlock()
	if rt.beforePost != nil && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cryptokeys") {
		rt.beforePost()
	}
	return rt.next.RoundTrip(r)
}

// generatePlan is the plan of a new generated key.
func generatePlan(keyType, algorithm string, active, published bool) DNSSECKeyResourceModel {
	return DNSSECKeyResourceModel{
		Zone: types.StringValue("example.com."), KeyType: types.StringValue(keyType), Algorithm: types.StringValue(algorithm),
		Bits: types.Int64Null(), Active: types.BoolValue(active), Published: types.BoolValue(published),
		ID: types.StringUnknown(), KeyID: types.Int64Unknown(), Flags: types.Int64Unknown(), DNSKey: types.StringUnknown(),
		ServerKeyType: types.StringUnknown(), DS: types.ListUnknown(types.StringType), CDS: types.ListUnknown(types.StringType),
		PrivateKeyWO: types.StringNull(), PrivateKeyWOVersion: types.Int64Null(),
	}
}

// A generated key is created inactive and unpublished and only then gets
// the planned active and published, so that a key PowerDNS created for a
// POST that failed is never used. Such a key is found and deleted; other
// new keys are left alone.
func TestDNSSECKeyGenerateUnconfirmedCreate(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		cancel, reject, lose bool
		// before creates keys before the resource does, foreign while its
		// POST is on the way.
		before, foreign []pdns_client.CryptoKeyCreate
		// bits, if set, generates an RSA key of that size instead of
		// ECDSA.
		bits     int64
		wantWarn string
		wantKeys []string
	}{
		"success":         {wantKeys: []string{"257/13/256 active=true published=true"}},
		"response lost":   {lose: true, wantWarn: "Incomplete key generation removed"},
		"apply cancelled": {lose: true, cancel: true, wantWarn: "Incomplete key generation removed"},
		"older key left alone": {
			lose:     true,
			before:   []pdns_client.CryptoKeyCreate{{KeyType: "csk", Algorithm: "ecdsa256"}},
			wantWarn: "Incomplete key generation removed",
			wantKeys: []string{"257/13/256 active=false published=false"},
		},
		"other new keys left alone": {
			lose: true,
			foreign: []pdns_client.CryptoKeyCreate{
				{KeyType: "zsk", Algorithm: "ecdsa256"},
				{KeyType: "csk", Algorithm: "ed25519"},
				{KeyType: "csk", Algorithm: "ecdsa256", Published: true},
			},
			wantWarn: "Incomplete key generation removed",
			wantKeys: []string{"256/13/256 active=false published=false", "257/15/256 active=false published=false", "257/13/256 active=false published=true"},
		},
		"RSA keys of other sizes left alone": {
			lose:     true,
			bits:     2048,
			foreign:  []pdns_client.CryptoKeyCreate{{KeyType: "csk", Algorithm: "rsasha256", Bits: 1024}},
			wantWarn: "Incomplete key generation removed",
			wantKeys: []string{"257/8/1024 active=false published=false"},
		},
		"rejected": {reject: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			fake.addZone("example.com.")
			r, providerData := newTestDNSSECKeyResource(fake)
			for _, k := range tt.before {
				mustCreateCryptoKey(t, providerData.pdnsClient, "example.com.", k)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var mu sync.Mutex
			var requests []string
			var transport http.RoundTripper = recordingTransport{next: fake.client.Transport, mu: &mu, requests: &requests, beforePost: func() {
				for _, k := range tt.foreign {
					mustCreateCryptoKey(t, pdns_client.NewPDNSClient(fake.client, fake.srv.URL, "localhost", fakeAPIKey), "example.com.", k)
				}
			}}
			if tt.lose {
				lost := lostResponseTransport{next: transport}
				if tt.cancel {
					lost.cancel = cancel
				}
				transport = lost
			}
			if tt.reject {
				fake.reject = func(r *http.Request) bool { return r.Method == http.MethodPost }
			}
			providerData.pdnsClient = pdns_client.NewPDNSClient(&http.Client{Transport: transport}, fake.srv.URL, "localhost", fakeAPIKey)

			plan := generatePlan("csk", "ecdsa256", true, true)
			if tt.bits != 0 {
				plan.Algorithm, plan.Bits = types.StringValue("rsasha256"), types.Int64Value(tt.bits)
			}
			schema := dnssecKeySchema(t, r)
			resp := resource.CreateResponse{State: tfsdk.State{Schema: schema, Raw: tftypes.NewValue(schema.Type().TerraformType(ctx), nil)}}
			r.Create(ctx, resource.CreateRequest{Plan: planOf(t, r, plan), Config: configOf(t, r, plan)}, &resp)

			if resp.Diagnostics.HasError() != (name != "success") {
				t.Fatalf("diags = %v", resp.Diagnostics)
			}
			if tt.wantWarn == "" && len(resp.Diagnostics.Warnings()) != 0 || tt.wantWarn != "" && !hasWarning(resp.Diagnostics, tt.wantWarn) {
				t.Errorf("diags = %v, want warning %q", resp.Diagnostics, tt.wantWarn)
			}
			var got []string
			for _, k := range fakeCryptoKeys(t, fake, "example.com.") {
				got = append(got, fmt.Sprintf("%d/%d/%d active=%t published=%t", k.flags, k.algorithm, k.bits, k.active, k.published))
			}
			if !slices.Equal(got, tt.wantKeys) {
				t.Errorf("keys = %q, want %q", got, tt.wantKeys)
			}
			mu.Lock()
			defer mu.Unlock()
			checkGenerateRequests(t, requests, name == "success")
		})
	}
}

// checkGenerateRequests asserts that the key was created inactive and
// unpublished and, if created, then activated and published.
func checkGenerateRequests(t *testing.T, requests []string, created bool) {
	t.Helper()
	post := slices.IndexFunc(requests, func(r string) bool { return strings.HasPrefix(r, "POST ") })
	if post < 0 || !strings.Contains(requests[post], `"active":false`) || !strings.Contains(requests[post], `"published":false`) {
		t.Errorf("POST not inactive and unpublished: %q", requests)
		return
	}
	if created && !slices.ContainsFunc(requests[post:], func(r string) bool {
		return strings.HasPrefix(r, "PUT ") && strings.Contains(r, "/cryptokeys/") && strings.Contains(r, `"active":true`) && strings.Contains(r, `"published":true`)
	}) {
		t.Errorf("no PUT of the planned flags: %q", requests)
	}
}
