package provider

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	fwresource "github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

// checkCryptoKeys asserts the keys of a zone on the server as
// "flags/algorithm/bits active=.. published=..", ignoring their order.
func (e *accEnv) checkCryptoKeys(zone string, want ...string) func(*terraform.State) error {
	return func(*terraform.State) error {
		keys, err := e.client.ListCryptoKeys(context.Background(), zone)
		if err != nil {
			return err
		}
		got := make([]string, 0, len(keys))
		for _, k := range keys {
			got = append(got, fmt.Sprintf("%d/%s/%d active=%t published=%t", k.Flags, k.Algorithm, k.Bits, k.Active, k.Published))
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			return fmt.Errorf("keys of %s = %q, want %q", zone, got, want)
		}
		return nil
	}
}

// checkZoneDNSSEC asserts whether PowerDNS reports the zone as signed.
func (e *accEnv) checkZoneDNSSEC(zone string, want bool) func(*terraform.State) error {
	return func(*terraform.State) error {
		z, err := e.client.GetZone(context.Background(), zone, false, "")
		if err != nil {
			return err
		}
		if z.Dnssec != want {
			return fmt.Errorf("dnssec of %s = %t, want %t", zone, z.Dnssec, want)
		}
		return nil
	}
}

// checkDSDigest asserts that the ds list of a key has an entry with the
// SHA-256 digest (type 2), which every supported PowerDNS version returns.
func checkDSDigest(name, algorithm string) resource.TestCheckFunc {
	re := regexp.MustCompile(`^\d+ ` + algorithm + ` 2 [0-9a-f]{64}$`)
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not in state", name)
		}
		n, _ := strconv.Atoi(rs.Primary.Attributes["ds.#"])
		for i := range n {
			if re.MatchString(rs.Primary.Attributes["ds."+strconv.Itoa(i)]) {
				return nil
			}
		}
		return fmt.Errorf("%s has no SHA-256 DS for algorithm %s: %v", name, algorithm, rs.Primary.Attributes)
	}
}

func accDNSSECKeyConfig(env *accEnv, zone, zskBody string) string {
	return env.providerConfig() + fmt.Sprintf(`
resource "pdns_dnssec_key" "ksk" {
  zone      = %[1]q
  key_type  = "ksk"
  algorithm = "ecdsa256"
  active    = true
}

resource "pdns_dnssec_key" "zsk" {
  zone      = %[1]q
  key_type  = "zsk"
  algorithm = "ecdsap256sha256"
%[2]s
}

resource "pdns_dnssec_key" "rsa" {
  zone      = %[1]q
  key_type  = "zsk"
  algorithm = "rsasha256"
  bits      = 2048
  published = false
}
`, zone, zskBody)
}

func TestAccDNSSECKeyResource(t *testing.T) {
	env := testAccPreCheck(t)
	zone := env.createZone(t, "dnssec")

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy: resource.ComposeAggregateTestCheckFunc(
			env.checkCryptoKeys(zone),
			env.checkZoneDNSSEC(zone, false),
		),
		Steps: []resource.TestStep{
			{
				Config: accDNSSECKeyConfig(env, zone, `  active = true`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestMatchResourceAttr("pdns_dnssec_key.ksk", "id", regexp.MustCompile(`^`+regexp.QuoteMeta(zone)+`/\d+$`)),
					resource.TestCheckResourceAttr("pdns_dnssec_key.ksk", "flags", "257"),
					resource.TestCheckResourceAttr("pdns_dnssec_key.ksk", "bits", "256"),
					resource.TestMatchResourceAttr("pdns_dnssec_key.ksk", "dnskey", regexp.MustCompile(`^257 3 13 \S+$`)),
					resource.TestCheckResourceAttr("pdns_dnssec_key.zsk", "flags", "256"),
					resource.TestMatchResourceAttr("pdns_dnssec_key.zsk", "dnskey", regexp.MustCompile(`^256 3 13 \S+$`)),
					resource.TestCheckResourceAttr("pdns_dnssec_key.rsa", "bits", "2048"),
					resource.TestMatchResourceAttr("pdns_dnssec_key.rsa", "dnskey", regexp.MustCompile(`^256 3 8 \S+$`)),
					checkNoPrivateKey,
					env.checkCryptoKeys(zone,
						"257/ECDSAP256SHA256/256 active=true published=true",
						"256/ECDSAP256SHA256/256 active=true published=true",
						"256/RSASHA256/2048 active=false published=false"),
					env.checkZoneDNSSEC(zone, true),
				),
			},
			{
				// Refreshed: with an active KSK and ZSK of one algorithm,
				// PowerDNS reports them as ksk and zsk, and only the KSK
				// has a DS. The lone RSA key is a csk.
				Config: accDNSSECKeyConfig(env, zone, `  active = true`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_dnssec_key.ksk", "server_key_type", "ksk"),
					checkDSDigest("pdns_dnssec_key.ksk", "13"),
					resource.TestCheckResourceAttr("pdns_dnssec_key.ksk", "cds.#", "0"),
					resource.TestCheckResourceAttr("pdns_dnssec_key.zsk", "server_key_type", "zsk"),
					resource.TestCheckResourceAttr("pdns_dnssec_key.zsk", "ds.#", "0"),
					resource.TestCheckResourceAttr("pdns_dnssec_key.rsa", "server_key_type", "csk"),
				),
			},
			{
				// active and published change in place.
				Config: accDNSSECKeyConfig(env, zone, `  active    = false
  published = false`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("pdns_dnssec_key.zsk", plancheck.ResourceActionUpdate),
						plancheck.ExpectResourceAction("pdns_dnssec_key.ksk", plancheck.ResourceActionNoop),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_dnssec_key.zsk", "server_key_type", "csk"),
					env.checkCryptoKeys(zone,
						"257/ECDSAP256SHA256/256 active=true published=true",
						"256/ECDSAP256SHA256/256 active=false published=false",
						"256/RSASHA256/2048 active=false published=false"),
				),
			},
			{
				ResourceName:      "pdns_dnssec_key.zsk",
				ImportState:       true,
				ImportStateIdFunc: importStateID("pdns_dnssec_key.zsk"),
				ImportStateVerify: true,
			},
			{
				ResourceName:      "pdns_dnssec_key.rsa",
				ImportState:       true,
				ImportStateIdFunc: importStateID("pdns_dnssec_key.rsa"),
				ImportStateVerify: true,
			},
			{
				// Another algorithm replaces the key.
				Config: strings.Replace(accDNSSECKeyConfig(env, zone, `  active    = false
  published = false`), `"ecdsap256sha256"`, `"ed25519"`, 1),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("pdns_dnssec_key.zsk", plancheck.ResourceActionDestroyBeforeCreate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: env.checkCryptoKeys(zone,
					"257/ECDSAP256SHA256/256 active=true published=true",
					"256/ED25519/256 active=false published=false",
					"256/RSASHA256/2048 active=false published=false"),
			},
		},
	})
}

// A key deleted outside of Terraform is removed from state and created
// again; another key created meanwhile is left alone. On gsqlite3 that key
// gets the deleted key's id if it was the highest of the server (the tests
// share the server, so that is not certain here); the unit tests cover the
// reuse.
func TestAccDNSSECKeyResourceDrift(t *testing.T) {
	env := testAccPreCheck(t)
	zone := env.createZone(t, "dnssec-drift")
	ctx := context.Background()
	config := env.providerConfig() + fmt.Sprintf(`
resource "pdns_dnssec_key" "k" {
  zone      = %q
  key_type  = "csk"
  algorithm = "ed25519"
  active    = true
}
`, zone)
	var otherID int

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: config},
			{
				// Deactivated out of band: activated again.
				PreConfig: func() {
					keys, err := env.client.ListCryptoKeys(ctx, zone)
					if err != nil || len(keys) != 1 {
						t.Fatalf("keys = %v, %v", keys, err)
					}
					if err := env.client.UpdateCryptoKey(ctx, zone, keys[0].ID, false, true); err != nil {
						t.Fatal(err)
					}
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionUpdate)},
				},
				Check: env.checkCryptoKeys(zone, "257/ED25519/256 active=true published=true"),
			},
			{
				// Replaced out of band by another key.
				PreConfig: func() {
					keys, err := env.client.ListCryptoKeys(ctx, zone)
					if err != nil || len(keys) != 1 {
						t.Fatalf("keys = %v, %v", keys, err)
					}
					if err := env.client.DeleteCryptoKey(ctx, zone, keys[0].ID); err != nil {
						t.Fatal(err)
					}
					other, err := env.client.CreateCryptoKey(ctx, zone, pdns_client.CryptoKeyCreate{KeyType: "zsk", Published: true, Algorithm: "ed25519"})
					if err != nil {
						t.Fatal(err)
					}
					otherID = other.ID
					t.Logf("deleted key %d, the other key got id %d", keys[0].ID, other.ID)
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionCreate)},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkCryptoKeys(zone,
						"257/ED25519/256 active=true published=true",
						"256/ED25519/256 active=false published=true"),
					func(s *terraform.State) error {
						if id := s.RootModule().Resources["pdns_dnssec_key.k"].Primary.Attributes["key_id"]; id == strconv.Itoa(otherID) {
							return fmt.Errorf("key_id = %s, the other key's id", id)
						}
						return nil
					},
				),
			},
		},
		CheckDestroy: env.checkCryptoKeys(zone, "256/ED25519/256 active=false published=true"),
	})
}

// With pdns_zone without dnssec, the zone reports dnssec = true once a key
// is active and leaves the keys alone, also when the zone changes; the
// plans after the apply are empty.
func TestAccDNSSECKeyResourceWithZone(t *testing.T) {
	env := testAccPreCheck(t)
	zone := env.zoneName(t, "dnssec-zone")
	config := func(kind string) string {
		return env.providerConfig() + fmt.Sprintf(`
resource "pdns_zone" "z" {
  name        = %q
  kind        = %q
  nameservers = [{ hostname = "ns1.example.net." }]
  soa         = { rname = "hostmaster" }
}

resource "pdns_dnssec_key" "k" {
  zone      = pdns_zone.z.name
  key_type  = "csk"
  algorithm = "ecdsa256"
  active    = true
}
`, zone, kind)
	}
	key := "257/ECDSAP256SHA256/256 active=true published=true"

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             env.checkZoneGone(zone),
		Steps: []resource.TestStep{
			{
				Config: config("Native"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkZoneDNSSEC(zone, true),
					env.checkCryptoKeys(zone, key),
				),
			},
			{
				Config: config("Native"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					// Refreshed from the server, and left alone.
					resource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "true"),
					env.checkCryptoKeys(zone, key),
				),
			},
			{
				// A kind change does not send dnssec.
				Config: config("Master"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkZoneSettings(zone, "Master", true),
					env.checkCryptoKeys(zone, key),
				),
			},
		},
	})
}

// TestAccDNSSECKeyUnconfirmedCreate drops the answer to the create request
// of a generated and of an imported key, as a timeout after PowerDNS
// created the key would: Create finds the key it left behind (inactive and
// unpublished) and deletes it, and a key that was there before stays.
func TestAccDNSSECKeyUnconfirmedCreate(t *testing.T) {
	env := testAccPreCheck(t)
	t.Parallel()
	imported := newTestISCKey(t, 13)
	tests := map[string]struct {
		plan       DNSSECKeyResourceModel
		privateKey types.String
		wantWarn   string
	}{
		"generated": {generatePlan("csk", "ecdsa256", true, true), types.StringNull(), "Incomplete key generation removed"},
		"imported": {func() DNSSECKeyResourceModel {
			p := generatePlan("ksk", "", true, true)
			p.Algorithm, p.Bits, p.PrivateKeyWOVersion = types.StringUnknown(), types.Int64Unknown(), types.Int64Value(1)
			return p
		}(), types.StringValue(imported.text), "Incomplete import removed"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			zone := env.createZone(t, "unconfirmed-"+name)
			other := mustCreateCryptoKey(t, env.client, zone, pdns_client.CryptoKeyCreate{KeyType: "csk", Algorithm: "ecdsa256"})

			r := &DNSSECKeyResource{providerData: &PDNSProviderData{pdnsClient: pdns_client.NewPDNSClient(
				&http.Client{Transport: lostResponseTransport{next: http.DefaultTransport}}, env.endpoint, "localhost", env.apiKey)}}
			plan := tt.plan
			plan.Zone = types.StringValue(zone)
			config := plan
			config.PrivateKeyWO = tt.privateKey
			schema := dnssecKeySchema(t, r)
			resp := fwresource.CreateResponse{State: tfsdk.State{Schema: schema, Raw: tftypes.NewValue(schema.Type().TerraformType(ctx), nil)}}
			r.Create(ctx, fwresource.CreateRequest{Plan: planOf(t, r, plan), Config: configOf(t, r, config)}, &resp)

			if !resp.Diagnostics.HasError() || !hasWarning(resp.Diagnostics, tt.wantWarn) {
				t.Errorf("diags = %v, want an error and warning %q", resp.Diagnostics, tt.wantWarn)
			}
			keys, err := env.client.ListCryptoKeys(ctx, zone)
			if err != nil {
				t.Fatal(err)
			}
			if len(keys) != 1 || keys[0].ID != other.ID || keys[0].DNSKey != other.DNSKey {
				t.Errorf("keys = %+v, want only the key %d that was there before", keys, other.ID)
			}
		})
	}
}
