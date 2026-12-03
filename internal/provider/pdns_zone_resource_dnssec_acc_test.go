package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

// checkZoneDNSSECSettings asserts the DNSSEC settings PowerDNS reports for a
// zone.
func (e *accEnv) checkZoneDNSSECSettings(zone string, dnssec bool, nsec3param string, nsec3narrow, apiRectify bool) resource.TestCheckFunc {
	return func(*terraform.State) error {
		z, err := e.client.GetZone(context.Background(), zone, false, "")
		if err != nil {
			return err
		}
		rectify := z.APIRectify != nil && *z.APIRectify
		if z.Dnssec != dnssec || z.Nsec3Param != nsec3param || z.Nsec3Narrow != nsec3narrow || rectify != apiRectify {
			return fmt.Errorf("zone %s: dnssec=%t nsec3param=%q nsec3narrow=%t api_rectify=%t, want %t %q %t %t",
				zone, z.Dnssec, z.Nsec3Param, z.Nsec3Narrow, rectify, dnssec, nsec3param, nsec3narrow, apiRectify)
		}
		return nil
	}
}

// TestAccZoneResourceDNSSEC runs the DNSSEC settings of a zone through their
// lifecycle on a real server: dnssec = true adds PowerDNS's default key (one
// active ECDSA P-256 key with flags 257), NSEC3 is set, changed and switched
// back to NSEC, unset settings are left alone, and dnssec = false deletes
// the keys and resets NSEC3.
func TestAccZoneResourceDNSSEC(t *testing.T) {
	env := testAccPreCheck(t)
	zone := env.zoneName(t, "zone-dnssec")
	config := func(body string) string {
		return accZoneConfig(env, zone, `
  nameservers = [{ hostname = "ns1.example.net." }]
  soa         = { rname = "hostmaster" }
  `+body)
	}
	defaultKey := "257/ECDSAP256SHA256/256 active=true published=true"
	empty := resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             env.checkZoneGone(zone),
		Steps: []resource.TestStep{
			{
				Config:           config("dnssec = true\n  nsec3param = \"1 0 0 -\""),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "true"),
					resource.TestCheckResourceAttr("pdns_zone.z", "nsec3param", "1 0 0 -"),
					resource.TestCheckResourceAttr("pdns_zone.z", "nsec3narrow", "false"),
					env.checkCryptoKeys(zone, defaultKey),
					env.checkZoneDNSSECSettings(zone, true, "1 0 0 -", false, false),
				),
			},
			{
				// PowerDNS stores the salt in lower case.
				Config:           config("dnssec = true\n  nsec3param = \"1 1 0 ABCD\"\n  nsec3narrow = true\n  api_rectify = true"),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "nsec3param", "1 1 0 ABCD"),
					env.checkCryptoKeys(zone, defaultKey),
					env.checkZoneDNSSECSettings(zone, true, "1 1 0 abcd", true, true),
				),
			},
			{
				Config:           config("dnssec = true\n  nsec3param = \"\"\n  api_rectify = false"),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "nsec3narrow", "false"),
					env.checkZoneDNSSECSettings(zone, true, "", false, false),
				),
			},
			{
				Config:           config("dnssec = true\n  nsec3param = \"1 0 0 -\""),
				ConfigPlanChecks: empty,
				Check:            env.checkZoneDNSSECSettings(zone, true, "1 0 0 -", false, false),
			},
			{
				// Unset: nothing changes.
				Config: config(""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkCryptoKeys(zone, defaultKey),
					env.checkZoneDNSSECSettings(zone, true, "1 0 0 -", false, false),
				),
			},
			{
				Config:           config("dnssec = false"),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "nsec3param", ""),
					env.checkCryptoKeys(zone),
					env.checkZoneDNSSECSettings(zone, false, "", false, false),
				),
			},
		},
	})
}

// checkAPIRectifyMetadata asserts the API-RECTIFY metadata of a zone, which
// the zone reports as false also when it is not set (want "").
func (e *accEnv) checkAPIRectifyMetadata(zone, want string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		metadata, err := e.client.ListZoneMetadata(context.Background(), zone)
		if err != nil {
			return err
		}
		got := ""
		for _, md := range metadata {
			if md.Kind == "API-RECTIFY" && len(md.Metadata) > 0 {
				got = md.Metadata[0]
			}
		}
		if got != want {
			return fmt.Errorf("zone %s: API-RECTIFY = %q, want %q", zone, got, want)
		}
		return nil
	}
}

// TestAccZoneResourceAPIRectifyUnset checks that api_rectify = false is
// applied to a zone without API-RECTIFY metadata, which PowerDNS reports as
// api_rectify = false while default-api-rectify (yes) applies.
func TestAccZoneResourceAPIRectifyUnset(t *testing.T) {
	env := testAccPreCheck(t)
	zone := env.zoneName(t, "zone-rectify")
	config := func(body string) string {
		return accZoneConfig(env, zone, `
  nameservers = [{ hostname = "ns1.example.net." }]
  soa         = { rname = "hostmaster" }
  `+body)
	}
	empty := resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             env.checkZoneGone(zone),
		Steps: []resource.TestStep{
			{
				Config:           config(""),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("pdns_zone.z", "api_rectify"),
					env.checkAPIRectifyMetadata(zone, ""),
				),
			},
			{
				Config:           config("api_rectify = false"),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "api_rectify", "false"),
					env.checkAPIRectifyMetadata(zone, "0"),
				),
			},
		},
	})
}

// TestAccZoneResourceNSEC3NeedsSignedZone checks that nsec3param on an
// unsigned zone fails at plan time, so that PowerDNS does not create the
// zone and then refuse the parameters.
func TestAccZoneResourceNSEC3NeedsSignedZone(t *testing.T) {
	env := testAccPreCheck(t)
	zone := env.zoneName(t, "zone-nsec3")

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             env.checkZoneGone(zone),
		Steps: []resource.TestStep{{
			Config: accZoneConfig(env, zone, `
  nameservers = [{ hostname = "ns1.example.net." }]
  soa         = { rname = "hostmaster" }
  nsec3param  = "1 0 0 -"`),
			ExpectError: regexp.MustCompile(`NSEC3 on an unsigned zone`),
		}},
	})
}

// TestAccZoneResourceWithDNSSECKeys checks a zone without dnssec whose keys
// are managed by pdns_dnssec_key and outside Terraform: refreshing and
// changing the zone never deletes them, and NSEC3 can be added once a key is
// active.
func TestAccZoneResourceWithDNSSECKeys(t *testing.T) {
	env := testAccPreCheck(t)
	zone := env.zoneName(t, "zone-keys")
	config := func(body string) string {
		return accZoneConfig(env, zone, `
  nameservers = [{ hostname = "ns1.example.net." }]
  soa         = { rname = "hostmaster" }
  `+body) + `
resource "pdns_dnssec_key" "k" {
  zone      = pdns_zone.z.name
  key_type  = "csk"
  algorithm = "ed25519"
  active    = true
}
`
	}
	empty := resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
	managed := "257/ED25519/256 active=true published=true"
	external := "256/ECDSAP256SHA256/256 active=false published=true"

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             env.checkZoneGone(zone),
		Steps: []resource.TestStep{
			{
				Config:           config(""),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					// The zone was created before the key, its state is
					// refreshed by the next plan.
					env.checkZoneDNSSEC(zone, true),
					env.checkCryptoKeys(zone, managed),
				),
			},
			{
				// A key added outside Terraform, and NSEC3 added now that a
				// key is active.
				PreConfig: func() {
					if _, err := env.client.CreateCryptoKey(context.Background(), zone, pdns_client.CryptoKeyCreate{
						KeyType: "zsk", Algorithm: "ecdsa256", Published: true,
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config:           config(`nsec3param = "1 0 0 -"`),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkCryptoKeys(zone, managed, external),
					env.checkZoneDNSSECSettings(zone, true, "1 0 0 -", false, false),
				),
			},
			{
				Config:           config(`kind = "Master"`),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkZoneSettings(zone, "Master", true),
					env.checkCryptoKeys(zone, managed, external),
					env.checkZoneDNSSECSettings(zone, true, "1 0 0 -", false, false),
				),
			},
		},
	})
}

// TestAccZoneResourceDNSSECFalseWithKeys checks that a dnssec = false left
// over from earlier examples does not delete the keys of pdns_dnssec_key:
// the apply after the key is activated fails, and the key stays. Applying
// dnssec = true once allows unsigning the zone deliberately.
func TestAccZoneResourceDNSSECFalseWithKeys(t *testing.T) {
	env := testAccPreCheck(t)
	zone := env.zoneName(t, "zone-false-keys")
	zoneConfig := func(body string) string {
		return accZoneConfig(env, zone, `
  nameservers = [{ hostname = "ns1.example.net." }]
  soa         = { rname = "hostmaster" }
  `+body)
	}
	key := `
resource "pdns_dnssec_key" "k" {
  zone      = pdns_zone.z.name
  key_type  = "csk"
  algorithm = "ed25519"
  active    = true
}
`
	signedElsewhere := regexp.MustCompile(`dnssec = false would delete keys it did not add`)
	managed := "257/ED25519/256 active=true published=true"
	var keys []pdns_client.CryptoKey
	sameKeys := func(*terraform.State) error {
		got, err := env.client.ListCryptoKeys(context.Background(), zone)
		if err != nil {
			return err
		}
		if len(got) != 1 || len(keys) != 1 || got[0].ID != keys[0].ID || got[0].DNSKey != keys[0].DNSKey {
			return fmt.Errorf("keys of %s changed: %+v, before %+v", zone, got, keys)
		}
		return nil
	}

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             env.checkZoneGone(zone),
		Steps: []resource.TestStep{
			{
				Config: zoneConfig(`dnssec = false`),
				Check:  env.checkZoneDNSSEC(zone, false),
			},
			{
				// The key is created; the plan after the apply, which sees
				// the zone signed, would set dnssec = false (with a warning
				// that the apply fails).
				Config:             zoneConfig(`dnssec = false`) + key,
				ExpectNonEmptyPlan: true,
			},
			{
				PreConfig: func() {
					var err error
					if keys, err = env.client.ListCryptoKeys(context.Background(), zone); err != nil {
						t.Fatal(err)
					}
				},
				Config:      zoneConfig(`dnssec = false`) + key,
				ExpectError: signedElsewhere,
			},
			{
				Config: zoneConfig(``) + key,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkCryptoKeys(zone, managed),
					sameKeys,
				),
			},
			{
				// Recorded by an update that changes nothing.
				Config: zoneConfig(`dnssec = true`) + key,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: sameKeys,
			},
			{
				// Now dnssec = false unsigns the zone; the key is no longer
				// managed, so it is not created again.
				Config: zoneConfig(`dnssec = false`) + `
removed {
  from = pdns_dnssec_key.k
  lifecycle {
    destroy = false
  }
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkZoneDNSSEC(zone, false),
					env.checkCryptoKeys(zone),
				),
			},
		},
	})
}
