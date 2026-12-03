package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	tfresource "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

// zoneDNSSECBody is a zone configuration body with the given DNSSEC
// arguments.
func zoneDNSSECBody(dnssec string) string {
	return "\n  " + dnssec + `
  nameservers = [{ hostname = "ns1.example.net." }]
  soa         = { rname = "hostmaster" }`
}

// addActiveCryptoKey adds an active key to a zone of the fake, as a
// pdns_dnssec_key or pdnsutil would.
func addActiveCryptoKey(fake *fakePDNS, zone string) {
	fake.mutate(func(f *fakePDNS) {
		z := f.zones[fakeKey(zone)]
		f.addDefaultCryptoKey(z)
		z.cryptoKeys[len(z.cryptoKeys)-1].flags = 256
	})
}

// checkZoneKeys asserts the number of keys of a zone on the fake and
// whether it is signed.
func checkZoneKeys(fake *fakePDNS, zone string, keys int, secured bool) tfresource.TestCheckFunc {
	return func(*terraform.State) error {
		z, ok := fake.zone(zone)
		if !ok {
			return fmt.Errorf("zone %s does not exist", zone)
		}
		if len(z.cryptoKeys) != keys || z.secured() != secured {
			return fmt.Errorf("zone %s has %d keys, signed %t; want %d keys, signed %t", zone, len(z.cryptoKeys), z.secured(), keys, secured)
		}
		return nil
	}
}

// checkNoDNSSECSent asserts that no zone PUT carried dnssec.
func checkNoDNSSECSent(fake *fakePDNS, zone string) tfresource.TestCheckFunc {
	return func(*terraform.State) error {
		z, _ := fake.zone(zone)
		for _, put := range z.puts {
			if raw, ok := put["dnssec"]; ok {
				return fmt.Errorf("a PUT of zone %s sent dnssec = %s", zone, raw)
			}
		}
		return nil
	}
}

// checkLastPut asserts the body of the last zone PUT, as JSON.
func checkLastPut(fake *fakePDNS, zone, want string) tfresource.TestCheckFunc {
	return func(*terraform.State) error {
		z, _ := fake.zone(zone)
		if len(z.puts) == 0 {
			return fmt.Errorf("no PUT of zone %s", zone)
		}
		got, _ := json.Marshal(z.puts[len(z.puts)-1])
		if string(got) != want {
			return fmt.Errorf("last PUT of zone %s = %s, want %s", zone, got, want)
		}
		return nil
	}
}

func checkMetadata(fake *fakePDNS, zone, kind string, want ...string) tfresource.TestCheckFunc {
	return func(*terraform.State) error {
		z, _ := fake.zone(zone)
		if got := z.metadata[kind]; !slices.Equal(got, want) {
			return fmt.Errorf("metadata %s of %s = %q, want %q", kind, zone, got, want)
		}
		return nil
	}
}

// TestZoneResourceDNSSECUnmanaged checks that an unset dnssec is never
// sent: state written with the former default false gives an empty plan, a
// key activated outside the zone resource (pdns_dnssec_key) is kept, also
// when the kind changes, and only an explicit dnssec = false deletes keys.
func TestZoneResourceDNSSECUnmanaged(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				// State as provider versions with the default false wrote it.
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = false`)),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "false"),
					tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3param", ""),
					tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3narrow", "false"),
					// No API-RECTIFY metadata: default-api-rectify applies.
					tfresource.TestCheckNoResourceAttr("pdns_zone.z", "api_rectify"),
				),
			},
			{
				// The former default removed from the configuration.
				Config: zoneConfig(fake, zoneDNSSECBody(``)),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// A key activated elsewhere: refreshed, not undone.
				PreConfig: func() { addActiveCryptoKey(fake, zone) },
				Config:    zoneConfig(fake, zoneDNSSECBody(``)),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "true"),
					checkZoneKeys(fake, zone, 1, true),
				),
			},
			{
				// A kind change only sends the kind.
				Config: zoneConfig(fake, `kind = "Master"`+zoneDNSSECBody(``)),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					checkLastPut(fake, zone, `{"kind":"Master"}`),
					checkNoDNSSECSent(fake, zone),
					checkZoneKeys(fake, zone, 1, true),
				),
			},
			{
				// dnssec = true on a signed zone changes nothing on the
				// server; the update only records it (setAppliedDNSSEC).
				Config: zoneConfig(fake, `kind = "Master"`+zoneDNSSECBody(`dnssec = true`)),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate),
						plancheck.ExpectUnknownValue("pdns_zone.z", tfjsonpath.New("serial")),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					checkNoDNSSECSent(fake, zone),
					checkZoneKeys(fake, zone, 1, true),
				),
			},
			{
				// Only an explicit false deletes the keys.
				Config: zoneConfig(fake, `kind = "Master"`+zoneDNSSECBody(`dnssec = false`)),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "false"),
					checkLastPut(fake, zone, `{"dnssec":false}`),
					checkZoneKeys(fake, zone, 0, false),
				),
			},
		},
	})
}

// TestZoneResourceDNSSECFalseKeepsForeignKeys runs the case of a
// configuration that keeps the former default dnssec = false while
// pdns_dnssec_key signs the zone: the plan fails instead of deleting the
// keys, as it does after an import. dnssec = true, applied once, allows the
// deliberate unsign.
func TestZoneResourceDNSSECFalseKeepsForeignKeys(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."
	signedElsewhere := regexp.MustCompile(`dnssec = false would delete keys it did not add`)
	config := func(dnssec string) string { return zoneConfig(fake, zoneDNSSECBody(dnssec)) }

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config: config(`dnssec = false`),
				Check:  checkZoneKeys(fake, zone, 0, false),
			},
			{
				// A key of pdns_dnssec_key (or pdnsutil) signs the zone.
				PreConfig:   func() { addActiveCryptoKey(fake, zone) },
				Config:      config(`dnssec = false`),
				ExpectError: signedElsewhere,
			},
			{
				// Removed from state, the zone stays.
				Config: fake.providerConfig() + `
removed {
  from = pdns_zone.z
  lifecycle {
    destroy = false
  }
}
`,
				Check: checkZoneKeys(fake, zone, 1, true),
			},
			{
				// Imported, the zone has no record of dnssec either.
				Config: config(`dnssec = false`) + `
import {
  to = pdns_zone.z
  id = "` + zone + `"
}
`,
				ExpectError: signedElsewhere,
			},
			{
				Config: config(``) + `
import {
  to = pdns_zone.z
  id = "` + zone + `"
}
`,
				Check: checkZoneKeys(fake, zone, 1, true),
			},
			{
				Config: config(``),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: checkZoneKeys(fake, zone, 1, true),
			},
			{
				Config: config(`dnssec = true`),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					checkNoDNSSECSent(fake, zone),
					checkZoneKeys(fake, zone, 1, true),
				),
			},
			{
				Config: config(`dnssec = false`),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					checkLastPut(fake, zone, `{"dnssec":false}`),
					checkZoneKeys(fake, zone, 0, false),
				),
			},
			{
				// Unsigned by the provider, then signed by another key: the
				// guard holds again.
				PreConfig:   func() { addActiveCryptoKey(fake, zone) },
				Config:      config(`dnssec = false`),
				ExpectError: signedElsewhere,
			},
			{
				// Only known at apply: the update fails before it writes.
				Config: config(`dnssec = terraform_data.d.output`) + `
resource "terraform_data" "d" {
  input = false
}
`,
				ExpectError: signedElsewhere,
			},
			{
				Config: config(``),
				Check:  checkZoneKeys(fake, zone, 1, true),
			},
			{
				// Destroying is never refused, although the plan of the
				// refresh before it sees dnssec = false for the zone.
				Config:  config(`dnssec = false`),
				Destroy: true,
				Check: func(*terraform.State) error {
					if _, ok := fake.zone(zone); ok {
						return fmt.Errorf("zone %s still exists", zone)
					}
					return nil
				},
			},
		},
	})
}

// TestZoneResourceDNSSECSignedElsewherePlan checks the plan of dnssec for a
// signed zone the provider did not apply dnssec = true to.
func TestZoneResourceDNSSECSignedElsewherePlan(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.test.")
	r := &ZoneResource{providerData: newTestProviderData(fake)}
	signed := dnssecZoneModel(types.BoolValue(true), types.StringValue(""))
	signed.Serial = types.StringValue("2024010101")
	unsigned := dnssecZoneModel(types.BoolValue(false), types.StringValue(""))
	unsigned.Serial = signed.Serial

	// Only a warning, so that the plan of the refresh before a destroy does
	// not fail; Update refuses it (checkUpdateAtApply).
	_, warnings, errs := zoneModifyPlanApplied(t, r, signed, dnssecZoneModel(types.BoolValue(false), types.StringNull()), false)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "The zone example.test. is signed, but dnssec = true was not applied") || len(errs) != 0 {
		t.Errorf("dnssec = false: errors = %q, warnings = %q", errs, warnings)
	}
	plan, _, errs := zoneModifyPlanApplied(t, r, signed, dnssecZoneModel(types.BoolValue(true), types.StringNull()), false)
	if len(errs) != 0 || !plan.Serial.IsUnknown() {
		t.Errorf("dnssec = true: errors = %q, serial = %s, want unknown", errs, plan.Serial)
	}
	for name, tc := range map[string]struct {
		state  ZoneResourceModel
		config types.Bool
	}{
		"unset":           {signed, types.BoolNull()},
		"unknown":         {signed, types.BoolUnknown()},
		"unsigned, false": {unsigned, types.BoolValue(false)},
	} {
		plan, _, errs := zoneModifyPlanApplied(t, r, tc.state, dnssecZoneModel(tc.config, types.StringNull()), false)
		if len(errs) != 0 || plan.Serial.IsUnknown() {
			t.Errorf("%s: errors = %q, serial = %s", name, errs, plan.Serial)
		}
	}
	// Applied by the provider: dnssec = true plans nothing.
	if plan, _, errs := zoneModifyPlan(t, r, signed, dnssecZoneModel(types.BoolValue(true), types.StringNull())); len(errs) != 0 || plan.Serial.IsUnknown() {
		t.Errorf("applied dnssec = true: errors = %q, serial = %s", errs, plan.Serial)
	}
}

// mapPrivate is a privateData for tests.
type mapPrivate map[string][]byte

func (m mapPrivate) GetKey(_ context.Context, key string) ([]byte, diag.Diagnostics) {
	return m[key], nil
}

func (m mapPrivate) SetKey(_ context.Context, key string, value []byte) diag.Diagnostics {
	m[key] = value
	return nil
}

// TestZoneResourceDNSSECSignedElsewhereApply checks that Update refuses
// dnssec = false for a signed zone the provider did not apply dnssec = true
// to, which the plan only warns about.
func TestZoneResourceDNSSECSignedElsewhereApply(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	signed := dnssecZoneModel(types.BoolValue(true), types.StringValue(""))
	unsigned := dnssecZoneModel(types.BoolValue(false), types.StringValue(""))
	off, on := dnssecZoneModel(types.BoolValue(false), types.StringNull()), dnssecZoneModel(types.BoolValue(true), types.StringNull())
	for name, tc := range map[string]struct {
		private      mapPrivate
		state        ZoneResourceModel
		config       ZoneResourceModel
		wantRefusal  bool
		wantRecorded string
	}{
		"no record":                 {mapPrivate{}, signed, off, true, "false"},
		"recorded false":            {mapPrivate{privateDNSSECKey: []byte("false")}, signed, off, true, "false"},
		"recorded true":             {mapPrivate{privateDNSSECKey: []byte("true")}, signed, off, false, "false"},
		"unsigned":                  {mapPrivate{}, unsigned, off, false, "false"},
		"true":                      {mapPrivate{}, signed, on, false, "true"},
		"unset keeps the record":    {mapPrivate{privateDNSSECKey: []byte("true")}, signed, dnssecZoneModel(types.BoolNull(), types.StringNull()), false, "true"},
		"unset without a record":    {mapPrivate{}, signed, dnssecZoneModel(types.BoolNull(), types.StringNull()), false, ""},
		"unknown is not recorded":   {mapPrivate{}, signed, dnssecZoneModel(types.BoolUnknown(), types.StringNull()), false, ""},
		"recorded garbage is false": {mapPrivate{privateDNSSECKey: []byte(`"true"`)}, signed, off, true, "false"},
	} {
		diags := checkUpdateAtApply(ctx, tc.private, tc.state, tc.config)
		refused := slices.ContainsFunc(diags.Errors(), func(d diag.Diagnostic) bool { return d.Summary() == dnssecSignedElsewhereSummary })
		if refused != tc.wantRefusal || len(diags.Errors()) != len(diags) || refused != diags.HasError() {
			t.Errorf("%s: diags = %v, want refusal %t", name, diags, tc.wantRefusal)
		}
		if !refused {
			setAppliedDNSSEC(ctx, tc.private, tc.config.DNSSec)
			if got := string(tc.private[privateDNSSECKey]); got != tc.wantRecorded {
				t.Errorf("%s: recorded %q, want %q", name, got, tc.wantRecorded)
			}
		}
	}
}

// TestZoneResourceCreateWithoutDNSSEC checks that a zone created without
// dnssec sends none of the DNSSEC settings.
func TestZoneResourceCreateWithoutDNSSEC(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	var body map[string]json.RawMessage
	fake.reject = func(r *http.Request) bool {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/zones") {
			data, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(data, &body)
			r.Body = io.NopCloser(bytes.NewReader(data))
		}
		return false
	}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{{
			Config: zoneConfig(fake, zoneDNSSECBody(``)),
			Check: tfresource.ComposeAggregateTestCheckFunc(
				tfresource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "false"),
				tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3param", ""),
				tfresource.TestCheckNoResourceAttr("pdns_zone.z", "api_rectify"),
				func(*terraform.State) error {
					for _, field := range []string{"dnssec", "nsec3param", "nsec3narrow", "api_rectify"} {
						if raw, ok := body[field]; ok {
							return fmt.Errorf("create sent %s = %s", field, raw)
						}
					}
					return nil
				},
			),
		}},
	})
}

// TestZoneResourceNSEC3 runs NSEC3 through its lifecycle: created with
// dnssec = true, changed (with narrow mode and a salt in another spelling),
// switched to NSEC, unmanaged, and reset to NSEC by dnssec = false.
func TestZoneResourceNSEC3(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."
	noDiff := tfresource.ConfigPlanChecks{
		PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
	}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config:           zoneConfig(fake, zoneDNSSECBody("dnssec = true\n  nsec3param = \"1 0 0 -\"")),
				ConfigPlanChecks: noDiff,
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "true"),
					tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3param", "1 0 0 -"),
					tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3narrow", "false"),
					checkZoneKeys(fake, zone, 1, true),
					checkMetadata(fake, zone, "NSEC3PARAM", "1 0 0 -"),
				),
			},
			{
				// PowerDNS stores the salt in lower case; the configured
				// spelling stays in state.
				Config:           zoneConfig(fake, zoneDNSSECBody("dnssec = true\n  nsec3param = \"1 1 0 ABCD\"\n  nsec3narrow = true")),
				ConfigPlanChecks: noDiff,
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3param", "1 1 0 ABCD"),
					tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3narrow", "true"),
					checkLastPut(fake, zone, `{"nsec3narrow":true,"nsec3param":"1 1 0 ABCD"}`),
					checkMetadata(fake, zone, "NSEC3PARAM", "1 1 0 abcd"),
					checkMetadata(fake, zone, "NSEC3NARROW", "1"),
				),
			},
			{
				// Without nsec3narrow it is false, which takes nsec3param
				// along.
				Config:           zoneConfig(fake, zoneDNSSECBody("dnssec = true\n  nsec3param = \"1 1 0 ABCD\"")),
				ConfigPlanChecks: noDiff,
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3narrow", "false"),
					checkLastPut(fake, zone, `{"nsec3narrow":false,"nsec3param":"1 1 0 ABCD"}`),
					checkMetadata(fake, zone, "NSEC3NARROW"),
				),
			},
			{
				Config:           zoneConfig(fake, zoneDNSSECBody("dnssec = true\n  nsec3param = \"\"")),
				ConfigPlanChecks: noDiff,
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3param", ""),
					checkLastPut(fake, zone, `{"nsec3param":""}`),
					checkMetadata(fake, zone, "NSEC3PARAM"),
					checkZoneKeys(fake, zone, 1, true),
				),
			},
			{
				Config:           zoneConfig(fake, zoneDNSSECBody("dnssec = true\n  nsec3param = \"1 0 0 -\"")),
				ConfigPlanChecks: noDiff,
			},
			{
				// Unmanaged: removing it changes nothing.
				Config: zoneConfig(fake, zoneDNSSECBody("dnssec = true")),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: checkMetadata(fake, zone, "NSEC3PARAM", "1 0 0 -"),
			},
			{
				// dnssec = false resets the zone to NSEC; the plan says so.
				Config: zoneConfig(fake, zoneDNSSECBody("dnssec = false")),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectKnownValue("pdns_zone.z", tfjsonpath.New("nsec3param"), knownvalue.StringExact("")),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3param", ""),
					checkZoneKeys(fake, zone, 0, false),
					checkMetadata(fake, zone, "NSEC3PARAM"),
				),
			},
		},
	})
}

// TestZoneResourceNSEC3NeedsSignedZone checks that nsec3param on a zone
// without an active key fails at plan time (PowerDNS would create the zone
// and then refuse it), and that it works once a key is active.
func TestZoneResourceNSEC3NeedsSignedZone(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."
	nsec3 := zoneConfig(fake, zoneDNSSECBody(`nsec3param = "1 0 0 -"`))

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config:      nsec3,
				ExpectError: regexp.MustCompile(`NSEC3 on an unsigned zone`),
			},
			{Config: zoneConfig(fake, zoneDNSSECBody(``))},
			{
				Config:      nsec3,
				ExpectError: regexp.MustCompile(`(?s)NSEC3 on an unsigned zone.*not signed.*later apply`),
			},
			{
				// With a key of pdns_dnssec_key.
				PreConfig: func() { addActiveCryptoKey(fake, zone) },
				Config:    nsec3,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "true"),
					checkMetadata(fake, zone, "NSEC3PARAM", "1 0 0 -"),
					checkNoDNSSECSent(fake, zone),
					checkZoneKeys(fake, zone, 1, true),
				),
			},
		},
	})
}

// TestZoneResourceWithDNSSECKey checks pdns_zone without dnssec together
// with pdns_dnssec_key: the plans stay empty and the key is never deleted,
// and NSEC3 can be added once the key is active.
func TestZoneResourceWithDNSSECKey(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."
	config := func(zoneBody string) string {
		return zoneConfig(fake, zoneDNSSECBody(zoneBody)) + `
resource "pdns_dnssec_key" "k" {
  zone      = pdns_zone.z.name
  key_type  = "csk"
  algorithm = "ecdsa256"
  active    = true
}
`
	}
	empty := tfresource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config:           config(``),
				ConfigPlanChecks: empty,
				Check: tfresource.ComposeAggregateTestCheckFunc(
					checkZoneKeys(fake, zone, 1, true),
					checkNoDNSSECSent(fake, zone),
				),
			},
			{
				Config:           config(`nsec3param = "1 0 0 -"`),
				ConfigPlanChecks: empty,
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "true"),
					tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3param", "1 0 0 -"),
					checkZoneKeys(fake, zone, 1, true),
					checkNoDNSSECSent(fake, zone),
				),
			},
		},
	})
}

// TestZoneResourceAPIRectify checks api_rectify: unset it is reported but
// not sent, set it writes the API-RECTIFY metadata, also on create, and
// removing it leaves the metadata alone.
func TestZoneResourceAPIRectify(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."
	empty := tfresource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config:           zoneConfig(fake, zoneDNSSECBody(`api_rectify = false`)),
				ConfigPlanChecks: empty,
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "api_rectify", "false"),
					checkMetadata(fake, zone, "API-RECTIFY", "0"),
				),
			},
			{
				Config:           zoneConfig(fake, zoneDNSSECBody(`api_rectify = true`)),
				ConfigPlanChecks: empty,
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "api_rectify", "true"),
					checkLastPut(fake, zone, `{"api_rectify":true}`),
					checkMetadata(fake, zone, "API-RECTIFY", "1"),
				),
			},
			{
				Config: zoneConfig(fake, zoneDNSSECBody(``)),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: checkMetadata(fake, zone, "API-RECTIFY", "1"),
			},
		},
	})
}

// TestZoneResourceAPIRectifyUnset checks api_rectify on a zone without
// API-RECTIFY metadata (created without api_rectify, or by older provider
// versions): PowerDNS reports false for it, but default-api-rectify (yes by
// default) applies, so it is null, and a configured false is sent.
func TestZoneResourceAPIRectifyUnset(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."
	empty := tfresource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config:           zoneConfig(fake, zoneDNSSECBody(``)),
				ConfigPlanChecks: empty,
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckNoResourceAttr("pdns_zone.z", "api_rectify"),
					checkMetadata(fake, zone, "API-RECTIFY"),
				),
			},
			{
				// Another change leaves the unset api_rectify null.
				Config:           zoneConfig(fake, zoneDNSSECBody(`ttl = 7200`)),
				ConfigPlanChecks: empty,
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckNoResourceAttr("pdns_zone.z", "api_rectify"),
					checkMetadata(fake, zone, "API-RECTIFY"),
				),
			},
			{
				Config: zoneConfig(fake, zoneDNSSECBody(`api_rectify = false`)),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "api_rectify", "false"),
					checkLastPut(fake, zone, `{"api_rectify":false}`),
					checkMetadata(fake, zone, "API-RECTIFY", "0"),
				),
			},
		},
	})
}

// TestZoneResourceCreateSettingsNotRead checks that a zone whose settings
// cannot be read after it was created stays in state: api_rectify is read
// by the next refresh, and the next apply does not fail with "Zone already
// exists".
func TestZoneResourceCreateSettingsNotRead(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."
	var failed atomic.Bool
	fake.reject = func(r *http.Request) bool {
		return r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/metadata") && failed.CompareAndSwap(false, true)
	}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true`)),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					func(*terraform.State) error {
						if !failed.Load() {
							return errors.New("reading the metadata did not fail")
						}
						return nil
					},
					tfresource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "true"),
					checkZoneKeys(fake, zone, 1, true),
				),
			},
			{
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true`)),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.TestCheckNoResourceAttr("pdns_zone.z", "api_rectify"),
			},
		},
	})
}

// TestZoneResourceUnknownDNSSEC checks a dnssec that is only known at
// apply: the plan leaves the NSEC3 settings unknown, and the apply that
// turns out to unsign the zone reads them back.
func TestZoneResourceUnknownDNSSEC(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true
  nsec3param = "1 0 0 -"`)),
				Check: checkZoneKeys(fake, zone, 1, true),
			},
			{
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = terraform_data.d.output`)) + `
resource "terraform_data" "d" {
  input = false
}
`,
				ConfigPlanChecks: tfresource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectUnknownValue("pdns_zone.z", tfjsonpath.New("nsec3param")),
						plancheck.ExpectUnknownValue("pdns_zone.z", tfjsonpath.New("nsec3narrow")),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "false"),
					tfresource.TestCheckResourceAttr("pdns_zone.z", "nsec3param", ""),
					checkZoneKeys(fake, zone, 0, false),
				),
			},
		},
	})
}

// TestZoneResourceNSEC3UnsignedDestroy checks that nsec3param on an
// unsigned zone does not refuse a destroy: Terraform plans the
// configuration in the refresh before it.
func TestZoneResourceNSEC3UnsignedDestroy(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{Config: zoneConfig(fake, zoneDNSSECBody(``))},
			{
				Config:  zoneConfig(fake, zoneDNSSECBody(`nsec3param = "1 0 0 -"`)),
				Destroy: true,
				Check: func(*terraform.State) error {
					if _, ok := fake.zone(zone); ok {
						return fmt.Errorf("zone %s still exists", zone)
					}
					return nil
				},
			},
		},
	})
}

// TestZoneResourceDNSSECValidation checks the configuration checks of the
// DNSSEC settings.
func TestZoneResourceDNSSECValidation(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)

	tests := map[string]struct {
		body string
		want string
	}{
		"nsec3param with dnssec = false": {"dnssec = false\n  nsec3param = \"1 0 0 -\"", `NSEC3 on an unsigned zone`},
		"nsec3narrow without nsec3param": {"dnssec = true\n  nsec3narrow = false", `(?s)Attribute "nsec3param" must be specified`},
		"nsec3narrow with NSEC":          {"dnssec = true\n  nsec3param = \"\"\n  nsec3narrow = true", `Narrow mode without NSEC3`},
		"hash algorithm":                 {"dnssec = true\n  nsec3param = \"2 0 0 -\"", `hash algorithm "2" is not supported`},
		"flags":                          {"dnssec = true\n  nsec3param = \"1 2 0 -\"", `flags "2" are invalid`},
		"iterations":                     {"dnssec = true\n  nsec3param = \"1 0 70000 -\"", `iterations "70000"`},
		"odd salt":                       {"dnssec = true\n  nsec3param = \"1 0 0 abc\"", `salt "abc" is invalid`},
		"missing salt":                   {"dnssec = true\n  nsec3param = \"1 0 0\"", `4 fields`},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tfresource.UnitTest(t, tfresource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []tfresource.TestStep{{
					Config:      zoneConfig(fake, zoneDNSSECBody(test.body)),
					PlanOnly:    true,
					ExpectError: regexp.MustCompile(test.want),
				}},
			})
		})
	}
}

func TestParseNSEC3Param(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{
		"1 0 0 -":          "1 0 0 -",
		"1  1   10  ABcd ": "1 1 10 abcd",
		"01 0 010 -":       "1 0 10 -",
		"1 0 65535 00":     "1 0 65535 00",
	} {
		got, err := parseNSEC3Param(value)
		if err != nil || got.String() != want {
			t.Errorf("parseNSEC3Param(%q) = %q, %v; want %q", value, got, err, want)
		}
	}
	for _, value := range []string{"", "1 0 0", "1 0 0 - x", "2 0 0 -", "1 2 0 -", "1 -1 0 -", "1 0 -1 -", "1 0 65536 -",
		"1 0 0 abc", "1 0 0 xy", "1 0 0 " + strings.Repeat("ab", 256), "+1 0 0 -"} {
		if _, err := parseNSEC3Param(value); err == nil {
			t.Errorf("parseNSEC3Param(%q) succeeded", value)
		}
	}
	if !sameNSEC3Param("1 0 0 ABCD", "1 0 0 abcd") || sameNSEC3Param("1 0 0 -", "") || sameNSEC3Param("1 0 0 -", "1 1 0 -") {
		t.Error("sameNSEC3Param compares wrongly")
	}
}

// TestZoneResourceNSEC3Warning checks the RFC 9276 warning.
func TestZoneResourceNSEC3Warning(t *testing.T) {
	t.Parallel()
	server, _ := zoneProtocolServer(t)
	validate := func(param string) []*tfprotov6.Diagnostic {
		t.Helper()
		resp, err := server.ValidateResourceConfig(context.Background(), &tfprotov6.ValidateResourceConfigRequest{
			TypeName: "pdns_zone",
			Config: &tfprotov6.DynamicValue{JSON: []byte(`{"name": "example.test.", "soa": {"rname": "hostmaster"}, ` +
				`"nameservers": [{"hostname": "ns1.example.net."}], "dnssec": true, "nsec3param": "` + param + `"}`)},
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp.Diagnostics
	}
	for _, param := range []string{"1 0 0 -", "1 1 0 -", ""} {
		if diags := validate(param); len(diags) != 0 {
			t.Errorf("%q: diagnostics = %+v, want none", param, diags)
		}
	}
	for _, param := range []string{"1 0 1 -", "1 0 0 ab"} {
		diags := validate(param)
		if len(diags) != 1 || diags[0].Severity != tfprotov6.DiagnosticSeverityWarning || !strings.Contains(diags[0].Detail, "RFC 9276") {
			t.Errorf("%q: diagnostics = %+v, want the RFC 9276 warning", param, diags)
		}
	}
}

// dnssecZoneModel returns a model of a zone with the given DNSSEC values and the
// other attributes null.
func dnssecZoneModel(dnssec types.Bool, nsec3param types.String) ZoneResourceModel {
	return ZoneResourceModel{
		Nameservers:    types.ListNull(types.ObjectType{AttrTypes: nameserverAttrTypes}),
		Masters:        types.ListNull(types.StringType),
		Name:           types.StringValue("example.test."),
		Serial:         types.StringNull(),
		Kind:           types.StringValue("Native"),
		SOA:            types.ObjectNull(SOAModel{}.AttributeTypes()),
		DNSSec:         dnssec,
		Nsec3Param:     nsec3param,
		Nsec3Narrow:    types.BoolNull(),
		APIRectify:     types.BoolNull(),
		PublishCDS:     types.SetNull(types.StringType),
		PublishCDNSKEY: types.StringNull(),
		TTL:            types.Int64Null(),
		LockDNSUpdate:  types.BoolNull(),
	}
}

// zoneModifyPlan runs ModifyPlan for a zone the provider applied dnssec =
// true to last, as far as its private state is concerned.
func zoneModifyPlan(t *testing.T, r *ZoneResource, state, config ZoneResourceModel) (ZoneResourceModel, []string, []string) {
	t.Helper()
	return zoneModifyPlanApplied(t, r, state, config, true)
}

// zoneModifyPlanApplied runs ModifyPlan with the given appliedDNSSEC.
func zoneModifyPlanApplied(t *testing.T, r *ZoneResource, state, config ZoneResourceModel, applied bool) (ZoneResourceModel, []string, []string) {
	t.Helper()
	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	set := func(m ZoneResourceModel) tfsdk.Plan {
		p := tfsdk.Plan{Schema: schemaResp.Schema}
		if diags := p.Set(ctx, &m); diags.HasError() {
			t.Fatal(diags)
		}
		return p
	}
	// The plan as the framework passes it: config, else state.
	planned := config
	if config.DNSSec.IsNull() {
		planned.DNSSec = state.DNSSec
	}
	if config.Nsec3Param.IsNull() {
		planned.Nsec3Param = state.Nsec3Param
	}
	plan := set(planned)
	stateValue := tfsdk.State(set(state))
	resp := resource.ModifyPlanResponse{Plan: plan}
	r.modifyPlan(ctx, resource.ModifyPlanRequest{State: stateValue, Plan: plan, Config: tfsdk.Config(set(config))}, &resp, applied)
	var got ZoneResourceModel
	if diags := resp.Plan.Get(ctx, &got); diags.HasError() {
		t.Fatal(diags)
	}
	var warnings, errs []string
	for _, d := range resp.Diagnostics.Warnings() {
		warnings = append(warnings, d.Summary()+": "+d.Detail())
	}
	for _, d := range resp.Diagnostics.Errors() {
		errs = append(errs, d.Summary()+": "+d.Detail())
	}
	return got, warnings, errs
}

// TestZoneResourceDNSSECSwitchWarnings checks the plan-time warnings when
// dnssec deletes or adds keys, and that they tolerate a failing key list.
func TestZoneResourceDNSSECSwitchWarnings(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.test.")
	r := &ZoneResource{providerData: newTestProviderData(fake)}
	signed := dnssecZoneModel(types.BoolValue(true), types.StringValue("1 0 0 -"))
	unsigned := dnssecZoneModel(types.BoolValue(false), types.StringValue(""))

	addActiveCryptoKey(fake, "example.test.")
	addActiveCryptoKey(fake, "example.test.")
	fake.mutate(func(f *fakePDNS) { f.zones["example.test"].cryptoKeys[1].active = false })

	plan, warnings, errs := zoneModifyPlan(t, r, signed, dnssecZoneModel(types.BoolValue(false), types.StringNull()))
	if len(errs) != 0 || len(warnings) != 1 || !strings.Contains(warnings[0], "deletes all DNSSEC keys (2, of which 1 active) of the zone example.test. irreversibly") {
		t.Errorf("dnssec = false: warnings = %q, errors = %q", warnings, errs)
	}
	if plan.Nsec3Param.ValueString() != "" || plan.Nsec3Narrow.ValueBool() {
		t.Errorf("dnssec = false: planned nsec3param = %s, nsec3narrow = %s, want \"\" and false", plan.Nsec3Param, plan.Nsec3Narrow)
	}

	// Unchanged: no warning, no key list.
	if _, warnings, _ := zoneModifyPlan(t, r, unsigned, dnssecZoneModel(types.BoolValue(false), types.StringNull())); len(warnings) != 0 {
		t.Errorf("unchanged dnssec = false: warnings = %q", warnings)
	}

	// Only inactive keys: dnssec = true adds one.
	fake.mutate(func(f *fakePDNS) { f.zones["example.test"].cryptoKeys[0].active = false })
	if _, warnings, _ := zoneModifyPlan(t, r, unsigned, dnssecZoneModel(types.BoolValue(true), types.StringNull())); len(warnings) != 1 ||
		!strings.Contains(warnings[0], "has 2 DNSSEC keys, but none is active") {
		t.Errorf("dnssec = true: warnings = %q", warnings)
	}

	// dnssec only known at apply: NSEC3 may be reset, and keys deleted.
	plan, warnings, errs = zoneModifyPlan(t, r, signed, dnssecZoneModel(types.BoolUnknown(), types.StringNull()))
	if len(errs) != 0 || len(warnings) != 1 || !strings.Contains(warnings[0], "dnssec of the signed zone example.test. is only known at apply") {
		t.Errorf("unknown dnssec: warnings = %q, errors = %q", warnings, errs)
	}
	if !plan.Nsec3Param.IsUnknown() || !plan.Nsec3Narrow.IsUnknown() {
		t.Errorf("unknown dnssec: planned nsec3param = %s, nsec3narrow = %s, want unknown", plan.Nsec3Param, plan.Nsec3Narrow)
	}
	plan, warnings, _ = zoneModifyPlan(t, r, unsigned, dnssecZoneModel(types.BoolUnknown(), types.StringValue("")))
	if len(warnings) != 0 || plan.Nsec3Param.ValueString() != "" {
		t.Errorf("unknown dnssec of an unsigned zone with nsec3param: warnings = %q, planned nsec3param = %s", warnings, plan.Nsec3Param)
	}

	// The key list fails: the warning is still given.
	fake.reject = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/cryptokeys") }
	if _, warnings, errs := zoneModifyPlan(t, r, signed, dnssecZoneModel(types.BoolValue(false), types.StringNull())); len(errs) != 0 || len(warnings) != 1 ||
		!strings.Contains(warnings[0], "deletes all DNSSEC keys of the zone example.test.") {
		t.Errorf("failing key list: warnings = %q, errors = %q", warnings, errs)
	}
}

// TestZoneResourceUnrectifiedSignedWarning checks the warning for
// api_rectify = false on a zone that is or will be signed.
func TestZoneResourceUnrectifiedSignedWarning(t *testing.T) {
	t.Parallel()
	r := &ZoneResource{}
	signed := dnssecZoneModel(types.BoolValue(true), types.StringValue(""))
	unsigned := dnssecZoneModel(types.BoolValue(false), types.StringValue(""))
	config := func(dnssec, apiRectify types.Bool) ZoneResourceModel {
		m := dnssecZoneModel(dnssec, types.StringNull())
		m.APIRectify = apiRectify
		return m
	}
	off, on := types.BoolValue(false), types.BoolValue(true)
	tests := []struct {
		name   string
		state  ZoneResourceModel
		config ZoneResourceModel
		want   bool
	}{
		{"signed by keys", signed, config(types.BoolNull(), off), true},
		{"signed by dnssec", signed, config(on, off), true},
		{"being signed", unsigned, config(on, off), true},
		{"being unsigned", signed, config(off, off), false},
		{"unsigned", unsigned, config(types.BoolNull(), off), false},
		{"rectified", signed, config(types.BoolNull(), on), false},
		{"unset", signed, config(types.BoolNull(), types.BoolNull()), false},
	}
	for _, tt := range tests {
		_, warnings, errs := zoneModifyPlan(t, r, tt.state, tt.config)
		got := slices.ContainsFunc(warnings, func(w string) bool { return strings.HasPrefix(w, "Signed zone without API rectify") })
		if got != tt.want || len(errs) != 0 {
			t.Errorf("%s: warnings = %q, errors = %q, want warning %t", tt.name, warnings, errs, tt.want)
		}
	}
}

// TestZoneResourceUpgradeStateWithoutDNSSECSettings reads state written by
// provider versions without nsec3param, nsec3narrow and api_rectify: they
// are null, Read fills them in, and the former default dnssec = false is
// replaced by the server's value without anything being sent.
func TestZoneResourceUpgradeStateWithoutDNSSECSettings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fake := newFakePDNS(t)
	fake.addZone("example.test.")
	addActiveCryptoKey(fake, "example.test.")
	fake.mutate(func(f *fakePDNS) { f.zones["example.test"].metadata["NSEC3PARAM"] = []string{"1 0 0 -"} })

	server, typ := zoneProtocolServer(t)
	resp, err := server.UpgradeResourceState(ctx, &tfprotov6.UpgradeResourceStateRequest{
		TypeName: "pdns_zone",
		RawState: &tfprotov6.RawState{JSON: []byte(`{
  "name": "example.test.", "serial": "2024010101", "dnssec": false, "kind": "Native", "ttl": 3600,
  "lock_dnsupdate": false, "masters": null, "nameservers": [{"hostname": "ns1.example.net.", "address": null, "addresses": null}],
  "soa": {"rname": "hostmaster", "refresh": 86400, "retry": 7200, "expire": 4000000, "ttl": 11200, "create_record": false}
}`)},
	})
	if err != nil || len(resp.Diagnostics) != 0 {
		t.Fatalf("upgrade: %v %+v", err, resp.Diagnostics)
	}
	raw, err := resp.UpgradedState.Unmarshal(typ)
	if err != nil {
		t.Fatal(err)
	}
	r := &ZoneResource{providerData: newTestProviderData(fake)}
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema, Raw: raw}
	var before ZoneResourceModel
	if diags := state.Get(ctx, &before); diags.HasError() {
		t.Fatal(diags)
	}
	for name, v := range map[string]attr.Value{"nsec3param": before.Nsec3Param, "nsec3narrow": before.Nsec3Narrow, "api_rectify": before.APIRectify} {
		if !v.IsNull() {
			t.Errorf("upgraded %s = %s, want null", name, v)
		}
	}

	readResp := resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, &readResp)
	if readResp.Diagnostics.HasError() {
		t.Fatal(readResp.Diagnostics)
	}
	var after ZoneResourceModel
	readResp.State.Get(ctx, &after)
	// api_rectify stays null: the zone has no API-RECTIFY metadata.
	if !after.DNSSec.ValueBool() || after.Nsec3Param.ValueString() != "1 0 0 -" || after.Nsec3Narrow.IsNull() || !after.APIRectify.IsNull() {
		t.Errorf("read: dnssec = %s, nsec3param = %s, nsec3narrow = %s, api_rectify = %s", after.DNSSec, after.Nsec3Param, after.Nsec3Narrow, after.APIRectify)
	}
	if z, _ := fake.zone("example.test."); len(z.puts) != 0 || len(z.cryptoKeys) != 1 {
		t.Errorf("read sent %d PUTs, zone has %d keys", len(z.puts), len(z.cryptoKeys))
	}
}

// TestZoneSettingsChanges checks which DNSSEC settings an update sends.
func TestZoneSettingsChanges(t *testing.T) {
	t.Parallel()
	model := func(dnssec types.Bool, param types.String, narrow types.Bool) ZoneResourceModel {
		m := dnssecZoneModel(dnssec, param)
		m.Nsec3Narrow = narrow
		return m
	}
	null, yes, no := types.BoolNull(), types.BoolValue(true), types.BoolValue(false)
	nsec3, nsec := types.StringValue("1 0 0 -"), types.StringValue("")
	tests := map[string]struct {
		state, plan, config ZoneResourceModel
		want                string
	}{
		// The reviewers' case: a refreshed dnssec differs from an older
		// configuration, the kind changes.
		"unset dnssec": {model(yes, nsec, no), model(yes, nsec, no), model(null, types.StringNull(), null), `{}`},
		"stale unset dnssec with kind": {func() ZoneResourceModel { m := model(no, nsec, no); return m }(),
			func() ZoneResourceModel { m := model(yes, nsec, no); m.Kind = types.StringValue("Master"); return m }(),
			model(null, types.StringNull(), null), `{"kind":"Master"}`},
		"dnssec unchanged":        {model(yes, nsec, no), model(yes, nsec, no), model(yes, types.StringNull(), null), `{}`},
		"dnssec on":               {model(no, nsec, no), model(yes, nsec, no), model(yes, types.StringNull(), null), `{"dnssec":true}`},
		"dnssec on with NSEC3":    {model(no, nsec, no), model(yes, nsec3, no), model(yes, nsec3, null), `{"dnssec":true,"nsec3param":"1 0 0 -","nsec3narrow":false}`},
		"dnssec on with NSEC":     {model(no, nsec, no), model(yes, nsec, no), model(yes, nsec, null), `{"dnssec":true,"nsec3param":""}`},
		"dnssec off":              {model(yes, nsec3, no), model(no, nsec, no), model(no, types.StringNull(), null), `{"dnssec":false}`},
		"NSEC3 spelling":          {model(yes, types.StringValue("1 0 0 AB"), no), model(yes, types.StringValue("1 0 0 ab"), no), model(null, types.StringValue("1 0 0 ab"), null), `{}`},
		"narrow only":             {model(yes, nsec3, no), model(yes, nsec3, yes), model(null, nsec3, yes), `{"nsec3param":"1 0 0 -","nsec3narrow":true}`},
		"NSEC3 from old state":    {model(yes, types.StringNull(), null), model(yes, nsec3, no), model(null, nsec3, null), `{"nsec3param":"1 0 0 -","nsec3narrow":false}`},
		"unset NSEC3 with switch": {model(yes, nsec3, no), model(yes, nsec3, no), model(null, types.StringNull(), null), `{}`},
	}
	for name, test := range tests {
		got, _ := json.Marshal(zoneSettingsChanges(test.plan, test.state, test.config))
		if string(got) != test.want {
			t.Errorf("%s: settings = %s, want %s", name, got, test.want)
		}
	}
}
