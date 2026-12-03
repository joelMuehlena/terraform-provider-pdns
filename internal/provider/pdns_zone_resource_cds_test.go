package provider

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	tfresource "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

// checkNoMetadata asserts that a zone of the fake has no metadata of kind.
func checkNoMetadata(fake *fakePDNS, zone, kind string) tfresource.TestCheckFunc {
	return func(*terraform.State) error {
		z, _ := fake.zone(zone)
		if got, ok := z.metadata[kind]; ok {
			return fmt.Errorf("zone %s has metadata %s = %q, want none", zone, kind, got)
		}
		return nil
	}
}

// setFakeMetadata sets metadata of a zone of the fake, as pdnsutil or
// another API client would.
func setFakeMetadata(fake *fakePDNS, zone, kind string, values ...string) func() {
	return func() {
		fake.mutate(func(f *fakePDNS) {
			if values == nil {
				delete(f.zones[fakeKey(zone)].metadata, kind)
				return
			}
			f.zones[fakeKey(zone)].metadata[kind] = values
		})
	}
}

// TestZoneResourceCDS checks publish_cds and publish_cdnskey through their
// lifecycle: written on create in the form PowerDNS reads ("2,4"), changed,
// out-of-band changes detected and restored, empty values that override
// the server defaults, removal removing only these kinds, and no reads or
// writes while they are not set.
func TestZoneResourceCDS(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true
  publish_cds = ["4", "2"]
  publish_cdnskey = "1"`)),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckTypeSetElemAttr("pdns_zone.z", "publish_cds.*", "2"),
					tfresource.TestCheckTypeSetElemAttr("pdns_zone.z", "publish_cds.*", "4"),
					tfresource.TestCheckResourceAttr("pdns_zone.z", "publish_cdnskey", "1"),
					checkMetadata(fake, zone, metadataPublishCDS, "2,4"),
					checkMetadata(fake, zone, metadataPublishCDNSKEY, "1"),
				),
			},
			{
				// Another writer's metadata is kept.
				PreConfig: setFakeMetadata(fake, zone, "X-OTHER", "keep"),
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true
  publish_cds = ["2"]
  publish_cdnskey = "1"`)),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "publish_cds.#", "1"),
					checkMetadata(fake, zone, metadataPublishCDS, "2"),
					checkMetadata(fake, zone, metadataPublishCDNSKEY, "1"),
					checkMetadata(fake, zone, "X-OTHER", "keep"),
				),
			},
			{
				// Spelled differently by pdnsutil or another client: no diff.
				PreConfig: setFakeMetadata(fake, zone, metadataPublishCDS, " 2"),
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true
  publish_cds = ["2"]
  publish_cdnskey = "1"`)),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				// Changed out of band: restored. Only the first value counts.
				PreConfig: func() {
					setFakeMetadata(fake, zone, metadataPublishCDS, "4", "2")()
					setFakeMetadata(fake, zone, metadataPublishCDNSKEY, "0")()
				},
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true
  publish_cds = ["2"]
  publish_cdnskey = "1"`)),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate),
				}},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					checkMetadata(fake, zone, metadataPublishCDS, "2"),
					checkMetadata(fake, zone, metadataPublishCDNSKEY, "1"),
				),
			},
			{
				// Removed out of band: written again.
				PreConfig: setFakeMetadata(fake, zone, metadataPublishCDS),
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true
  publish_cds = ["2"]
  publish_cdnskey = "1"`)),
				Check: checkMetadata(fake, zone, metadataPublishCDS, "2"),
			},
			{
				// Delete records.
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true
  publish_cds = ["0"]
  publish_cdnskey = "0"`)),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					checkMetadata(fake, zone, metadataPublishCDS, "0"),
					checkMetadata(fake, zone, metadataPublishCDNSKEY, "0"),
				),
			},
			{
				// Nothing, whatever the server defaults are.
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true
  publish_cds = []
  publish_cdnskey = ""`)),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "publish_cds.#", "0"),
					tfresource.TestCheckResourceAttr("pdns_zone.z", "publish_cdnskey", ""),
					checkMetadata(fake, zone, metadataPublishCDS, ""),
					checkMetadata(fake, zone, metadataPublishCDNSKEY, ""),
				),
			},
			{
				// Removed from the configuration: the metadata is removed,
				// nothing else.
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true`)),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckNoResourceAttr("pdns_zone.z", "publish_cds"),
					tfresource.TestCheckNoResourceAttr("pdns_zone.z", "publish_cdnskey"),
					checkNoMetadata(fake, zone, metadataPublishCDS),
					checkNoMetadata(fake, zone, metadataPublishCDNSKEY),
					checkMetadata(fake, zone, "X-OTHER", "keep"),
					checkZoneKeys(fake, zone, 1, true),
				),
			},
			{
				// Unset: metadata set outside Terraform is neither reported
				// nor changed.
				PreConfig: func() {
					setFakeMetadata(fake, zone, metadataPublishCDS, "2")()
					setFakeMetadata(fake, zone, metadataPublishCDNSKEY, "1")()
				},
				Config:           zoneConfig(fake, zoneDNSSECBody(`dnssec = true`)),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckNoResourceAttr("pdns_zone.z", "publish_cds"),
					checkMetadata(fake, zone, metadataPublishCDS, "2"),
					checkMetadata(fake, zone, metadataPublishCDNSKEY, "1"),
				),
			},
			{
				// Taken over with the same values: written (a no-op for
				// PowerDNS), then managed.
				Config: zoneConfig(fake, zoneDNSSECBody(`dnssec = true
  publish_cds = ["2"]
  publish_cdnskey = "1"`)),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "publish_cdnskey", "1"),
					checkMetadata(fake, zone, metadataPublishCDS, "2"),
				),
			},
		},
	})
}

// TestZoneResourceCDSKeys checks the cds attribute of a pdns_dnssec_key of a
// zone with publish_cds, after a refresh.
func TestZoneResourceCDSKeys(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	config := func(cds string) string {
		return zoneConfig(fake, zoneDNSSECBody(cds)) + `
resource "pdns_dnssec_key" "k" {
  zone      = pdns_zone.z.name
  key_type  = "csk"
  algorithm = "ecdsa256"
  active    = true
}
`
	}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config: config(`publish_cds = ["2"]`),
				Check:  tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "cds.#", "1"),
			},
			{
				Config: config(`publish_cds = ["2", "4"]`),
			},
			{
				// The key's cds is refreshed, which shows no diff.
				Config:           config(`publish_cds = ["2", "4"]`),
				ConfigPlanChecks: tfresource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				Check:            tfresource.TestCheckResourceAttr("pdns_dnssec_key.k", "cds.#", "2"),
			},
		},
	})
}

// TestZoneResourceCDSCreateLocked checks that publish_cds and
// publish_cdnskey are set on a zone created as Slave and then switched
// (lock_dnsupdate), next to the lock placeholder.
func TestZoneResourceCDSCreateLocked(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	const zone = "example.test."

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config: zoneConfig(fake, zoneDNSSECBody(`lock_dnsupdate = true
  publish_cds = ["2"]
  publish_cdnskey = "1"`)),
				Check: tfresource.ComposeAggregateTestCheckFunc(
					tfresource.TestCheckResourceAttr("pdns_zone.z", "kind", "Native"),
					checkMetadata(fake, zone, metadataPublishCDS, "2"),
					checkMetadata(fake, zone, metadataPublishCDNSKEY, "1"),
					checkMetadata(fake, zone, metadataTSIGAllowDNSUpdate, dnsupdateLockKey),
					// Not signed: PowerDNS accepts the metadata anyway.
					checkZoneKeys(fake, zone, 0, false),
				),
			},
		},
	})
}

// TestZoneResourceCDSCreateFails checks that a zone whose CDS metadata
// cannot be written is removed again, so that the next apply can create it.
func TestZoneResourceCDSCreateFails(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.mutate(func(f *fakePDNS) {
		f.reject = func(r *http.Request) bool {
			return r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/metadata/"+metadataPublishCDNSKEY)
		}
	})

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config: zoneConfig(fake, zoneDNSSECBody(`publish_cds = ["2"]
  publish_cdnskey = "1"`)),
				ExpectError: regexp.MustCompile(`setting PUBLISH-CDNSKEY of\s+zone example.test.`),
			},
			{
				PreConfig: func() {
					if _, ok := fake.zone("example.test."); ok {
						t.Error("the zone was left behind")
					}
					fake.mutate(func(f *fakePDNS) { f.reject = nil })
				},
				Config: zoneConfig(fake, zoneDNSSECBody(`publish_cds = ["2"]
  publish_cdnskey = "1"`)),
				Check: checkMetadata(fake, "example.test.", metadataPublishCDNSKEY, "1"),
			},
		},
	})
}

// TestZoneResourceCDSImport checks that an import leaves publish_cds and
// publish_cdnskey unmanaged, also when the zone has the metadata.
func TestZoneResourceCDSImport(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config: zoneConfig(fake, zoneDNSSECBody(`publish_cds = ["2"]`)),
			},
			{
				ResourceName:  "pdns_zone.z",
				ImportState:   true,
				ImportStateId: "example.test.",
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if n, ok := states[0].Attributes["publish_cds.#"]; ok {
						return fmt.Errorf("imported publish_cds.# = %s, want null", n)
					}
					return nil
				},
			},
		},
	})
}

// TestZoneResourceCDSValidation checks the values PowerDNS stores but fails
// to serve (SERVFAIL for unknown digest types) or serves differently than
// configured ("0" with digest types), and the warnings.
func TestZoneResourceCDSValidation(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	step := func(args, wantErr string) tfresource.TestStep {
		return tfresource.TestStep{
			Config:      zoneConfig(fake, zoneDNSSECBody(args)),
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(wantErr),
		}
	}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			step(`publish_cds = ["3"]`, `value must be one of`),
			step(`publish_cds = ["2,4"]`, `value must be one of`),
			step(`publish_cds = ["SHA256"]`, `value must be one of`),
			step(`publish_cds = ["0", "2"]`, `"0" publishes the CDS record that asks the parent to delete`),
			step(`publish_cdnskey = "yes"`, `value must be one of`),
			// PowerDNS parses these as 2, but they are not the canonical
			// form the state compares with.
			step(`publish_cds = ["02"]`, `value must be one of`),
			step(`publish_cds = ["+2"]`, `value must be one of`),
			step(`publish_cds = [" 2"]`, `value must be one of`),
			step(`publish_cdnskey = " 1"`, `value must be one of`),
		},
	})
	if z, ok := fake.zone("example.test."); ok {
		t.Errorf("a zone was created: %+v", z)
	}
}

// TestZoneResourceCDSValidationUnknownAtPlan checks that values only known
// at apply are validated as well before anything is written: Terraform
// validates the configuration again once they are known.
func TestZoneResourceCDSValidationUnknownAtPlan(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	// The id of terraform_data is unknown until it is created.
	later := `${substr(terraform_data.later.id, 0, 0)}`

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []tfresource.TestStep{
			{
				Config: `resource "terraform_data" "later" {}
` + zoneConfig(fake, zoneDNSSECBody(`publish_cds = ["`+later+`3"]`)),
				ExpectError: regexp.MustCompile(`value must be one of`),
			},
			{
				Config: `resource "terraform_data" "later" {}
` + zoneConfig(fake, zoneDNSSECBody(`publish_cdnskey = "`+later+`yes"`)),
				ExpectError: regexp.MustCompile(`value must be one of`),
			},
		},
	})
	if z, ok := fake.zone("example.test."); ok {
		t.Errorf("a zone was created: %+v", z)
	}
}

// TestZoneResourceCDSWarnings checks the warnings of validateCDSSettings.
func TestZoneResourceCDSWarnings(t *testing.T) {
	t.Parallel()
	set := func(values ...string) types.Set {
		return types.SetValueMust(types.StringType, stringValues(values))
	}
	for _, tc := range []struct {
		name    string
		cds     types.Set
		cdnskey types.String
		want    []string
	}{
		{"none", types.SetNull(types.StringType), types.StringValue("0"), nil},
		{"sha256", set("2"), types.StringValue("1"), nil},
		{"sha1", set("1", "2"), types.StringNull(), []string{"SHA-1 CDS digest"}},
		{"both delete", set("0"), types.StringValue("0"), nil},
		{"cds delete", set("0"), types.StringValue("1"), []string{"CDS and CDNSKEY disagree"}},
		{"cdnskey delete", set("2"), types.StringValue("0"), []string{"CDS and CDNSKEY disagree"}},
		{"no cdnskey", set("0"), types.StringValue(""), nil},
		{"no cds", set(), types.StringValue("0"), nil},
		{"unknown", types.SetValueMust(types.StringType, []attr.Value{types.StringUnknown()}), types.StringValue("0"), nil},
	} {
		model := dnssecZoneModel(types.BoolNull(), types.StringNull())
		model.PublishCDS, model.PublishCDNSKEY = tc.cds, tc.cdnskey
		diags := validateCDSSettings(model)
		var got []string
		for _, d := range diags {
			got = append(got, d.Summary())
		}
		if diags.HasError() || !slices.Equal(got, tc.want) {
			t.Errorf("%s: diagnostics %q, want warnings %q", tc.name, got, tc.want)
		}
	}
}

// stringValues returns the strings as attribute values.
func stringValues(values []string) []attr.Value {
	out := make([]attr.Value, 0, len(values))
	for _, v := range values {
		out = append(out, types.StringValue(v))
	}
	return out
}

// TestCDSMetadata checks how publish_cds and publish_cdnskey map to the
// metadata and back.
func TestCDSMetadata(t *testing.T) {
	t.Parallel()
	set := func(values ...string) types.Set { return types.SetValueMust(types.StringType, stringValues(values)) }
	model := func(cds types.Set, cdnskey types.String) ZoneResourceModel {
		m := dnssecZoneModel(types.BoolNull(), types.StringNull())
		m.PublishCDS, m.PublishCDNSKEY = cds, cdnskey
		return m
	}
	null := model(types.SetNull(types.StringType), types.StringNull())

	for _, tc := range []struct {
		name        string
		plan, state ZoneResourceModel
		want        []pdns_client.Metadata
	}{
		{"unset", null, null, nil},
		{"create", model(set("4", "2", "1"), types.StringValue("1")), null, []pdns_client.Metadata{
			{Kind: "PUBLISH-CDS", Metadata: []string{"1,2,4"}}, {Kind: "PUBLISH-CDNSKEY", Metadata: []string{"1"}},
		}},
		{"unchanged", model(set("2", "4"), types.StringValue("1")), model(set("4", "2"), types.StringValue("1")), nil},
		{"empty", model(set(), types.StringValue("")), null, []pdns_client.Metadata{
			{Kind: "PUBLISH-CDS", Metadata: []string{""}}, {Kind: "PUBLISH-CDNSKEY", Metadata: []string{""}},
		}},
		{"removed", null, model(set("2"), types.StringValue("0")), []pdns_client.Metadata{
			{Kind: "PUBLISH-CDS"}, {Kind: "PUBLISH-CDNSKEY"},
		}},
		{"cdnskey only", model(set("2"), types.StringValue("0")), model(set("2"), types.StringValue("1")), []pdns_client.Metadata{
			{Kind: "PUBLISH-CDNSKEY", Metadata: []string{"0"}},
		}},
	} {
		got := cdsMetadataChanges(tc.plan, tc.state)
		if !slices.EqualFunc(got, tc.want, func(a, b pdns_client.Metadata) bool {
			return a.Kind == b.Kind && slices.Equal(a.Metadata, b.Metadata)
		}) {
			t.Errorf("%s: changes = %+v, want %+v", tc.name, got, tc.want)
		}
	}

	for _, tc := range []struct {
		metadata    []pdns_client.Metadata
		cds         types.Set
		cdnskey     types.String
		description string
	}{
		{nil, types.SetNull(types.StringType), types.StringNull(), "not set"},
		{[]pdns_client.Metadata{{Kind: "PUBLISH-CDS", Metadata: []string{}}}, types.SetNull(types.StringType), types.StringNull(), "no values"},
		{[]pdns_client.Metadata{{Kind: "PUBLISH-CDS", Metadata: []string{"2, 4,2"}}, {Kind: "PUBLISH-CDNSKEY", Metadata: []string{"1", "0"}}},
			set("2", "4"), types.StringValue("1"), "spaces, duplicates, first value"},
		{[]pdns_client.Metadata{{Kind: "PUBLISH-CDS", Metadata: []string{""}}, {Kind: "PUBLISH-CDNSKEY", Metadata: []string{""}}},
			set(), types.StringValue(""), "empty value"},
		// PowerDNS looks kinds up exactly: it serves no CDS records for a
		// lower-case kind that pdnsutil or the database can hold (the API
		// refuses it), verified on 5.1.7.
		{[]pdns_client.Metadata{{Kind: "publish-cds", Metadata: []string{"2"}}, {Kind: "publish-cdnskey", Metadata: []string{"1"}}},
			types.SetNull(types.StringType), types.StringNull(), "kind case"},
	} {
		if got := publishCDSValue(tc.metadata); !got.Equal(tc.cds) {
			t.Errorf("%s: publish_cds = %s, want %s", tc.description, got, tc.cds)
		}
		if got := publishCDNSKEYValue(tc.metadata); !got.Equal(tc.cdnskey) {
			t.Errorf("%s: publish_cdnskey = %s, want %s", tc.description, got, tc.cdnskey)
		}
	}
}

// TestFakeMetadata checks the fake's metadata endpoint against what
// PowerDNS 5.1.7 answers, and that a PUBLISH-CDS that is not a number
// breaks the cryptokeys list like on PowerDNS.
func TestFakeMetadata(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	for _, tc := range []struct {
		method, path, body string
		status             int
		contains           string
	}{
		{http.MethodGet, "zones/example.com./metadata/PUBLISH-CDS", "", http.StatusOK, `"metadata":[]`},
		{http.MethodGet, "zones/example.com./metadata/API-RECTIFY", "", http.StatusUnprocessableEntity, "Unsupported metadata kind 'API-RECTIFY'"},
		{http.MethodPut, "zones/example.com./metadata/NSEC3PARAM", `{"metadata":["1 0 0 -"]}`, http.StatusUnprocessableEntity, "Unsupported metadata kind 'NSEC3PARAM'"},
		{http.MethodPut, "zones/example.com./metadata/PUBLISH-CDS", `{}`, http.StatusUnprocessableEntity, "metadata is not specified or not an array"},
		{http.MethodPut, "zones/example.com./metadata/PUBLISH-CDS", `{"metadata":["x"]}`, http.StatusOK, `"metadata":["x"]`},
		{http.MethodGet, "zones/example.com./cryptokeys", "", http.StatusInternalServerError, "stoull"},
		{http.MethodDelete, "zones/example.com./metadata/PUBLISH-CDS", "", http.StatusNoContent, ""},
		{http.MethodGet, "zones/example.com./cryptokeys", "", http.StatusOK, "[]"},
		{http.MethodPut, "zones/example.com./metadata/X-ANY", `{"metadata":["a","b"]}`, http.StatusOK, `"metadata":["a","b"]`},
	} {
		status, body := rawFakeRequestString(t, fake, tc.method, tc.path, tc.body)
		if status != tc.status || !strings.Contains(body, tc.contains) {
			t.Errorf("%s %s: %d %s, want %d containing %q", tc.method, tc.path, status, body, tc.status, tc.contains)
		}
	}
}

// rawFakeRequestString sends body to the fake and returns the status and the
// response body.
func rawFakeRequestString(t *testing.T, fake *fakePDNS, method, path, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, fake.srv.URL+"/api/v1/servers/localhost/"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-Key", fakeAPIKey)
	resp, err := fake.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}
