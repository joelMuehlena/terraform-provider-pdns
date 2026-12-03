package provider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/samber/lo"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

func zoneConfig(fake *fakePDNS, body string) string {
	return fake.providerConfig() + `
resource "pdns_zone" "z" {
  name = "example.test."
` + body + `
}
`
}

// checkRRsets asserts the rrsets of a zone (excluding NS) on the fake server
// as "TYPE name content..." lines. The SOA serial is replaced by SERIAL.
func checkRRsets(fake *fakePDNS, zoneName string, want ...string) resource.TestCheckFunc {
	serialRe := regexp.MustCompile(`^(\S+ \S+ )\d+ `)
	return func(*terraform.State) error {
		zone, ok := fake.zone(zoneName)
		if !ok {
			return fmt.Errorf("zone %s does not exist", zoneName)
		}
		var got []string
		for _, rr := range zone.rrsets {
			if rr.Type == "NS" {
				continue
			}
			contents := lo.Map(rr.Records, func(r pdns_client.Record, _ int) string {
				if rr.Type == "SOA" {
					return serialRe.ReplaceAllString(r.Content, "${1}SERIAL ")
				}
				return r.Content
			})
			got = append(got, rr.Type+" "+rr.Name+" "+strings.Join(contents, ","))
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			return fmt.Errorf("rrsets =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
		return nil
	}
}

func checkZoneGone(fake *fakePDNS, name string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if _, ok := fake.zone(name); ok {
			return fmt.Errorf("zone %s still exists", name)
		}
		return nil
	}
}

func TestZoneResource(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	today := time.Now().Format("20060102")

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkZoneGone(fake, "example.test."),
		Steps: []resource.TestStep{
			{
				Config: zoneConfig(fake, `
  nameservers = [
    { hostname = "ns1", addresses = ["10.0.0.1"] },
    { hostname = "ns2", addresses = ["2001:db8::2"] },
  ]
  soa = { rname = "hostmaster" }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "kind", "Native"),
					resource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "false"),
					resource.TestCheckResourceAttr("pdns_zone.z", "serial", today+"01"),
					resource.TestCheckResourceAttr("pdns_zone.z", "soa.refresh", "86400"),
					resource.TestCheckResourceAttr("pdns_zone.z", "soa.create_record", "true"),
					checkRRsets(fake, "example.test.",
						"SOA example.test. ns1.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200",
						"A ns1.example.test. 10.0.0.1",
						"AAAA ns2.example.test. 2001:db8::2",
					),
				),
			},
			{
				// Nameserver and SOA changes: records follow, serial increases.
				Config: zoneConfig(fake, `
  nameservers = [
    { hostname = "ns1", addresses = ["10.0.0.9"] },
    { hostname = "ns3", addresses = ["10.0.0.3"] },
  ]
  soa = {
    rname   = "admin"
    refresh = 3600
  }`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate)},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "serial", today+"02"),
					checkRRsets(fake, "example.test.",
						"SOA example.test. ns1.example.test. admin.example.test. SERIAL 3600 7200 4000000 11200",
						"A ns1.example.test. 10.0.0.9",
						"A ns3.example.test. 10.0.0.3",
					),
					func(*terraform.State) error {
						zone, _ := fake.zone("example.test.")
						ns, _ := zone.rrset("example.test.", "NS")
						got := lo.Map(ns.Records, func(r pdns_client.Record, _ int) string { return r.Content })
						if !slices.Equal(got, []string{"ns1.example.test.", "ns3.example.test."}) {
							return fmt.Errorf("NS = %v", got)
						}
						return nil
					},
				),
			},
			{
				// Kind and DNSSEC are zone settings, not records.
				Config: zoneConfig(fake, `
  kind   = "Master"
  dnssec = true
  nameservers = [
    { hostname = "ns1", addresses = ["10.0.0.9"] },
    { hostname = "ns3", addresses = ["10.0.0.3"] },
  ]
  soa = {
    rname   = "admin"
    refresh = 3600
  }`),
				Check: func(*terraform.State) error {
					zone, _ := fake.zone("example.test.")
					if zone.kind != "Master" || !zone.secured() {
						return fmt.Errorf("zone kind=%s dnssec=%v", zone.kind, zone.secured())
					}
					return nil
				},
			},
			{
				// Back to Native without dnssec: the kind changes, the keys stay
				// (an unset dnssec is not managed).
				Config: zoneConfig(fake, `
  nameservers = [
    { hostname = "ns1", addresses = ["10.0.0.9"] },
    { hostname = "ns3", addresses = ["10.0.0.3"] },
  ]
  soa = {
    rname   = "admin"
    refresh = 3600
  }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "true"),
					func(*terraform.State) error {
						zone, _ := fake.zone("example.test.")
						if zone.kind != "Native" || !zone.secured() || len(zone.cryptoKeys) != 1 {
							return fmt.Errorf("zone kind=%s dnssec=%v keys=%d", zone.kind, zone.secured(), len(zone.cryptoKeys))
						}
						return nil
					},
				),
			},
			{
				// dnssec = false must be set explicitly to unsign the zone.
				Config: zoneConfig(fake, `
  dnssec = false
  nameservers = [
    { hostname = "ns1", addresses = ["10.0.0.9"] },
    { hostname = "ns3", addresses = ["10.0.0.3"] },
  ]
  soa = {
    rname   = "admin"
    refresh = 3600
  }`),
				Check: func(*terraform.State) error {
					zone, _ := fake.zone("example.test.")
					if zone.kind != "Native" || zone.secured() || len(zone.cryptoKeys) != 0 {
						return fmt.Errorf("zone kind=%s dnssec=%v keys=%d", zone.kind, zone.secured(), len(zone.cryptoKeys))
					}
					return nil
				},
			},
		},
	})
}

func TestZoneResourceNameserverGlue(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	soa := "SOA example.test. ns1.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200"
	config := func(nameservers string) string {
		return zoneConfig(fake, `
  nameservers = [`+nameservers+`]
  soa         = { rname = "hostmaster" }`)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config(`{ hostname = "ns1", addresses = ["10.0.0.1"] }, { hostname = "ns2" }, { hostname = "ns3", addresses = ["10.0.0.3"] }`),
				Check:  checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1", "A ns3.example.test. 10.0.0.3"),
			},
			{
				// Removing a nameserver without addresses: no glue to delete.
				Config: config(`{ hostname = "ns1", addresses = ["10.0.0.1"] }, { hostname = "ns3", addresses = ["10.0.0.3"] }`),
				Check:  checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1", "A ns3.example.test. 10.0.0.3"),
			},
			{
				// Removing the addresses deletes the glue record.
				Config: config(`{ hostname = "ns1", addresses = ["10.0.0.1"] }, { hostname = "ns3" }`),
				Check:  checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1"),
			},
			{
				// Changing the address family replaces the A by an AAAA record.
				Config: config(`{ hostname = "ns1", addresses = ["2001:db8::1"] }, { hostname = "ns3" }`),
				Check:  checkRRsets(fake, "example.test.", soa, "AAAA ns1.example.test. 2001:db8::1"),
			},
		},
	})
}

// TestZoneResourceLegacyAddressGlue is legacy coverage: the glue lifecycle of
// TestZoneResourceNameserverGlue (create, update, remove, family change) with
// the deprecated address, which keeps working until it is removed.
func TestZoneResourceLegacyAddressGlue(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	soa := "SOA example.test. ns1.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200"
	config := func(nameservers string) string {
		return zoneConfig(fake, `
  nameservers = [`+nameservers+`]
  soa         = { rname = "hostmaster" }`)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config(`{ hostname = "ns1", address = "10.0.0.1" }, { hostname = "ns2" }, { hostname = "ns3", address = "10.0.0.3" }`),
				Check:  checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1", "A ns3.example.test. 10.0.0.3"),
			},
			{
				// Removing a nameserver without address: no glue to delete.
				Config: config(`{ hostname = "ns1", address = "10.0.0.1" }, { hostname = "ns3", address = "10.0.0.3" }`),
				Check:  checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1", "A ns3.example.test. 10.0.0.3"),
			},
			{
				// Removing the address deletes the glue record.
				Config: config(`{ hostname = "ns1", address = "10.0.0.1" }, { hostname = "ns3" }`),
				Check:  checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1"),
			},
			{
				// Changing the address family replaces the A by an AAAA record.
				Config: config(`{ hostname = "ns1", address = "2001:db8::1" }, { hostname = "ns3" }`),
				Check:  checkRRsets(fake, "example.test.", soa, "AAAA ns1.example.test. 2001:db8::1"),
			},
		},
	})
}

// checkMasters asserts the primaries of a zone on the fake server.

// checkMasters asserts the primaries of a zone on the fake server.
func checkMasters(fake *fakePDNS, zoneName, kind string, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		zone, ok := fake.zone(zoneName)
		if !ok {
			return fmt.Errorf("zone %s does not exist", zoneName)
		}
		if zone.kind != kind || !slices.Equal(zone.masters, want) {
			return fmt.Errorf("zone kind=%s masters=%v, want kind=%s masters=%v", zone.kind, zone.masters, kind, want)
		}
		return nil
	}
}

func TestZoneResourceMasters(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	config := func(body string) string {
		return zoneConfig(fake, body+`
  nameservers = [{ hostname = "ns1" }]
  soa         = { rname = "hostmaster" }`)
	}
	update := resource.ConfigPlanChecks{
		PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate)},
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				// The server's spelling of the primaries is no drift.
				Config: config(`
  kind    = "Slave"
  masters = ["192.0.2.1:53", "2001:DB8::1", "[2001:db8::2]:5300"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "masters.0", "192.0.2.1:53"),
					checkMasters(fake, "example.test.", "Slave", "192.0.2.1", "2001:db8::1", "[2001:db8::2]:5300"),
				),
			},
			{
				Config:           config(`kind = "Slave"` + "\n" + `masters = ["192.0.2.9"]`),
				ConfigPlanChecks: update,
				Check:            checkMasters(fake, "example.test.", "Slave", "192.0.2.9"),
			},
			{
				// Changed out of band: read back and restored.
				PreConfig: func() {
					fake.mutate(func(f *fakePDNS) { f.zones["example.test"].masters = []string{"192.0.2.66"} })
				},
				Config:           config(`kind = "Slave"` + "\n" + `masters = ["192.0.2.9"]`),
				ConfigPlanChecks: update,
				Check:            checkMasters(fake, "example.test.", "Slave", "192.0.2.9"),
			},
			{
				// No longer a secondary: the primaries are removed.
				Config:           config(``),
				ConfigPlanChecks: update,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("pdns_zone.z", "masters"),
					checkMasters(fake, "example.test.", "Native"),
				),
			},
			{
				Config:           config(`kind = "Slave"` + "\n" + `masters = ["192.0.2.1"]`),
				ConfigPlanChecks: update,
				Check:            checkMasters(fake, "example.test.", "Slave", "192.0.2.1"),
			},
		},
	})
}

func TestZoneResourceWithoutSOARecord(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{{
			Config: zoneConfig(fake, `
  nameservers = [{ hostname = "ns1.other.org." }]
  soa = {
    rname         = "hostmaster"
    create_record = false
  }`),
			// The default SOA record of the server is not read back into soa.
			Check: checkRRsets(fake, "example.test.",
				"SOA example.test. a.misconfigured.dns.server.invalid. hostmaster.example.test. SERIAL 10800 3600 604800 3600",
			),
		}},
	})
}

func TestZoneResourceFullyQualifiedNames(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	today := time.Now().Format("20060102")
	config := zoneConfig(fake, `
  nameservers = [{ hostname = "ns1.example.test.", addresses = ["10.0.0.1"] }]
  soa         = { rname = "hostmaster.example.test." }`)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				// Fully qualified names inside the zone are read back with
				// their configured spelling, so there is no diff after apply.
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "soa.rname", "hostmaster.example.test."),
					resource.TestCheckResourceAttr("pdns_zone.z", "nameservers.0.hostname", "ns1.example.test."),
				),
			},
			{
				// Re-applying does not rewrite the SOA (the serial stays).
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.TestCheckResourceAttr("pdns_zone.z", "serial", today+"01"),
			},
			{
				// A changed rname still shows as drift and is corrected.
				PreConfig: func() {
					fake.mutate(func(f *fakePDNS) {
						z := f.zones["example.test"]
						for i, rr := range z.rrsets {
							if rr.Type == "SOA" {
								z.rrsets[i].Records = []pdns_client.Record{{Content: "ns1.example.test. admin.example.test. " + today + "01 86400 7200 4000000 11200"}}
							}
						}
					})
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate)},
				},
				Check: checkRRsets(fake, "example.test.",
					"SOA example.test. ns1.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200",
					"A ns1.example.test. 10.0.0.1",
				),
			},
		},
	})
}

// setGlue replaces the A rrset at name in the fake zone; no contents removes it.
func setGlue(fake *fakePDNS, zoneName, name string, contents ...string) {
	fake.mutate(func(f *fakePDNS) {
		z := f.zones[fakeKey(zoneName)]
		z.rrsets = slices.DeleteFunc(z.rrsets, func(rr pdns_client.Rrset) bool { return rr.Name == name && rr.Type == "A" })
		if len(contents) > 0 {
			z.rrsets = append(z.rrsets, pdns_client.Rrset{Name: name, Type: "A", Records: lo.Map(contents, func(c string, _ int) pdns_client.Record {
				return pdns_client.Record{Content: c}
			})})
		}
	})
}

func TestZoneResourceNameserverAddressDrift(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	config := zoneConfig(fake, `
  nameservers = [
    { hostname = "ns1", addresses = ["10.0.0.1"] },
    { hostname = "ns2", addresses = ["10.0.0.2"] },
  ]
  soa = { rname = "hostmaster" }`)
	want := checkRRsets(fake, "example.test.",
		"SOA example.test. ns1.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200",
		"A ns1.example.test. 10.0.0.1",
		"A ns2.example.test. 10.0.0.2",
	)
	driftStep := func(mutate func()) resource.TestStep {
		return resource.TestStep{
			PreConfig: mutate,
			Config:    config,
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate)},
			},
			Check: want,
		}
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: config, Check: want},
			// Changed, removed or extended out of band: refresh reports the
			// drift and the apply restores the glue record.
			driftStep(func() { setGlue(fake, "example.test.", "ns2.example.test.", "10.0.0.9") }),
			driftStep(func() { setGlue(fake, "example.test.", "ns2.example.test.") }),
			driftStep(func() { setGlue(fake, "example.test.", "ns1.example.test.", "10.0.0.1", "10.0.0.8") }),
		},
	})
}

// importStep imports pdns_zone.z by its name and verifies the imported
// state against the state of the previous step.
func importStep(config string) resource.TestStep {
	return resource.TestStep{
		Config:            config,
		ResourceName:      "pdns_zone.z",
		ImportState:       true,
		ImportStateId:     "example.test.",
		ImportStateVerify: true,
		// The import ID is the zone name; there is no id attribute.
		ImportStateVerifyIdentifierAttribute: "name",
	}
}

func TestZoneResourceImport(t *testing.T) {
	t.Parallel()

	configs := map[string]string{
		"managed SOA": `
  kind           = "Master"
  lock_dnsupdate = true
  nameservers = [
    # Glue imports as addresses, also a single address.
    { hostname = "ns1", addresses = ["10.0.0.1"] },
    # Import lists the SOA primary first, then the others sorted by name.
    { hostname = "ns.other.org." },
    { hostname = "ns2", addresses = ["2001:db8::2"] },
  ]
  soa = {
    rname   = "hostmaster"
    refresh = 3600
    retry   = 600
    expire  = 86400
    ttl     = 300
  }`,
		"dual-stack": `
  nameservers = [
    { hostname = "ns1", addresses = ["10.0.0.1", "2001:db8::1"] },
    { hostname = "ns2", addresses = ["10.0.0.20", "10.0.0.3", "2001:db8::2", "2001:db8::10"] },
    { hostname = "ns3.other.org." },
  ]
  soa = { rname = "hostmaster" }`,
		"out of zone rname": `
  nameservers = [{ hostname = "ns1" }]
  soa         = { rname = "admin.other.org." }`,
		// The default SOA record of PowerDNS imports as create_record = false.
		"without SOA record": `
  nameservers = [{ hostname = "ns1.other.org." }]
  soa = {
    rname         = "hostmaster"
    create_record = false
  }`,
	}
	for name, body := range configs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			config := zoneConfig(fake, body)
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories,
				// Refresh first: without a managed SOA record, Create stores
				// no serial, and the refresh stores the server's one.
				Steps: []resource.TestStep{{Config: config}, {RefreshState: true}, importStep(config)},
			})
		})
	}
}

func TestZoneResourceImportExisting(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.mutate(func(f *fakePDNS) {
		f.zones["example.test"] = &fakeZone{name: "example.test.", kind: "Native", serial: 2024010101, metadata: map[string][]string{}, rrsets: []pdns_client.Rrset{
			{Name: "example.test.", Type: "SOA", TTL: 3600, Records: []pdns_client.Record{{Content: "ns1.example.test. hostmaster.example.test. 2024010101 3600 600 86400 300"}}},
			{Name: "example.test.", Type: "NS", TTL: 3600, Records: []pdns_client.Record{{Content: "ns1.example.test."}, {Content: "ns.other.org."}}},
			{Name: "ns1.example.test.", Type: "A", TTL: 3600, Records: []pdns_client.Record{{Content: "10.0.0.1"}}},
			{Name: "ns1.example.test.", Type: "AAAA", TTL: 3600, Records: []pdns_client.Record{{Content: "2001:db8::1"}}},
			{Name: "www.example.test.", Type: "A", TTL: 60, Records: []pdns_client.Record{{Content: "10.0.0.80"}}},
		}}
	})
	config := zoneConfig(fake, `
  nameservers = [
    { hostname = "ns1", addresses = ["2001:db8::1", "10.0.0.1"] },
    { hostname = "ns.other.org." },
  ]
  soa = {
    rname   = "hostmaster"
    refresh = 3600
    retry   = 600
    expire  = 86400
    ttl     = 300
  }`)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:             config,
				ResourceName:       "pdns_zone.z",
				ImportState:        true,
				ImportStateId:      "example.test.",
				ImportStatePersist: true,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					want := map[string]string{
						"soa.rname": "hostmaster", "soa.refresh": "3600", "soa.ttl": "300", "soa.create_record": "true",
						"nameservers.#": "2", "nameservers.0.hostname": "ns1", "nameservers.0.addresses.#": "2",
						"nameservers.1.hostname": "ns.other.org.", "serial": "2024010101", "lock_dnsupdate": "false", "ttl": "3600",
					}
					for k, v := range want {
						if got := states[0].Attributes[k]; got != v {
							return fmt.Errorf("%s = %q, want %q", k, got, v)
						}
					}
					for _, k := range []string{"nameservers.0.address", "nameservers.1.address", "nameservers.1.addresses.#"} {
						if v, ok := states[0].Attributes[k]; ok && v != "" && v != "0" {
							return fmt.Errorf("%s = %q, want unset", k, v)
						}
					}
					addresses := []string{states[0].Attributes["nameservers.0.addresses.0"], states[0].Attributes["nameservers.0.addresses.1"]}
					slices.Sort(addresses)
					if !slices.Equal(addresses, []string{"10.0.0.1", "2001:db8::1"}) {
						return fmt.Errorf("nameservers.0.addresses = %v, want [10.0.0.1 2001:db8::1]", addresses)
					}
					return nil
				},
			},
			{
				// The imported zone matches the configuration.
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

func TestZoneResourceErrors(t *testing.T) {
	t.Parallel()

	t.Run("already exists", func(t *testing.T) {
		t.Parallel()
		fake := newFakePDNS(t)
		fake.addZone("example.test.")

		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: testProviderFactories,
			Steps: []resource.TestStep{{
				Config:      zoneConfig(fake, `nameservers = [{ hostname = "ns1" }]`+"\n"+`soa = { rname = "hostmaster" }`),
				ExpectError: regexp.MustCompile(`Zone already exists`),
			}},
		})
	})

	validation := map[string]struct{ body, wantErr string }{
		"name without dot":           {`nameservers = [{ hostname = "ns1" }]` + "\n" + `soa = { rname = "h" }`, `Name must end with a dot`},
		"no nameservers":             {`nameservers = []` + "\n" + `soa = { rname = "h" }`, `at least 1`},
		"invalid legacy address":     {`nameservers = [{ hostname = "ns1", address = "nope" }]` + "\n" + `soa = { rname = "h" }`, `not an IPv4 or IPv6\s+address`},
		"hex hostname address":       {`nameservers = [{ hostname = "ns1", addresses = ["cafe"] }]` + "\n" + `soa = { rname = "h" }`, `"cafe" is not a valid nameserver address`},
		"invalid kind":               {`kind = "Bogus"` + "\n" + `nameservers = [{ hostname = "ns1" }]` + "\n" + `soa = { rname = "h" }`, `Invalid Attribute Value Match`},
		"missing soa":                {`nameservers = [{ hostname = "ns1" }]`, `"soa" is required`},
		"missing soa rname":          {`nameservers = [{ hostname = "ns1" }]` + "\n" + `soa = {}`, `rname`},
		"hostname @":                 {`nameservers = [{ hostname = "@" }]` + "\n" + `soa = { rname = "h" }`, `"@" is not supported`},
		"empty hostname":             {`nameservers = [{ hostname = "" }]` + "\n" + `soa = { rname = "h" }`, `Invalid DNS name`},
		"rname @":                    {`nameservers = [{ hostname = "ns1" }]` + "\n" + `soa = { rname = "@" }`, `"@" is not supported`},
		"rname empty label":          {`nameservers = [{ hostname = "ns1" }]` + "\n" + `soa = { rname = "host..master" }`, `empty label`},
		"rname email":                {`nameservers = [{ hostname = "ns1" }]` + "\n" + `soa = { rname = "hostmaster@example.test" }`, `Write\s+"hostmaster.example.test." instead`},
		"masters on Native":          {`masters = ["192.0.2.1"]` + "\n" + `nameservers = [{ hostname = "ns1" }]` + "\n" + `soa = { rname = "h" }`, `masters requires a secondary zone`},
		"out-of-zone legacy address": {`nameservers = [{ hostname = "ns1" }, { hostname = "ns2.other.org.", address = "10.0.0.2" }]` + "\n" + `soa = { rname = "h" }`, `ns2.other.org. is not inside the zone\s+example.test.`},
		"duplicate nameserver":       {`nameservers = [{ hostname = "ns1" }, { hostname = "ns2" }, { hostname = "NS1.example.test." }]` + "\n" + `soa = { rname = "h" }`, `NS1.example.test. is listed more than once \(at\s+index 0 and 2\)`},
		"dual-stack glue":            {`nameservers = [{ hostname = "ns1", addresses = ["10.0.0.1"] }, { hostname = "ns1", addresses = ["2001:db8::1"] }]` + "\n" + `soa = { rname = "h" }`, `(?s)Duplicate nameserver.*list them in\s+its\s+addresses`},
		"address and addresses":      {`nameservers = [{ hostname = "ns1", address = "10.0.0.1", addresses = ["10.0.0.1"] }]` + "\n" + `soa = { rname = "h" }`, `Invalid Attribute Combination`},
		"empty addresses":            {`nameservers = [{ hostname = "ns1", addresses = [] }]` + "\n" + `soa = { rname = "h" }`, `at least 1`},
		"invalid addresses":          {`nameservers = [{ hostname = "ns1", addresses = ["10.0.0.1", "nope"] }]` + "\n" + `soa = { rname = "h" }`, `"nope" is not a valid nameserver\s+address`},
		"duplicate addresses":        {`nameservers = [{ hostname = "ns1", addresses = ["2001:db8::1", "2001:DB8:0::1"] }]` + "\n" + `soa = { rname = "h" }`, `Duplicate IP address`},
		"out-of-zone addresses":      {`nameservers = [{ hostname = "ns1" }, { hostname = "ns2.other.org.", addresses = ["10.0.0.2", "2001:db8::2"] }]` + "\n" + `soa = { rname = "h" }`, `ns2.other.org. is not inside the zone\s+example.test.`},
		"invalid primary":            {`kind = "Slave"` + "\n" + `masters = ["primary.example.org"]` + "\n" + `nameservers = [{ hostname = "ns1" }]` + "\n" + `soa = { rname = "h" }`, `Invalid primary`},
	}
	for name, tt := range validation {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			config := zoneConfig(fake, tt.body)
			if name == "name without dot" {
				config = strings.Replace(config, `"example.test."`, `"example.test"`, 1)
			}
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []resource.TestStep{{
					Config:      config,
					PlanOnly:    true,
					ExpectError: regexp.MustCompile(tt.wantErr),
				}},
			})
		})
	}
}

// checkDNSUpdateList asserts the zone's TSIG-ALLOW-DNSUPDATE on the fake
// server, ignoring order and spelling.
func checkDNSUpdateList(fake *fakePDNS, zoneName string, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		zone, ok := fake.zone(zoneName)
		if !ok {
			return fmt.Errorf("zone %s does not exist", zoneName)
		}
		if got, want := normalizedNames(zone.metadata[metadataTSIGAllowDNSUpdate]), normalizedNames(want); !slices.Equal(got, want) {
			return fmt.Errorf("zone %s dnsupdate list = %v, want %v", zoneName, got, want)
		}
		return nil
	}
}

func TestZoneResourceDNSUpdateLock(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)

	config := func(lock string, attached bool) string {
		c := zoneConfig(fake, lock+`
  nameservers = [{ hostname = "ns1" }]
  soa         = { rname = "hostmaster" }`) + `
resource "pdns_tsig_key" "a" {
  name = "tenant-a"
  key  = "` + secretA + `"
}
`
		if attached {
			c += `
resource "pdns_zone_tsig_key" "a" {
  zone        = pdns_zone.z.name
  tsig_key_id = pdns_tsig_key.a.id
  dnsupdate   = true
}
`
		}
		return c
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				// Locked from creation, before any key is attached.
				Config: config("lock_dnsupdate = true", false),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "lock_dnsupdate", "true"),
					checkDNSUpdateList(fake, "example.test.", dnsupdateLockKey),
				),
			},
			{
				// Attached keys are listed next to the placeholder.
				Config: config("lock_dnsupdate = true", true),
				Check:  checkDNSUpdateList(fake, "example.test.", dnsupdateLockKey, "tenant-a"),
			},
			{
				// Removing the last key keeps the zone locked.
				Config: config("lock_dnsupdate = true", false),
				Check:  checkDNSUpdateList(fake, "example.test.", dnsupdateLockKey),
			},
			{
				// Placeholder removed out of band: drift, restored in place.
				PreConfig: func() {
					fake.mutate(func(f *fakePDNS) { delete(f.zones["example.test"].metadata, metadataTSIGAllowDNSUpdate) })
				},
				Config: config("lock_dnsupdate = true", false),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate)},
				},
				Check: checkDNSUpdateList(fake, "example.test.", dnsupdateLockKey),
			},
			{
				// Opting out removes only the placeholder.
				Config: config("lock_dnsupdate = false", true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "lock_dnsupdate", "false"),
					checkDNSUpdateList(fake, "example.test.", "tenant-a"),
				),
			},
			{
				Config: config("lock_dnsupdate = false", false),
				Check:  checkDNSUpdateList(fake, "example.test."),
			},
			{
				// Locking again.
				Config: config("lock_dnsupdate = true", true),
				Check:  checkDNSUpdateList(fake, "example.test.", dnsupdateLockKey, "tenant-a"),
			},
		},
	})
}

func TestZoneResourceLockDNSUpdateDefaultsToFalse(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)

	// Servers with dnsupdate-require-tsig do not need the lock, so it is opt-in.
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{{
			Config: zoneConfig(fake, `
  nameservers = [{ hostname = "ns1" }]
  soa         = { rname = "hostmaster" }`),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("pdns_zone.z", "lock_dnsupdate", "false"),
				checkDNSUpdateList(fake, "example.test."),
			),
		}},
	})
}

// assertNeverUnlocked fails the test if the zone is ever stored with a kind
// that applies dynamic updates while TSIG-ALLOW-DNSUPDATE is empty, and
// records the kinds the zone went through.
func assertNeverUnlocked(t *testing.T, fake *fakePDNS, zoneName string) *[]string {
	t.Helper()
	var kinds []string
	fake.afterWrite = func(f *fakePDNS, r *http.Request) {
		z, ok := f.zones[fakeKey(zoneName)]
		if !ok {
			return
		}
		if len(kinds) == 0 || kinds[len(kinds)-1] != z.kind {
			kinds = append(kinds, z.kind)
		}
		if !isSecondaryKind(z.kind) && len(z.metadata[metadataTSIGAllowDNSUpdate]) == 0 {
			t.Errorf("after %s %s the zone is %s without dnsupdate lock", r.Method, r.URL.Path, z.kind)
		}
	}
	return &kinds
}

func TestZoneResourceCreateIsNeverUnlocked(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{"Native", "Master", "Producer"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			kinds := assertNeverUnlocked(t, fake, "example.test.")

			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []resource.TestStep{{
					Config: zoneConfig(fake, `
  kind           = "`+kind+`"
  lock_dnsupdate = true
  nameservers = [{ hostname = "ns1", addresses = ["10.0.0.1"] }]
  soa         = { rname = "hostmaster" }`),
					Check: resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckResourceAttr("pdns_zone.z", "kind", kind),
						checkDNSUpdateList(fake, "example.test.", dnsupdateLockKey),
						checkRRsets(fake, "example.test.",
							"SOA example.test. ns1.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200",
							"A ns1.example.test. 10.0.0.1",
						),
						func(*terraform.State) error {
							if want := []string{"Slave", kind}; !slices.Equal(*kinds, want) {
								return fmt.Errorf("zone kinds = %v, want %v", *kinds, want)
							}
							return nil
						},
					),
				}},
			})
		})
	}
}

func TestZoneResourceUpdateKindAndLockIsNeverUnlocked(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	kinds := assertNeverUnlocked(t, fake, "example.test.")
	config := func(kind, lock string) string {
		return zoneConfig(fake, `
  kind           = "`+kind+`"
  lock_dnsupdate = `+lock+`
  nameservers    = [{ hostname = "ns1" }]
  soa            = { rname = "hostmaster" }`)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: config("Slave", "false")},
			{
				// One change to a kind that applies updates, with lock: the
				// lock is set before the kind switch.
				Config: config("Native", "true"),
				Check:  checkDNSUpdateList(fake, "example.test.", dnsupdateLockKey),
			},
			{
				// And back: the lock is removed after the switch to Slave.
				Config: config("Slave", "false"),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkDNSUpdateList(fake, "example.test."),
					func(*terraform.State) error {
						if want := []string{"Slave", "Native", "Slave"}; !slices.Equal(*kinds, want) {
							return fmt.Errorf("zone kinds = %v, want %v", *kinds, want)
						}
						return nil
					},
				),
			},
		},
	})
}

func TestZoneResourceCreateDirect(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		body      string
		wantKinds []string
		wantLock  []string
	}{
		// Not locked: no detour through Slave.
		"unlocked": {`lock_dnsupdate = false`, []string{"Native"}, nil},
		// Secondary zones never apply updates: created directly, then locked.
		"secondary": {"kind = \"Slave\"\nlock_dnsupdate = true", []string{"Slave"}, []string{dnsupdateLockKey}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			var kinds []string
			fake.afterWrite = func(f *fakePDNS, _ *http.Request) {
				if z, ok := f.zones["example.test"]; ok && (len(kinds) == 0 || kinds[len(kinds)-1] != z.kind) {
					kinds = append(kinds, z.kind)
				}
			}

			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []resource.TestStep{{
					Config: zoneConfig(fake, tt.body+`
  nameservers = [{ hostname = "ns1" }]
  soa         = { rname = "hostmaster" }`),
					Check: resource.ComposeAggregateTestCheckFunc(
						checkDNSUpdateList(fake, "example.test.", tt.wantLock...),
						func(*terraform.State) error {
							if !slices.Equal(kinds, tt.wantKinds) {
								return fmt.Errorf("zone kinds = %v, want %v", kinds, tt.wantKinds)
							}
							return nil
						},
					),
				}},
			})
		})
	}
}

func TestZoneResourceCreateRollsBack(t *testing.T) {
	t.Parallel()

	lockFails := func(r *http.Request) bool {
		return r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/metadata/")
	}
	steps := map[string]struct {
		kind   string
		reject func(r *http.Request) bool
	}{
		"lock fails": {"Native", lockFails},
		"kind switch fails": {"Native", func(r *http.Request) bool {
			return r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/zones/example.test.")
		}},
		// Secondary zones are created directly and locked afterwards.
		"Slave lock fails":    {"Slave", lockFails},
		"Consumer lock fails": {"Consumer", lockFails},
	}
	for name, tt := range steps {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			fake.reject = tt.reject

			config := zoneConfig(fake, `
  kind           = "`+tt.kind+`"
  lock_dnsupdate = true
  nameservers    = [{ hostname = "ns1" }]
  soa            = { rname = "hostmaster" }`)

			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []resource.TestStep{
					{
						Config:      config,
						ExpectError: regexp.MustCompile(`rejected by test`),
					},
					{
						// Nothing was left behind, so the next apply succeeds.
						PreConfig: func() { fake.mutate(func(f *fakePDNS) { f.reject = nil }) },
						Config:    config,
						Check:     checkDNSUpdateList(fake, "example.test.", dnsupdateLockKey),
					},
				},
				// The half-created zone is removed again.
				CheckDestroy: checkZoneGone(fake, "example.test."),
			})
		})
	}
}

func TestZoneResourceDeletedOutOfBand(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	config := zoneConfig(fake, `
  nameservers = [{ hostname = "ns1" }]
  soa         = { rname = "hostmaster" }`) + `
resource "pdns_record" "www" {
  zone    = pdns_zone.z.name
  name    = "www"
  type    = "A"
  records = ["10.0.0.1"]
}
`
	deleteZone := func() { fake.mutate(func(f *fakePDNS) { delete(f.zones, "example.test") }) }

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: config},
			{
				// Refresh removes zone and record from state; apply re-creates both.
				PreConfig: deleteZone,
				Config:    config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionCreate),
						plancheck.ExpectResourceAction("pdns_record.www", plancheck.ResourceActionCreate),
					},
				},
				Check: checkRRsets(fake, "example.test.",
					"SOA example.test. ns1.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200",
					"A www.example.test. 10.0.0.1",
				),
			},
			{
				// Destroy succeeds although the zone is already gone.
				PreConfig: deleteZone,
				Config:    fake.providerConfig(),
				Destroy:   true,
			},
		},
	})
}

func TestZoneResourceCreateWithDNSSEC(t *testing.T) {
	t.Parallel()

	for _, lock := range []string{"false", "true"} {
		t.Run("lock_dnsupdate="+lock, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)

			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []resource.TestStep{{
					Config: zoneConfig(fake, `
  dnssec         = true
  lock_dnsupdate = `+lock+`
  nameservers    = [{ hostname = "ns1" }]
  soa            = { rname = "hostmaster" }`),
					Check: resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckResourceAttr("pdns_zone.z", "dnssec", "true"),
						func(*terraform.State) error {
							if zone, _ := fake.zone("example.test."); zone.kind != "Native" || !zone.secured() {
								return fmt.Errorf("zone kind=%s dnssec=%v, want Native and signed", zone.kind, zone.secured())
							}
							return nil
						},
					),
				}},
			})
		})
	}
}

func TestZoneResourceUpdateWithoutSOARecord(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	defaultSOA := "SOA example.test. a.misconfigured.dns.server.invalid. hostmaster.example.test. SERIAL 10800 3600 604800 3600"
	config := func(nameserver, soa string) string {
		return zoneConfig(fake, `
  nameservers = [{ hostname = "`+nameserver+`" }]
  soa         = { create_record = false, `+soa+` }`)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config("ns1", `rname = "hostmaster"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkRRsets(fake, "example.test.", defaultSOA),
					// The serial of the server's SOA record, as Read stores it.
					resource.TestCheckResourceAttr("pdns_zone.z", "serial", "0"),
				),
			},
			{
				// The provider does not manage the SOA record: changing soa
				// or the first nameserver leaves it alone.
				Config: config("ns1", `rname = "admin", refresh = 3600`),
				Check:  checkRRsets(fake, "example.test.", defaultSOA),
			},
			{
				Config: config("ns2", `rname = "admin", refresh = 3600`),
				Check:  checkRRsets(fake, "example.test.", defaultSOA),
			},
		},
	})
}

func TestZoneResourceRemoveNameserverWithDeletedGlue(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	config := func(ns string) string {
		return zoneConfig(fake, `
  nameservers = [`+ns+`]
  soa         = { rname = "hostmaster" }`)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: config(`{ hostname = "ns1", addresses = ["10.0.0.1"] }, { hostname = "ns2", addresses = ["10.0.0.2"] }`)},
			{
				// ns2's glue is deleted out of band (read back as null
				// addresses) and ns2 is removed in the same apply.
				PreConfig: func() { setGlue(fake, "example.test.", "ns2.example.test.") },
				Config:    config(`{ hostname = "ns1", addresses = ["10.0.0.1"] }`),
				Check: checkRRsets(fake, "example.test.",
					"SOA example.test. ns1.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200",
					"A ns1.example.test. 10.0.0.1",
				),
			},
		},
	})
}

// checkZoneTTLs asserts the TTL of the SOA, NS and A/AAAA rrsets of a zone on
// the fake server.
func checkZoneTTLs(fake *fakePDNS, zoneName string, ttl int64) resource.TestCheckFunc {
	return func(*terraform.State) error {
		zone, ok := fake.zone(zoneName)
		if !ok {
			return fmt.Errorf("zone %s does not exist", zoneName)
		}
		for _, rr := range zone.rrsets {
			if slices.Contains([]string{"SOA", "NS", "A", "AAAA"}, rr.Type) && rr.TTL != ttl {
				return fmt.Errorf("TTL of %s %s = %d, want %d", rr.Type, rr.Name, rr.TTL, ttl)
			}
		}
		return nil
	}
}

func TestZoneResourceTTL(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	config := func(ttl, nameservers string) string {
		return zoneConfig(fake, ttl+`
  nameservers = [`+nameservers+`]
  soa         = { rname = "hostmaster" }`)
	}
	two := `{ hostname = "ns1", addresses = ["10.0.0.1"] }, { hostname = "ns2", addresses = ["2001:db8::2"] }`
	update := resource.ConfigPlanChecks{
		PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate)},
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      config("ttl = 0", two),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`must be at least 1`),
			},
			{
				// The SOA, NS and glue rrsets get the default TTL, not 0.
				Config: config("", two),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "ttl", "3600"),
					checkZoneTTLs(fake, "example.test.", 3600),
				),
			},
			{
				// A nameserver change keeps the TTL of the replaced rrsets.
				Config: config("", `{ hostname = "ns1", addresses = ["10.0.0.1"] }, { hostname = "ns3", addresses = ["10.0.0.3"] }`),
				Check:  checkZoneTTLs(fake, "example.test.", 3600),
			},
			{
				// Changing the TTL rewrites all of them in place.
				Config:           config("ttl = 300", `{ hostname = "ns1", addresses = ["10.0.0.1"] }, { hostname = "ns3", addresses = ["10.0.0.3"] }`),
				ConfigPlanChecks: update,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "ttl", "300"),
					checkZoneTTLs(fake, "example.test.", 300),
				),
			},
			{
				// The SOA TTL changed out of band: the drift is reported and
				// repaired.
				PreConfig: func() {
					fake.mutate(func(f *fakePDNS) {
						z := f.zones["example.test"]
						for i := range z.rrsets {
							if z.rrsets[i].Type == "SOA" {
								z.rrsets[i].TTL = 0
							}
						}
					})
				},
				Config:           config("ttl = 300", `{ hostname = "ns1", addresses = ["10.0.0.1"] }, { hostname = "ns3", addresses = ["10.0.0.3"] }`),
				ConfigPlanChecks: update,
				Check:            checkZoneTTLs(fake, "example.test.", 300),
			},
		},
	})
}

func TestZoneResourceTTLWithoutSOARecord(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	config := func(ttl string) string {
		return zoneConfig(fake, ttl+`
  nameservers = [{ hostname = "ns1", addresses = ["10.0.0.1"] }]
  soa = {
    rname         = "hostmaster"
    create_record = false
  }`)
	}
	glueAndNS := func(ttl int64) resource.TestCheckFunc {
		return func(*terraform.State) error {
			zone, _ := fake.zone("example.test.")
			for _, rr := range zone.rrsets {
				if rr.Type != "SOA" && rr.TTL != ttl {
					return fmt.Errorf("TTL of %s %s = %d, want %d", rr.Type, rr.Name, rr.TTL, ttl)
				}
			}
			return nil
		}
	}

	// The SOA record is PowerDNS's (TTL 3600); the ttl is read from the NS
	// rrset, so a ttl other than that of the SOA record shows no diff.
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: config("ttl = 120"), Check: glueAndNS(120)},
			{
				Config: config("ttl = 120"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{Config: config("ttl = 60"), Check: glueAndNS(60)},
		},
	})
}

func TestReadZoneTTL(t *testing.T) {
	t.Parallel()
	soa := func(createRecord bool) types.Object {
		return types.ObjectValueMust(SOAModel{}.AttributeTypes(), map[string]attr.Value{
			"rname": types.StringValue("hostmaster"), "refresh": types.Int64Value(1), "retry": types.Int64Value(1),
			"expire": types.Int64Value(1), "ttl": types.Int64Value(1), "create_record": types.BoolValue(createRecord),
		})
	}
	// Rrsets with differing TTLs, as in an imported zone.
	zone := pdns_client.PDNSZone{Name: "example.com.", Rrsets: []pdns_client.Rrset{
		{Type: "A", Name: "www.example.com.", TTL: 60},
		{Type: "NS", Name: "example.com.", TTL: 86400},
		{Type: "SOA", Name: "EXAMPLE.com", TTL: 300},
		{Type: "SOA", Name: "sub.example.com.", TTL: 30},
	}}
	tests := map[string]struct {
		zone    pdns_client.PDNSZone
		soa     types.Object
		current types.Int64
		want    int64
	}{
		"from SOA":              {zone, soa(true), types.Int64Value(3600), 300},
		"import":                {zone, types.ObjectNull(SOAModel{}.AttributeTypes()), types.Int64Null(), 300},
		"without SOA record":    {zone, soa(false), types.Int64Value(3600), 86400},
		"no rrsets, keep":       {pdns_client.PDNSZone{Name: "example.com."}, soa(true), types.Int64Value(42), 42},
		"no rrsets, null":       {pdns_client.PDNSZone{Name: "example.com."}, soa(true), types.Int64Null(), defaultZoneTTL},
		"no rrsets, unknown":    {pdns_client.PDNSZone{Name: "example.com."}, soa(true), types.Int64Unknown(), defaultZoneTTL},
		"written with TTL zero": {pdns_client.PDNSZone{Name: "example.com.", Rrsets: []pdns_client.Rrset{{Type: "SOA", Name: "example.com."}}}, soa(true), types.Int64Value(3600), 0},
	}
	for name, tt := range tests {
		if got := readZoneTTL(tt.zone, tt.soa, tt.current); got.ValueInt64() != tt.want || got.IsNull() || got.IsUnknown() {
			t.Errorf("%s: readZoneTTL = %v, want %d", name, got, tt.want)
		}
	}
}

// setSOASerial sets the serial of the SOA record of a zone on the fake server,
// as a change made outside of Terraform.
func setSOASerial(fake *fakePDNS, zoneName, serial string) {
	fake.mutate(func(f *fakePDNS) {
		z := f.zones[fakeKey(zoneName)]
		for i, rr := range z.rrsets {
			if rr.Type == "SOA" {
				fields := strings.Fields(rr.Records[0].Content)
				fields[2] = serial
				z.rrsets[i].Records = []pdns_client.Record{{Content: strings.Join(fields, " ")}}
			}
		}
		z.updateSerial()
	})
}

func TestZoneResourceSerialNeverDecreases(t *testing.T) {
	t.Parallel()
	today := time.Now().Format("20060102")
	tomorrow := time.Now().AddDate(0, 0, 1).Format("20060102")

	tests := map[string]struct{ current, want string }{
		// Not YYYYMMDD100, which PowerDNS rejects.
		"last of the day": {today + "99", tomorrow + "00"},
		"future date":     {"2099010101", "2099010102"},
		"tomorrow":        {tomorrow + "00", tomorrow + "01"},
		"imported high":   {"4000000000", "4000000001"},
		"no date":         {"7", today + "01"},
	}
	for label, tt := range tests {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			config := func(refresh int) string {
				return zoneConfig(fake, fmt.Sprintf(`
  nameservers = [{ hostname = "ns1" }]
  soa         = { rname = "hostmaster", refresh = %d }`, refresh))
			}
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: testProviderFactories,
				Steps: []resource.TestStep{
					{Config: config(3600)},
					{
						PreConfig:    func() { setSOASerial(fake, "example.test.", tt.current) },
						RefreshState: true,
						Check:        resource.TestCheckResourceAttr("pdns_zone.z", "serial", tt.current),
					},
					{
						Config: config(7200),
						Check:  resource.TestCheckResourceAttr("pdns_zone.z", "serial", tt.want),
					},
				},
			})
		})
	}
}

func TestZoneResourceUppercaseName(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	config := fake.providerConfig() + `
resource "pdns_zone" "z" {
  name        = "Example.Test."
  nameservers = [{ hostname = "ns1", addresses = ["10.0.0.1"] }]
  soa         = { rname = "hostmaster" }
}
`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             checkZoneGone(fake, "example.test."),
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_zone.z", "name", "Example.Test."),
					checkRRsets(fake, "example.test.",
						"SOA example.test. ns1.Example.Test. hostmaster.Example.Test. SERIAL 86400 7200 4000000 11200",
						"A ns1.example.test. 10.0.0.1",
					),
				),
			},
			{
				// The server returns the name lowercased: no diff, so no
				// replacement.
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// An import keeps the spelling of the import ID.
				Config:                               config,
				ResourceName:                         "pdns_zone.z",
				ImportState:                          true,
				ImportStateId:                        "Example.Test.",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "name",
			},
		},
	})
}

func TestZoneNameValue(t *testing.T) {
	t.Parallel()
	tests := []struct {
		server  string
		current types.String
		want    string
	}{
		{"example.test.", types.StringValue("Example.Test."), "Example.Test."},
		{"example.test.", types.StringValue("example.test."), "example.test."},
		// Import IDs without trailing dot take the server's name, which the
		// name attribute requires to end with a dot.
		{"example.test.", types.StringValue("Example.Test"), "example.test."},
		{"example.test.", types.StringValue("other.test."), "example.test."},
		{"example.test.", types.StringNull(), "example.test."},
		{"example.test.", types.StringUnknown(), "example.test."},
	}
	for _, tt := range tests {
		if got := zoneNameValue(tt.server, tt.current); got.ValueString() != tt.want {
			t.Errorf("zoneNameValue(%q, %v) = %v, want %q", tt.server, tt.current, got, tt.want)
		}
	}
}

func TestZoneResourceNameserverRespelled(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	config := func(ns1, ns2 string) string {
		return zoneConfig(fake, `
  nameservers = [
    { hostname = "`+ns1+`", addresses = ["10.0.0.1"] },
    { hostname = "`+ns2+`", addresses = ["2001:db8::2"] },
  ]
  soa = { rname = "hostmaster" }`)
	}
	glue := func(primary string) resource.TestCheckFunc {
		return checkRRsets(fake, "example.test.",
			"SOA example.test. "+primary+" hostmaster.example.test. SERIAL 86400 7200 4000000 11200",
			"A ns1.example.test. 10.0.0.1",
			"AAAA ns2.example.test. 2001:db8::2",
		)
	}

	// Respelling a hostname with the same addresses keeps its glue record.
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{Config: config("ns1", "ns2"), Check: glue("ns1.example.test.")},
			{Config: config("ns1.example.test.", "NS2"), Check: glue("ns1.example.test.")},
			{Config: config("NS1", "ns2.Example.Test."), Check: glue("NS1.example.test.")},
			{Config: config("ns1", "ns2"), Check: glue("ns1.example.test.")},
		},
	})
}

// glueChanges records the A/AAAA rrset changes the provider sends in PATCH
// requests to the fake server, as "CHANGETYPE TYPE name" lines, and fails
// the test if a PATCH deletes an rrset it also replaces (PowerDNS applies
// the changes in order, so the glue record would be lost).
type glueChanges struct {
	t       *testing.T
	mu      sync.Mutex
	changes []string
}

func recordGlueChanges(t *testing.T, fake *fakePDNS) *glueChanges {
	t.Helper()
	g := &glueChanges{t: t}
	fake.onPatch = func(r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read PATCH body: %v", err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var zone pdns_client.PDNSZone
		if err := json.Unmarshal(body, &zone); err != nil {
			t.Errorf("decode PATCH body: %v", err)
			return
		}
		changetypes := map[string][]string{}
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, rr := range zone.Rrsets {
			if rr.Type != "A" && rr.Type != "AAAA" {
				continue
			}
			key := rr.Type + " " + strings.ToLower(rr.Name)
			changetypes[key] = append(changetypes[key], rr.Changetype)
			g.changes = append(g.changes, rr.Changetype+" "+key)
		}
		for key, types := range changetypes {
			if len(types) > 1 {
				t.Errorf("PATCH changes %s more than once: %v", key, types)
			}
		}
	}
	return g
}

// reset forgets the recorded changes, for use in PreConfig.
func (g *glueChanges) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.changes = nil
}

// check asserts the glue changes recorded since the last reset.
func (g *glueChanges) check(want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		g.mu.Lock()
		defer g.mu.Unlock()
		got := slices.Clone(g.changes)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			return fmt.Errorf("glue changes =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
		return nil
	}
}

// TestZoneResourceDualStackGlue changes the glue of nameservers with
// addresses and records the rrset changes. Its later steps are legacy
// coverage of switching between addresses and the deprecated address.
func TestZoneResourceDualStackGlue(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	changes := recordGlueChanges(t, fake)
	soa := "SOA example.test. ns1.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200"
	config := func(ttl, ns1, ns2 string) string {
		return zoneConfig(fake, ttl+`
  nameservers = [
    { hostname = "ns1", `+ns1+` },
    { hostname = "ns2", `+ns2+` },
    { hostname = "ns3.other.org." },
  ]
  soa = { rname = "hostmaster" }`)
	}
	step := func(ns1, ns2 string, check ...resource.TestCheckFunc) resource.TestStep {
		return resource.TestStep{
			PreConfig: changes.reset,
			Config:    config("", ns1, ns2),
			Check:     resource.ComposeAggregateTestCheckFunc(check...),
		}
	}
	dualStack := `addresses = ["10.0.0.1", "2001:db8::1"]`
	ns2 := `addresses = ["10.0.0.2"]`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			step(dualStack, ns2,
				checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1", "AAAA ns1.example.test. 2001:db8::1", "A ns2.example.test. 10.0.0.2"),
				resource.TestCheckTypeSetElemAttr("pdns_zone.z", "nameservers.0.addresses.*", "10.0.0.1"),
				resource.TestCheckTypeSetElemAttr("pdns_zone.z", "nameservers.0.addresses.*", "2001:db8::1"),
				resource.TestCheckNoResourceAttr("pdns_zone.z", "nameservers.0.address"),
				resource.TestCheckResourceAttr("pdns_zone.z", "nameservers.1.addresses.#", "1"),
				resource.TestCheckNoResourceAttr("pdns_zone.z", "nameservers.1.address"),
			),
			// Several addresses per family: one rrset each.
			step(`addresses = ["2001:db8::2", "10.0.0.11", "2001:db8::1", "10.0.0.1"]`, ns2,
				checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1,10.0.0.11", "AAAA ns1.example.test. 2001:db8::1,2001:db8::2", "A ns2.example.test. 10.0.0.2"),
				changes.check("REPLACE A ns1.example.test.", "REPLACE AAAA ns1.example.test."),
			),
			// Removing all IPv6 addresses deletes the AAAA rrset only.
			step(`addresses = ["10.0.0.1", "10.0.0.11"]`, ns2,
				checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1,10.0.0.11", "A ns2.example.test. 10.0.0.2"),
				changes.check("DELETE AAAA ns1.example.test."),
			),
			// Adding an IPv6 address writes the AAAA rrset and keeps the A one.
			step(`addresses = ["10.0.0.1", "10.0.0.11", "2001:db8::1"]`, ns2,
				checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1,10.0.0.11", "AAAA ns1.example.test. 2001:db8::1", "A ns2.example.test. 10.0.0.2"),
				changes.check("REPLACE AAAA ns1.example.test."),
			),
			// Legacy coverage from here on: switching between addresses and
			// the deprecated address. Moving the same address from
			// addresses to address changes no glue record (only ns1's A
			// rrset changes, back to one address).
			step(dualStack, `address = "10.0.0.2"`,
				checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1", "AAAA ns1.example.test. 2001:db8::1", "A ns2.example.test. 10.0.0.2"),
				changes.check("REPLACE A ns1.example.test."),
				resource.TestCheckResourceAttr("pdns_zone.z", "nameservers.1.address", "10.0.0.2"),
				resource.TestCheckNoResourceAttr("pdns_zone.z", "nameservers.1.addresses"),
			),
			// And back to addresses: no glue change either.
			step(dualStack, ns2,
				checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1", "AAAA ns1.example.test. 2001:db8::1", "A ns2.example.test. 10.0.0.2"),
				changes.check(),
				resource.TestCheckNoResourceAttr("pdns_zone.z", "nameservers.1.address"),
				resource.TestCheckResourceAttr("pdns_zone.z", "nameservers.1.addresses.#", "1"),
			),
			step(dualStack, `address = "10.0.0.2"`,
				checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1", "AAAA ns1.example.test. 2001:db8::1", "A ns2.example.test. 10.0.0.2"),
				changes.check(),
			),
			// From address to dual-stack addresses: only the AAAA rrset is new.
			step(dualStack, `addresses = ["10.0.0.2", "2001:db8::2"]`,
				checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1", "AAAA ns1.example.test. 2001:db8::1", "A ns2.example.test. 10.0.0.2", "AAAA ns2.example.test. 2001:db8::2"),
				changes.check("REPLACE AAAA ns2.example.test."),
			),
			// From dual-stack addresses to an IPv6 address: the A rrset goes.
			step(dualStack, `address = "2001:db8::2"`,
				checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1", "AAAA ns1.example.test. 2001:db8::1", "AAAA ns2.example.test. 2001:db8::2"),
				changes.check("DELETE A ns2.example.test."),
			),
			{
				// A TTL change rewrites both rrsets of a dual-stack nameserver.
				PreConfig: changes.reset,
				Config:    config("ttl = 300", dualStack, `address = "2001:db8::2"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkZoneTTLs(fake, "example.test.", 300),
					changes.check("REPLACE A ns1.example.test.", "REPLACE AAAA ns1.example.test.", "REPLACE AAAA ns2.example.test."),
				),
			},
			{
				// Removing the nameserver deletes both rrsets; moving ns2 from
				// address to addresses with the same address changes none.
				PreConfig: changes.reset,
				Config: zoneConfig(fake, `
  ttl         = 300
  nameservers = [{ hostname = "ns2", addresses = ["2001:db8::2"] }]
  soa         = { rname = "hostmaster" }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkRRsets(fake, "example.test.", "SOA example.test. ns2.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200", "AAAA ns2.example.test. 2001:db8::2"),
					changes.check("DELETE A ns1.example.test.", "DELETE AAAA ns1.example.test."),
				),
			},
		},
	})
}

// setRRset replaces the rrset of the given type at name in the fake zone; no
// contents removes it.
func setRRset(fake *fakePDNS, zoneName, name, typ string, contents ...string) {
	fake.mutate(func(f *fakePDNS) {
		z := f.zones[fakeKey(zoneName)]
		z.rrsets = slices.DeleteFunc(z.rrsets, func(rr pdns_client.Rrset) bool { return rr.Name == name && rr.Type == typ })
		if len(contents) > 0 {
			z.rrsets = append(z.rrsets, fakeStoreRrset(pdns_client.Rrset{Name: name, Type: typ, TTL: 3600, Records: lo.Map(contents, func(c string, _ int) pdns_client.Record {
				return pdns_client.Record{Content: c}
			})}))
		}
	})
}

func TestZoneResourceDualStackDrift(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	config := zoneConfig(fake, `
  nameservers = [
    { hostname = "ns1", addresses = ["10.0.0.1", "2001:DB8::1"] },
    { hostname = "ns2", addresses = ["10.0.0.2"] },
    # Legacy coverage: ns3 keeps the deprecated address.
    { hostname = "ns3", address = "10.0.0.3" },
  ]
  soa = { rname = "hostmaster" }`)
	want := checkRRsets(fake, "example.test.",
		"SOA example.test. ns1.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200",
		"A ns1.example.test. 10.0.0.1",
		"AAAA ns1.example.test. 2001:db8::1",
		"A ns2.example.test. 10.0.0.2",
		"A ns3.example.test. 10.0.0.3",
	)
	driftStep := func(mutate func()) resource.TestStep {
		return resource.TestStep{
			PreConfig: mutate,
			Config:    config,
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate)},
			},
			Check: want,
		}
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			// The IPv6 address in another spelling than the server's is no diff.
			{Config: config, Check: want},
			// Changes out of band to either rrset are drift and restored.
			driftStep(func() { setRRset(fake, "example.test.", "ns1.example.test.", "AAAA", "2001:db8::9") }),
			driftStep(func() { setRRset(fake, "example.test.", "ns1.example.test.", "AAAA") }),
			driftStep(func() { setRRset(fake, "example.test.", "ns1.example.test.", "A", "10.0.0.1", "10.0.0.8") }),
			driftStep(func() { setRRset(fake, "example.test.", "ns1.example.test.", "A") }),
			driftStep(func() {
				setRRset(fake, "example.test.", "ns1.example.test.", "A")
				setRRset(fake, "example.test.", "ns1.example.test.", "AAAA")
			}),
			// addresses manages both families: an AAAA rrset added out of
			// band to a nameserver with IPv4 addresses only is deleted.
			driftStep(func() { setRRset(fake, "example.test.", "ns2.example.test.", "AAAA", "2001:db8::2") }),
			{
				// The deprecated address only manages the rrset of its family.
				PreConfig: func() { setRRset(fake, "example.test.", "ns3.example.test.", "AAAA", "2001:db8::3") },
				Config:    config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// TestZoneResourceImportLegacyAddress is legacy coverage: it imports a zone
// whose configuration still uses the deprecated address. Glue imports as
// addresses, so the first plan moves it to address in place, without
// changing any glue record.
func TestZoneResourceImportLegacyAddress(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	changes := recordGlueChanges(t, fake)
	soa := "SOA example.test. ns1.example.test. hostmaster.example.test. SERIAL 86400 7200 4000000 11200"
	fake.mutate(func(f *fakePDNS) {
		f.zones["example.test"] = &fakeZone{name: "example.test.", kind: "Native", serial: 2024010101, metadata: map[string][]string{}, rrsets: []pdns_client.Rrset{
			{Name: "example.test.", Type: "SOA", TTL: 3600, Records: []pdns_client.Record{{Content: "ns1.example.test. hostmaster.example.test. 2024010101 86400 7200 4000000 11200"}}},
			{Name: "example.test.", Type: "NS", TTL: 3600, Records: []pdns_client.Record{{Content: "ns1.example.test."}}},
			{Name: "ns1.example.test.", Type: "A", TTL: 3600, Records: []pdns_client.Record{{Content: "10.0.0.1"}}},
		}}
	})
	config := zoneConfig(fake, `
  nameservers = [{ hostname = "ns1", address = "10.0.0.1" }]
  soa         = { rname = "hostmaster" }`)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:             config,
				ResourceName:       "pdns_zone.z",
				ImportState:        true,
				ImportStateId:      "example.test.",
				ImportStatePersist: true,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if got := states[0].Attributes["nameservers.0.addresses.0"]; got != "10.0.0.1" {
						return fmt.Errorf("nameservers.0.addresses.0 = %q, want 10.0.0.1", got)
					}
					return nil
				},
			},
			{
				PreConfig: changes.reset,
				Config:    config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_zone.z", plancheck.ResourceActionUpdate)},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					checkRRsets(fake, "example.test.", soa, "A ns1.example.test. 10.0.0.1"),
					changes.check(),
					resource.TestCheckResourceAttr("pdns_zone.z", "nameservers.0.address", "10.0.0.1"),
				),
			},
		},
	})
}
