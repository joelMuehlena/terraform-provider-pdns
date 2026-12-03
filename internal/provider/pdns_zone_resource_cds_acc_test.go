package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/miekg/dns"
)

// checkCDSMetadata asserts the zone's PUBLISH-CDS and PUBLISH-CDNSKEY
// metadata on the server, nil for a kind that is not set.
func (e *accEnv) checkCDSMetadata(zone string, cds, cdnskey []string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		metadata, err := e.client.ListZoneMetadata(context.Background(), zone)
		if err != nil {
			return err
		}
		got := map[string][]string{}
		for _, md := range metadata {
			got[strings.ToUpper(md.Kind)] = md.Metadata
		}
		for kind, want := range map[string][]string{metadataPublishCDS: cds, metadataPublishCDNSKEY: cdnskey} {
			if !slices.Equal(got[kind], want) {
				return fmt.Errorf("zone %s: %s = %q, want %q", zone, kind, got[kind], want)
			}
		}
		return nil
	}
}

// queryApex returns the records of type qtype at the apex of zone, as
// "<rdata>" in the form PowerDNS's API uses (hex digests in lower case).
func queryApex(addr, zone string, qtype uint16) ([]string, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(zone), qtype)
	resp, _, err := (&dns.Client{Net: "tcp"}).Exchange(msg, addr)
	if err != nil {
		return nil, err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("%s %s: rcode %s", zone, dns.TypeToString[qtype], dns.RcodeToString[resp.Rcode])
	}
	var out []string
	for _, rr := range resp.Answer {
		switch rr := rr.(type) {
		case *dns.CDS:
			out = append(out, fmt.Sprintf("%d %d %d %s", rr.KeyTag, rr.Algorithm, rr.DigestType, strings.ToLower(rr.Digest)))
		case *dns.CDNSKEY:
			out = append(out, fmt.Sprintf("%d %d %d %s", rr.Flags, rr.Protocol, rr.Algorithm, rr.PublicKey))
		}
	}
	slices.Sort(out)
	return out, nil
}

// flushCache purges the server's cached answers of the zone.
func (e *accEnv) flushCache(zone string) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut,
		e.endpoint+"/api/v1/servers/localhost/cache/flush?domain="+url.QueryEscape(zone), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", e.apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("flushing the cache of %s: status %d", zone, resp.StatusCode)
	}
	return nil
}

// checkApexRecords asserts the CDS or CDNSKEY records PowerDNS serves at the
// zone apex, as computed by want from the state. PowerDNS caches answers for
// cache-ttl (20 seconds by default), and a metadata change does not purge
// them, so the zone's cache is flushed first; it still retries for a while,
// in case the server caches elsewhere.
func (e *accEnv) checkApexRecords(zone string, qtype uint16, want func(*terraform.State) ([]string, error)) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		expected, err := want(s)
		if err != nil {
			return err
		}
		slices.Sort(expected)
		if err := e.flushCache(zone); err != nil {
			return err
		}
		deadline := time.Now().Add(45 * time.Second)
		for {
			got, err := queryApex(e.dnsAddr, zone, qtype)
			if err == nil && slices.Equal(got, expected) {
				return nil
			}
			if time.Now().After(deadline) {
				if err != nil {
					return err
				}
				return fmt.Errorf("%s %s = %q, want %q", zone, dns.TypeToString[qtype], got, expected)
			}
			time.Sleep(time.Second)
		}
	}
}

// keyDS returns the DS records of the key resource with the given digest
// types, as the CDS records PowerDNS publishes for them.
func keyDS(resourceName string, digestTypes ...string) func(*terraform.State) ([]string, error) {
	return func(s *terraform.State) ([]string, error) {
		rs, ok := s.RootModule().Resources[resourceName]
		if !ok {
			return nil, fmt.Errorf("%s not in state", resourceName)
		}
		var out []string
		for key, value := range rs.Primary.Attributes {
			if strings.HasPrefix(key, "ds.") && key != "ds.#" {
				if fields := strings.Fields(value); len(fields) == 4 && slices.Contains(digestTypes, fields[2]) {
					out = append(out, value)
				}
			}
		}
		if len(out) != len(digestTypes) {
			return nil, fmt.Errorf("%s has DS records %v, want digest types %v", resourceName, out, digestTypes)
		}
		return out, nil
	}
}

// keyDNSKEY returns the DNSKEY of the key resource, as the CDNSKEY record
// PowerDNS publishes for it.
func keyDNSKEY(resourceName string) func(*terraform.State) ([]string, error) {
	return func(s *terraform.State) ([]string, error) {
		rs, ok := s.RootModule().Resources[resourceName]
		if !ok {
			return nil, fmt.Errorf("%s not in state", resourceName)
		}
		return []string{rs.Primary.Attributes["dnskey"]}, nil
	}
}

// records returns fixed records for checkApexRecords.
func records(want ...string) func(*terraform.State) ([]string, error) {
	return func(*terraform.State) ([]string, error) { return want, nil }
}

// TestAccZoneResourceCDS runs publish_cds and publish_cdnskey through their
// lifecycle on a real server, with a zone signed by a pdns_dnssec_key CSK:
// the metadata is written as PowerDNS reads it, and, with PDNS_ACC_DNS_ADDR,
// the CDS and CDNSKEY records PowerDNS serves are those of the key, the
// delete records, and none once the attributes are removed.
func TestAccZoneResourceCDS(t *testing.T) {
	env := testAccPreCheck(t)
	env.dnsAddr = os.Getenv("PDNS_ACC_DNS_ADDR")
	zone := env.zoneName(t, "zone-cds")
	config := func(body string) string {
		return accZoneConfig(env, zone, `
  nameservers = [{ hostname = "ns1.example.net." }]
  soa         = { rname = "hostmaster" }
  `+body) + `
resource "pdns_dnssec_key" "k" {
  zone      = pdns_zone.z.name
  key_type  = "csk"
  algorithm = "ecdsa256"
  active    = true
}
`
	}
	empty := resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
	// dnsChecks adds the DNS checks when the DNS listener is configured.
	dnsChecks := func(checks ...resource.TestCheckFunc) resource.TestCheckFunc {
		if env.dnsAddr == "" {
			return func(*terraform.State) error { return nil }
		}
		return resource.ComposeAggregateTestCheckFunc(checks...)
	}

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             env.checkZoneGone(zone),
		Steps: []resource.TestStep{
			{
				Config:           config("publish_cds = [\"2\"]\n  publish_cdnskey = \"1\""),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkCDSMetadata(zone, []string{"2"}, []string{"1"}),
					dnsChecks(
						env.checkApexRecords(zone, dns.TypeCDS, keyDS("pdns_dnssec_key.k", "2")),
						env.checkApexRecords(zone, dns.TypeCDNSKEY, keyDNSKEY("pdns_dnssec_key.k")),
					),
				),
			},
			{
				Config:           config("publish_cds = [\"4\", \"2\"]\n  publish_cdnskey = \"1\""),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkCDSMetadata(zone, []string{"2,4"}, []string{"1"}),
					dnsChecks(env.checkApexRecords(zone, dns.TypeCDS, keyDS("pdns_dnssec_key.k", "2", "4"))),
				),
			},
			{
				// The key's cds follows after the refresh of the previous
				// step's empty-plan check.
				Config:           config("publish_cds = [\"4\", \"2\"]\n  publish_cdnskey = \"1\""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				Check:            resource.TestCheckResourceAttr("pdns_dnssec_key.k", "cds.#", "2"),
			},
			{
				Config:           config("publish_cds = [\"0\"]\n  publish_cdnskey = \"0\""),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkCDSMetadata(zone, []string{"0"}, []string{"0"}),
					dnsChecks(
						env.checkApexRecords(zone, dns.TypeCDS, records("0 0 0 00")),
						env.checkApexRecords(zone, dns.TypeCDNSKEY, records("0 3 0 AA==")),
					),
				),
			},
			{
				// Changed outside Terraform: restored.
				PreConfig: func() {
					if err := env.client.SetZoneMetadata(context.Background(), zone, metadataPublishCDS, []string{"4"}); err != nil {
						t.Fatal(err)
					}
				},
				Config:           config("publish_cds = [\"0\"]\n  publish_cdnskey = \"0\""),
				ConfigPlanChecks: empty,
				Check:            env.checkCDSMetadata(zone, []string{"0"}, []string{"0"}),
			},
			{
				Config:           config("publish_cds = []\n  publish_cdnskey = \"\""),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkCDSMetadata(zone, []string{""}, []string{""}),
					dnsChecks(
						env.checkApexRecords(zone, dns.TypeCDS, records()),
						env.checkApexRecords(zone, dns.TypeCDNSKEY, records()),
					),
				),
			},
			{
				Config:           config("publish_cds = [\"2\"]\n  publish_cdnskey = \"1\""),
				ConfigPlanChecks: empty,
				Check:            dnsChecks(env.checkApexRecords(zone, dns.TypeCDS, keyDS("pdns_dnssec_key.k", "2"))),
			},
			{
				// Removed from the configuration: the metadata is removed.
				Config:           config(""),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkCDSMetadata(zone, nil, nil),
					env.checkZoneDNSSEC(zone, true),
					dnsChecks(
						env.checkApexRecords(zone, dns.TypeCDS, records()),
						env.checkApexRecords(zone, dns.TypeCDNSKEY, records()),
					),
				),
			},
		},
	})
}

// TestAccZoneResourceCDSLockedUnsigned creates a zone with publish_cds and
// publish_cdnskey through the locked create (as Slave, then switched) on a
// real server. The zone is not signed: PowerDNS accepts the metadata and
// serves no CDS or CDNSKEY records, as the zone has no keys.
func TestAccZoneResourceCDSLockedUnsigned(t *testing.T) {
	env := testAccPreCheck(t)
	env.dnsAddr = os.Getenv("PDNS_ACC_DNS_ADDR")
	zone := env.zoneName(t, "zone-cds-locked")
	config := func(body string) string {
		return accZoneConfig(env, zone, `
  kind           = "Master"
  lock_dnsupdate = true
  nameservers    = [{ hostname = "ns1.example.net." }]
  soa            = { rname = "hostmaster" }
  `+body)
	}
	empty := resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
	check := resource.ComposeAggregateTestCheckFunc(
		env.checkCDSMetadata(zone, []string{"2"}, []string{"1"}),
		env.checkZoneSettings(zone, "Master", false),
		env.checkDNSUpdateList(zone, dnsupdateLockKey),
	)
	if env.dnsAddr != "" {
		check = resource.ComposeAggregateTestCheckFunc(check,
			env.checkApexRecords(zone, dns.TypeCDS, records()),
			env.checkApexRecords(zone, dns.TypeCDNSKEY, records()),
		)
	}

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             env.checkZoneGone(zone),
		Steps: []resource.TestStep{
			{
				Config:           config("publish_cds = [\"2\"]\n  publish_cdnskey = \"1\""),
				ConfigPlanChecks: empty,
				Check:            check,
			},
			{
				Config:           config(""),
				ConfigPlanChecks: empty,
				Check: resource.ComposeAggregateTestCheckFunc(
					env.checkCDSMetadata(zone, nil, nil),
					env.checkDNSUpdateList(zone, dnsupdateLockKey),
				),
			},
		},
	})
}
