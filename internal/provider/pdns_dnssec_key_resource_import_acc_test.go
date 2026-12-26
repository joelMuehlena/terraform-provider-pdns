package provider

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

// accImportKeyResource is a pdns_dnssec_key that imports k.
func accImportKeyResource(name, zone string, k testISCKey, keyType string, version int, extra string) string {
	return fmt.Sprintf(`
resource "pdns_dnssec_key" %q {
  zone                  = %q
  key_type              = %q
  privatekey_wo         = %q
  privatekey_wo_version = %d
%s
}
`, name, zone, keyType, k.text, version, extra)
}

// checkStateDNSKey asserts the dnskey of a key in state.
func checkStateDNSKey(name, want string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not in state", name)
		}
		if got := rs.Primary.Attributes["dnskey"]; got != want {
			return fmt.Errorf("%s: dnskey = %q, want %q (computed from the private key)", name, got, want)
		}
		return nil
	}
}

// checkServedDNSKeys asserts, if the DNS listener is configured
// (PDNS_ACC_DNS_ADDR), that the zone serves the DNSKEY records want and no
// others, and that its SOA record is signed by the key signer: PowerDNS signs
// with the imported private key. The packet cache can serve an older answer
// for a few seconds, so it retries.
func (e *accEnv) checkServedDNSKeys(zone string, signer testISCKey, signerFlags int, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if e.dnsAddr == "" {
			return nil
		}
		var err error
		for range 30 {
			if err = e.servedDNSKeys(zone, signer, signerFlags, want); err == nil {
				return nil
			}
			time.Sleep(time.Second)
		}
		return err
	}
}

// queryDNS queries the records of type qtype at the apex of zone, with the DO
// bit and over TCP, and returns the answer section.
func queryDNS(addr, zone string, qtype uint16) ([]dns.RR, error) {
	msg := dns.NewMsg(zone, qtype)
	msg.UDPSize, msg.Security = 4096, true
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, _, err := dns.NewClient().Exchange(ctx, msg, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", zone, dns.TypeToString[qtype], err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("%s %s: rcode %s", zone, dns.TypeToString[qtype], dns.RcodeToString[resp.Rcode])
	}
	return resp.Answer, nil
}

func (e *accEnv) servedDNSKeys(zone string, signer testISCKey, signerFlags int, want []string) error {
	answer, err := queryDNS(e.dnsAddr, zone, dns.TypeDNSKEY)
	if err != nil {
		return err
	}
	var got []string
	var signerKey *dns.DNSKEY
	for _, rr := range answer {
		if k, ok := rr.(*dns.DNSKEY); ok {
			content := fmt.Sprintf("%d %d %d %s", k.Flags, k.Protocol, k.Algorithm, k.PublicKey)
			got = append(got, content)
			if content == signer.dnskey(signerFlags) {
				signerKey = k
			}
		}
	}
	slices.Sort(got)
	want = slices.Sorted(slices.Values(want))
	if !slices.Equal(got, want) {
		return fmt.Errorf("served DNSKEYs %q, want %q", got, want)
	}
	if signerKey == nil {
		return fmt.Errorf("the signer's DNSKEY is not served")
	}

	answer, err = queryDNS(e.dnsAddr, zone, dns.TypeSOA)
	if err != nil {
		return err
	}
	var soa []dns.RR
	var sigs []*dns.RRSIG
	for _, rr := range answer {
		switch rr := rr.(type) {
		case *dns.SOA:
			soa = append(soa, rr)
		case *dns.RRSIG:
			sigs = append(sigs, rr)
		}
	}
	for _, sig := range sigs {
		if sig.KeyTag == signerKey.KeyTag() {
			return sig.Verify(signerKey, soa, &dns.SignOption{})
		}
	}
	return fmt.Errorf("no RRSIG of key tag %d over the SOA record, only %d others", signerKey.KeyTag(), len(sigs))
}

// TestAccDNSSECKeyResourceImportPrivateKey imports keys generated in Go
// (ECDSA P-256, Ed25519, RSA 2048, Ed448) and checks that PowerDNS stores and
// serves the DNSKEY computed from them, that it signs with the imported key,
// and that a new version replaces the key.
func TestAccDNSSECKeyResourceImportPrivateKey(t *testing.T) {
	env := testAccPreCheck(t)
	env.dnsAddr = os.Getenv("PDNS_ACC_DNS_ADDR")
	zone := env.createZone(t, "dnssec-import")
	csk, csk2 := newTestISCKey(t, 13), newTestISCKey(t, 13)
	ed25519, rsa, ed448 := newTestISCKey(t, 15), newTestISCKey(t, 8), newTestISCKey(t, 16)

	config := func(cskKey testISCKey, cskVersion int) string {
		return env.providerConfig() +
			accImportKeyResource("csk", zone, cskKey, "csk", cskVersion, "  active = true") +
			accImportKeyResource("ed25519", zone, ed25519, "zsk", 1, "") +
			accImportKeyResource("rsa", zone, rsa, "zsk", 1, "  published = false") +
			accImportKeyResource("ed448", zone, ed448, "zsk", 1, "")
	}
	ed448DNSKey := regexp.MustCompile(`^256 3 16 \S{76}$`)

	resource.ParallelTest(t, resource.TestCase{
		TerraformVersionChecks:   skipBelowWriteOnly,
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             env.checkCryptoKeys(zone),
		Steps: []resource.TestStep{
			{
				Config: config(csk, 1),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					checkStateDNSKey("pdns_dnssec_key.csk", csk.dnskey(257)),
					checkStateDNSKey("pdns_dnssec_key.ed25519", ed25519.dnskey(256)),
					checkStateDNSKey("pdns_dnssec_key.rsa", rsa.dnskey(256)),
					resource.TestMatchResourceAttr("pdns_dnssec_key.ed448", "dnskey", ed448DNSKey),
					resource.TestCheckResourceAttr("pdns_dnssec_key.csk", "algorithm", "ecdsap256sha256"),
					resource.TestCheckResourceAttr("pdns_dnssec_key.ed25519", "algorithm", "ed25519"),
					resource.TestCheckResourceAttr("pdns_dnssec_key.rsa", "algorithm", "rsasha256"),
					resource.TestCheckResourceAttr("pdns_dnssec_key.rsa", "bits", "2048"),
					resource.TestCheckResourceAttr("pdns_dnssec_key.ed448", "bits", "456"),
					resource.TestCheckResourceAttr("pdns_dnssec_key.csk", "privatekey_wo_version", "1"),
					resource.TestCheckNoResourceAttr("pdns_dnssec_key.csk", "privatekey_wo"),
					checkDSDigest("pdns_dnssec_key.csk", "13"),
					checkNoPrivateKey,
					env.checkCryptoKeys(zone,
						"257/ECDSAP256SHA256/256 active=true published=true",
						"256/ED25519/256 active=false published=true",
						"256/RSASHA256/2048 active=false published=false",
						"256/ED448/456 active=false published=true"),
					env.checkZoneDNSSEC(zone, true),
					func(s *terraform.State) error {
						ed448Served := s.RootModule().Resources["pdns_dnssec_key.ed448"].Primary.Attributes["dnskey"]
						return env.checkServedDNSKeys(zone, csk, 257, csk.dnskey(257), ed25519.dnskey(256), ed448Served)(s)
					},
				),
			},
			{
				// A new version replaces the key.
				Config: config(csk2, 2),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("pdns_dnssec_key.csk", plancheck.ResourceActionDestroyBeforeCreate),
						plancheck.ExpectResourceAction("pdns_dnssec_key.ed25519", plancheck.ResourceActionNoop),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					checkStateDNSKey("pdns_dnssec_key.csk", csk2.dnskey(257)),
					func(s *terraform.State) error {
						ed448Served := s.RootModule().Resources["pdns_dnssec_key.ed448"].Primary.Attributes["dnskey"]
						return env.checkServedDNSKeys(zone, csk2, 257, csk2.dnskey(257), ed25519.dnskey(256), ed448Served)(s)
					},
				),
			},
		},
	})
}

// After `terraform import` of a key that the configuration imports with
// privatekey_wo, the next apply keeps the key and only sets
// privatekey_wo_version.
func TestAccDNSSECKeyResourceImportStateOfImportedKey(t *testing.T) {
	env := testAccPreCheck(t)
	zone := env.createZone(t, "dnssec-import-state")
	k := newTestISCKey(t, 8)
	key, err := env.client.CreateCryptoKey(context.Background(), zone, pdns_client.CryptoKeyCreate{KeyType: "ksk", Active: true, Published: true, PrivateKey: k.text})
	if err != nil {
		t.Fatal(err)
	}
	if key.DNSKey != k.dnskey(257) {
		t.Fatalf("dnskey = %q, want %q", key.DNSKey, k.dnskey(257))
	}
	config := env.providerConfig() + accImportKeyResource("k", zone, k, "ksk", 1, "  active = true")
	keyID := strconv.Itoa(key.ID)

	resource.ParallelTest(t, resource.TestCase{
		TerraformVersionChecks:   skipBelowWriteOnly,
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             env.checkCryptoKeys(zone),
		Steps: []resource.TestStep{
			{
				Config:             config,
				ResourceName:       "pdns_dnssec_key.k",
				ImportState:        true,
				ImportStateId:      zone + "/" + keyID,
				ImportStatePersist: true,
			},
			{
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction("pdns_dnssec_key.k", plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pdns_dnssec_key.k", "key_id", keyID),
					resource.TestCheckResourceAttr("pdns_dnssec_key.k", "privatekey_wo_version", "1"),
					resource.TestCheckResourceAttr("pdns_dnssec_key.k", "algorithm", "rsasha256"),
					checkStateDNSKey("pdns_dnssec_key.k", k.dnskey(257)),
					env.checkCryptoKeys(zone, "257/RSASHA256/2048 active=true published=true"),
				),
			},
		},
	})
}

// PowerDNS stores some malformed keys with an empty public key instead of
// rejecting them; the provider's checks keep them from being sent.
func TestAccDNSSECKeyResourceImportRejected(t *testing.T) {
	env := testAccPreCheck(t)
	zone := env.createZone(t, "dnssec-import-rejected")
	k := newTestISCKey(t, 13)
	broken := testISCKey{text: strings.Replace(k.text, k.values[0], b64(make([]byte, 32)), 1)}

	resource.ParallelTest(t, resource.TestCase{
		TerraformVersionChecks:   skipBelowWriteOnly,
		ProtoV6ProviderFactories: testProviderFactories,
		Steps: []resource.TestStep{{
			Config:      env.providerConfig() + accImportKeyResource("k", zone, broken, "csk", 1, ""),
			ExpectError: regexp.MustCompile(`Invalid private key`),
		}},
		CheckDestroy: env.checkCryptoKeys(zone),
	})
	if keys, err := env.client.ListCryptoKeys(context.Background(), zone); err != nil || len(keys) != 0 {
		t.Errorf("keys = %v, %v", keys, err)
	}
}
