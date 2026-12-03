package provider

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/miekg/dns"
)

// The rotation tests run the key rollovers of the DNSSEC guide
// (docs/guides/dnssec.md, after the PowerDNS rollover guides) through the
// provider, one apply per phase, like examples/guides/dnssec: a phase adds,
// changes or removes keys. The waits
// for TTLs between the phases are what the operator has to observe; they do
// not change what PowerDNS does, so the steps follow each other directly.
//
// After each step, the keys on the server must be exactly the configured
// ones, and with PDNS_ACC_DNS_ADDR the DNS answers must match the phase:
// the DNSKEY RRset holds the published keys, and the RRSIGs of the DNSKEY
// RRset and of the SOA record are made by exactly the keys that should sign
// them and verify with them. Meanwhile a monitor polls the zone's keys and
// fails the test if the zone ever had no active, published KSK or CSK
// (i.e. was unsigned or lost its chain of trust), also within an apply.

// rotationKey is a key of a rotation phase, by its for_each key.
type rotationKey struct {
	name      string
	keyType   string // ksk or zsk
	algorithm string // default ecdsa256
	active    bool
	published bool
}

// rk returns an active or inactive, published ECDSA P-256 key.
func rk(name, keyType string, active bool) rotationKey {
	return rotationKey{name: name, keyType: keyType, algorithm: "ecdsa256", active: active, published: true}
}

func (k rotationKey) flags() uint16 {
	if k.keyType == "zsk" {
		return 256
	}
	return 257
}

// dnsAlgorithm is the DNSSEC algorithm number of the key.
func (k rotationKey) dnsAlgorithm() uint8 {
	switch k.algorithm {
	case "ed25519":
		return dns.ED25519
	default:
		return dns.ECDSAP256SHA256
	}
}

// pdnsAlgorithm is the algorithm as the API reports it.
func (k rotationKey) pdnsAlgorithm() string {
	return strings.ToUpper(dns.AlgorithmToString[k.dnsAlgorithm()])
}

// signs reports whether the active key k signs RRsets of type qtype, given
// all keys of the zone. PowerDNS splits the keys of an algorithm into KSKs
// (sign DNSKEY, CDS and CDNSKEY) and ZSKs (sign the rest) only while the
// algorithm has an active flags-257 and an active flags-256 key; otherwise
// every key of the algorithm is a CSK and signs everything. Whether a key
// is published does not matter for signing.
func (k rotationKey) signs(qtype uint16, keys []rotationKey) bool {
	if !k.active {
		return false
	}
	split := func(flags uint16) bool {
		return slices.ContainsFunc(keys, func(o rotationKey) bool {
			return o.active && o.algorithm == k.algorithm && o.flags() == flags
		})
	}
	if !split(256) || !split(257) {
		return true
	}
	dnskeySigner := qtype == dns.TypeDNSKEY || qtype == dns.TypeCDS || qtype == dns.TypeCDNSKEY
	return dnskeySigner == (k.flags() == 257)
}

// rotationConfig is a zone (with zoneBody added to it) and its keys, one
// resource per key, named like the key. (examples/guides/dnssec uses a
// for_each map instead, which the state checks of the test framework do not
// support; the provider sees the same.)
func rotationConfig(env *accEnv, zone, zoneBody string, keys []rotationKey) string {
	var b strings.Builder
	b.WriteString(accZoneConfig(env, zone, `
  nameservers = [{ hostname = "ns1.example.net." }]
  soa         = { rname = "hostmaster" }
`+zoneBody))
	for _, k := range keys {
		fmt.Fprintf(&b, `
resource "pdns_dnssec_key" %q {
  zone      = pdns_zone.z.name
  key_type  = %q
  algorithm = %q
  active    = %t
  published = %t

  lifecycle {
    create_before_destroy = true
  }
}
`, k.name, k.keyType, k.algorithm, k.active, k.published)
	}
	return b.String()
}

func rotationResource(name string) string {
	return "pdns_dnssec_key." + name
}

// rotationPlanChecks expects the keys added since the previous phase to be
// created, the removed ones destroyed, the changed ones updated in place and
// all others left alone: a phase never replaces a key.
func rotationPlanChecks(prev, keys []rotationKey) []plancheck.PlanCheck {
	byName := func(ks []rotationKey) map[string]rotationKey {
		m := map[string]rotationKey{}
		for _, k := range ks {
			m[k.name] = k
		}
		return m
	}
	before, after := byName(prev), byName(keys)
	var checks []plancheck.PlanCheck
	for _, name := range slices.Sorted(maps.Keys(after)) {
		old, existed := before[name]
		action := plancheck.ResourceActionNoop
		switch {
		case !existed:
			action = plancheck.ResourceActionCreate
		case old != after[name]:
			action = plancheck.ResourceActionUpdate
		}
		checks = append(checks, plancheck.ExpectResourceAction(rotationResource(name), action))
	}
	for name := range before {
		if _, ok := after[name]; !ok {
			checks = append(checks, plancheck.ExpectResourceAction(rotationResource(name), plancheck.ResourceActionDestroy))
		}
	}
	return checks
}

// stateKey is a key of the state with its DNSKEY.
type stateKey struct {
	rotationKey
	id     string
	dnskey *dns.DNSKEY
}

// rotationStateKeys returns the configured keys with their key id and DNSKEY
// from the state.
func rotationStateKeys(s *terraform.State, zone string, keys []rotationKey) ([]stateKey, error) {
	out := make([]stateKey, 0, len(keys))
	for _, k := range keys {
		rs, ok := s.RootModule().Resources[rotationResource(k.name)]
		if !ok {
			return nil, fmt.Errorf("%s not in state", rotationResource(k.name))
		}
		fields := strings.Fields(rs.Primary.Attributes["dnskey"])
		if len(fields) != 4 {
			return nil, fmt.Errorf("%s: dnskey %q", rotationResource(k.name), rs.Primary.Attributes["dnskey"])
		}
		flags, err1 := strconv.ParseUint(fields[0], 10, 16)
		protocol, err2 := strconv.ParseUint(fields[1], 10, 8)
		algorithm, err3 := strconv.ParseUint(fields[2], 10, 8)
		if err := errors.Join(err1, err2, err3); err != nil {
			return nil, fmt.Errorf("%s: dnskey %q: %w", rotationResource(k.name), rs.Primary.Attributes["dnskey"], err)
		}
		out = append(out, stateKey{
			rotationKey: k,
			id:          rs.Primary.Attributes["key_id"],
			dnskey: &dns.DNSKEY{
				Hdr:       dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET},
				Flags:     uint16(flags),
				Protocol:  uint8(protocol),
				Algorithm: uint8(algorithm),
				PublicKey: fields[3],
			},
		})
	}
	return out, nil
}

// checkRotationKeys asserts that the zone is signed and its keys on the
// server are exactly the configured ones, by key id and DNSKEY, with their
// flags, algorithm and state.
func (e *accEnv) checkRotationKeys(zone string, keys []rotationKey) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		want, err := rotationStateKeys(s, zone, keys)
		if err != nil {
			return err
		}
		server, err := e.client.ListCryptoKeys(context.Background(), zone)
		if err != nil {
			return err
		}
		var got, expected []string
		for _, k := range server {
			got = append(got, fmt.Sprintf("%d %d/%s active=%t published=%t %s", k.ID, k.Flags, k.Algorithm, k.Active, k.Published, k.DNSKey))
		}
		for _, k := range want {
			expected = append(expected, fmt.Sprintf("%s %d/%s active=%t published=%t %s", k.id, k.flags(), k.pdnsAlgorithm(),
				k.active, k.published, strings.TrimPrefix(k.dnskey.String(), k.dnskey.Hdr.String())))
		}
		slices.Sort(got)
		slices.Sort(expected)
		if !slices.Equal(got, expected) {
			return fmt.Errorf("keys of %s =\n  %s\nwant\n  %s", zone, strings.Join(got, "\n  "), strings.Join(expected, "\n  "))
		}
		return e.checkZoneDNSSEC(zone, true)(s)
	}
}

// querySigned returns the RRset of type qtype at the apex of zone and its
// RRSIGs, queried with the DO bit over TCP.
func querySigned(addr, zone string, qtype uint16) ([]dns.RR, []*dns.RRSIG, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(zone), qtype)
	msg.SetEdns0(4096, true)
	resp, _, err := (&dns.Client{Net: "tcp"}).Exchange(msg, addr)
	if err != nil {
		return nil, nil, err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, nil, fmt.Errorf("%s %s: rcode %s", zone, dns.TypeToString[qtype], dns.RcodeToString[resp.Rcode])
	}
	var rrset []dns.RR
	var sigs []*dns.RRSIG
	for _, rr := range resp.Answer {
		switch rr := rr.(type) {
		case *dns.RRSIG:
			if rr.TypeCovered == qtype {
				sigs = append(sigs, rr)
			}
		default:
			if rr.Header().Rrtype == qtype {
				rrset = append(rrset, rr)
			}
		}
	}
	return rrset, sigs, nil
}

// checkSignatures checks that the RRSIGs of an RRset are made by exactly the
// keys of the zone that should sign it, and verify with these keys.
func checkSignatures(zone string, qtype uint16, rrset []dns.RR, sigs []*dns.RRSIG, keys []stateKey) error {
	all := make([]rotationKey, 0, len(keys))
	for _, k := range keys {
		all = append(all, k.rotationKey)
	}
	var signers []string
	for _, k := range keys {
		if k.signs(qtype, all) {
			signers = append(signers, fmt.Sprintf("%s (tag %d)", k.name, k.dnskey.KeyTag()))
		}
	}
	var got []string
	for _, sig := range sigs {
		i := slices.IndexFunc(keys, func(k stateKey) bool {
			return k.dnskey.KeyTag() == sig.KeyTag && k.dnskey.Algorithm == sig.Algorithm
		})
		if i < 0 {
			return fmt.Errorf("%s %s: RRSIG by unknown key tag %d", zone, dns.TypeToString[qtype], sig.KeyTag)
		}
		if err := sig.Verify(keys[i].dnskey, rrset); err != nil {
			return fmt.Errorf("%s %s: RRSIG of %s does not verify: %w", zone, dns.TypeToString[qtype], keys[i].name, err)
		}
		if !sig.ValidityPeriod(time.Now()) {
			return fmt.Errorf("%s %s: RRSIG of %s is not valid now", zone, dns.TypeToString[qtype], keys[i].name)
		}
		got = append(got, fmt.Sprintf("%s (tag %d)", keys[i].name, sig.KeyTag))
	}
	slices.Sort(got)
	slices.Sort(signers)
	if !slices.Equal(got, signers) {
		return fmt.Errorf("%s %s signed by %q, want %q", zone, dns.TypeToString[qtype], got, signers)
	}
	return nil
}

// checkRotationDNS asserts the DNS answers of the zone in the phase: the
// DNSKEY RRset holds exactly the published keys, and the DNSKEY RRset and
// the SOA record are signed by exactly the keys that should sign them (see
// rotationKey.signs), with signatures that verify. The zone's cached answers
// are flushed first (cache-ttl, 20 seconds by default, as key changes do
// not purge them); it still retries for a while.
func (e *accEnv) checkRotationDNS(zone string, keys []rotationKey) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		if e.dnsAddr == "" {
			return nil
		}
		stateKeys, err := rotationStateKeys(s, zone, keys)
		if err != nil {
			return err
		}
		var published []string
		for _, k := range stateKeys {
			if k.published {
				published = append(published, strings.TrimPrefix(k.dnskey.String(), k.dnskey.Hdr.String()))
			}
		}
		slices.Sort(published)

		check := func() error {
			dnskeys, sigs, err := querySigned(e.dnsAddr, zone, dns.TypeDNSKEY)
			if err != nil {
				return err
			}
			var got []string
			for _, rr := range dnskeys {
				got = append(got, strings.TrimPrefix(rr.String(), rr.Header().String()))
			}
			slices.Sort(got)
			if !slices.Equal(got, published) {
				return fmt.Errorf("%s DNSKEY =\n  %s\nwant\n  %s", zone, strings.Join(got, "\n  "), strings.Join(published, "\n  "))
			}
			if err := checkSignatures(zone, dns.TypeDNSKEY, dnskeys, sigs, stateKeys); err != nil {
				return err
			}
			soa, sigs, err := querySigned(e.dnsAddr, zone, dns.TypeSOA)
			if err != nil {
				return err
			}
			return checkSignatures(zone, dns.TypeSOA, soa, sigs, stateKeys)
		}

		if err := e.flushCache(zone); err != nil {
			return err
		}
		deadline := time.Now().Add(45 * time.Second)
		for {
			err := check()
			if err == nil || time.Now().After(deadline) {
				return err
			}
			time.Sleep(time.Second)
		}
	}
}

// keyMonitor polls the keys of a zone during a rotation and records when
// the zone has no active and published KSK or CSK (flags 257): it is then
// unsigned, or its DNSKEY RRset is not signed by a key that a DS record at
// the parent can point to.
type keyMonitor struct {
	env  *accEnv
	zone string

	once sync.Once
	stop chan struct{}
	done chan struct{}

	mu    sync.Mutex
	polls int
	err   error
}

func (e *accEnv) newKeyMonitor(t *testing.T, zone string) *keyMonitor {
	t.Helper()
	m := &keyMonitor{env: e, zone: zone, stop: make(chan struct{}), done: make(chan struct{})}
	t.Cleanup(func() { _ = m.finish() })
	return m
}

// start starts polling; a check for the first step, once the zone is signed.
func (m *keyMonitor) start(*terraform.State) error {
	m.once.Do(func() {
		go func() {
			defer close(m.done)
			for {
				m.poll()
				select {
				case <-m.stop:
					return
				case <-time.After(20 * time.Millisecond):
				}
			}
		}()
	})
	return nil
}

func (m *keyMonitor) poll() {
	keys, err := m.env.client.ListCryptoKeys(context.Background(), m.zone)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.polls++
	if m.err != nil {
		return
	}
	if err != nil {
		m.err = fmt.Errorf("poll %d: %w", m.polls, err)
		return
	}
	for _, k := range keys {
		if k.Active && k.Published && k.Flags == 257 {
			return
		}
	}
	m.err = fmt.Errorf("poll %d: zone %s has no active and published KSK or CSK: %+v", m.polls, m.zone, keys)
}

// finish stops polling and returns what it found.
func (m *keyMonitor) finish() error {
	m.once.Do(func() { close(m.done) }) // never started
	select {
	case <-m.stop:
	default:
		close(m.stop)
	}
	<-m.done
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

// check is a check for the last step, before the destroy: it stops polling
// and fails if the zone lost its active KSK or CSK at any time.
func (m *keyMonitor) check(*terraform.State) error {
	err := m.finish()
	m.mu.Lock()
	polls := m.polls
	m.mu.Unlock()
	if err == nil && polls < 2 {
		return fmt.Errorf("the key monitor of %s only polled %d times", m.zone, polls)
	}
	return err
}

// rotationTest runs the phases of a rotation in a new zone, each a step
// with the zone body and the keys of the phase, and checks the server, DNS
// and monitor.
func rotationTest(t *testing.T, label string, phases func(env *accEnv, zone string) []rotationPhase) {
	env := testAccPreCheck(t)
	env.dnsAddr = os.Getenv("PDNS_ACC_DNS_ADDR")
	zone := env.zoneName(t, label)
	monitor := env.newKeyMonitor(t, zone)

	var steps []resource.TestStep
	var prev []rotationKey
	all := phases(env, zone)
	for i, phase := range all {
		checks := []resource.TestCheckFunc{
			env.checkRotationKeys(zone, phase.keys),
			env.checkRotationDNS(zone, phase.keys),
		}
		checks = append(checks, phase.checks...)
		switch i {
		case 0:
			checks = append(checks, monitor.start)
		case len(all) - 1:
			checks = append(checks, monitor.check)
		}
		planChecks := resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
		if i > 0 {
			planChecks.PreApply = rotationPlanChecks(prev, phase.keys)
		}
		steps = append(steps, resource.TestStep{
			Config:           rotationConfig(env, zone, phase.zoneBody, phase.keys),
			ConfigPlanChecks: planChecks,
			Check:            resource.ComposeTestCheckFunc(checks...),
		})
		prev = phase.keys
	}

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviderFactories,
		CheckDestroy:             env.checkZoneGone(zone),
		Steps:                    steps,
	})
}

// rotationPhase is one apply of a rotation.
type rotationPhase struct {
	zoneBody string
	keys     []rotationKey
	checks   []resource.TestCheckFunc
}

// TestAccDNSSECRotation runs a ZSK pre-publish rollover (RFC 6781 4.1.1.1)
// and then a KSK double-signature rollover (RFC 6781 4.1.2), as in the
// PowerDNS guides and examples/guides/dnssec/phases 00 to 06.
func TestAccDNSSECRotation(t *testing.T) {
	ksk1, ksk2 := rk("ksk1", "ksk", true), rk("ksk2", "ksk", true)
	zsk1 := rk("zsk1", "zsk", true)
	zsk2 := rk("zsk2", "zsk", false)
	zsk1Off := zsk1
	zsk1Off.active = false
	zsk2On := zsk2
	zsk2On.active = true

	rotationTest(t, "rotation", func(*accEnv, string) []rotationPhase {
		return []rotationPhase{
			{keys: []rotationKey{ksk1, zsk1}, checks: []resource.TestCheckFunc{checkDSDigest(rotationResource("ksk1"), "13")}},
			// ZSK: new DNSKEY, published but not signing; reported as zsk.
			// zsk1 is refreshed by now: right after its create it can be
			// reported as csk, with DS records, if ksk1 was not active yet.
			{keys: []rotationKey{ksk1, zsk1, zsk2}, checks: []resource.TestCheckFunc{
				resource.TestCheckResourceAttr(rotationResource("zsk1"), "server_key_type", "zsk"),
				resource.TestCheckResourceAttr(rotationResource("zsk1"), "ds.#", "0"),
				resource.TestCheckResourceAttr(rotationResource("zsk2"), "server_key_type", "zsk"),
				resource.TestCheckResourceAttr(rotationResource("zsk2"), "ds.#", "0"),
			}},
			// New RRSIGs: activate first, deactivate in the next apply.
			{keys: []rotationKey{ksk1, zsk1, zsk2On}},
			{keys: []rotationKey{ksk1, zsk1Off, zsk2On}},
			// DNSKEY removal.
			{keys: []rotationKey{ksk1, zsk2On}},
			// KSK: new DNSKEY, active and published: both KSKs sign the DNSKEY
			// RRset. Then the DS at the parent is swapped.
			{keys: []rotationKey{ksk1, ksk2, zsk2On}, checks: []resource.TestCheckFunc{
				checkDSDigest(rotationResource("ksk2"), "13"),
				resource.TestCheckResourceAttr(rotationResource("ksk2"), "server_key_type", "ksk"),
			}},
			// DNSKEY removal.
			{keys: []rotationKey{ksk2, zsk2On}},
		}
	})
}

// TestAccDNSSECRotationCDS runs a KSK rollover through CDS and CDNSKEY
// records (RFC 7344 appendix B, the PowerDNS kskrollcdnskey guide), as in
// examples/guides/dnssec/phases 07 to 11: the CDS and CDNSKEY records
// PowerDNS serves list the published KSKs, also the inactive new one, and
// the parent would follow them.
func TestAccDNSSECRotationCDS(t *testing.T) {
	ksk1 := rk("ksk1", "ksk", true)
	ksk2 := rk("ksk2", "ksk", false)
	zsk := rk("zsk", "zsk", true)
	ksk1Off := ksk1
	ksk1Off.active = false
	ksk2On := ksk2
	ksk2On.active = true
	cds := `
  publish_cds     = ["2"]
  publish_cdnskey = "1"`

	rotationTest(t, "rotation-cds", func(env *accEnv, zone string) []rotationPhase {
		// apex checks that the CDS and CDNSKEY records are those of the
		// given KSKs.
		apex := func(ksks ...string) resource.TestCheckFunc {
			return func(s *terraform.State) error {
				if env.dnsAddr == "" {
					return nil
				}
				var ds, dnskey []string
				for _, name := range ksks {
					d, err := keyDS(rotationResource(name), "2")(s)
					if err != nil {
						return err
					}
					k, err := keyDNSKEY(rotationResource(name))(s)
					if err != nil {
						return err
					}
					ds, dnskey = append(ds, d...), append(dnskey, k...)
				}
				return resource.ComposeTestCheckFunc(
					env.checkApexRecords(zone, dns.TypeCDS, records(ds...)),
					env.checkApexRecords(zone, dns.TypeCDNSKEY, records(dnskey...)),
				)(s)
			}
		}
		return []rotationPhase{
			{zoneBody: cds, keys: []rotationKey{ksk1, zsk}, checks: []resource.TestCheckFunc{apex("ksk1")}},
			// New KSK, inactive: it is published, and so are its CDS and
			// CDNSKEY records. The parent adds its DS.
			{zoneBody: cds, keys: []rotationKey{ksk1, ksk2, zsk}, checks: []resource.TestCheckFunc{
				apex("ksk1", "ksk2"),
				resource.TestCheckResourceAttr(rotationResource("ksk2"), "server_key_type", "ksk"),
				resource.TestCheckResourceAttr(rotationResource("ksk2"), "cds.#", "1"),
			}},
			// Activate first, deactivate in the next apply.
			{zoneBody: cds, keys: []rotationKey{ksk1, ksk2On, zsk}},
			{zoneBody: cds, keys: []rotationKey{ksk1Off, ksk2On, zsk}, checks: []resource.TestCheckFunc{apex("ksk1", "ksk2")}},
			// The old KSK is removed, and with it its CDS and CDNSKEY
			// records: the parent removes its DS.
			{zoneBody: cds, keys: []rotationKey{ksk2On, zsk}, checks: []resource.TestCheckFunc{apex("ksk2")}},
		}
	})
}

// TestAccDNSSECRotationAlgorithm runs a conservative algorithm rollover
// (RFC 6781 4.1.4, the PowerDNS algoroll guide) from ECDSA P-256 to Ed25519,
// as in examples/guides/dnssec/phases 12 to 15: the new keys sign before
// they are published, and the old ones still sign after they are
// unpublished.
func TestAccDNSSECRotationAlgorithm(t *testing.T) {
	ksk, zsk := rk("ksk", "ksk", true), rk("zsk", "zsk", true)
	newKSK := rotationKey{name: "ksk-ed", keyType: "ksk", algorithm: "ed25519", active: true}
	newZSK := rotationKey{name: "zsk-ed", keyType: "zsk", algorithm: "ed25519", active: true}
	published := func(k rotationKey, p bool) rotationKey {
		k.published = p
		return k
	}

	rotationTest(t, "rotation-algorithm", func(*accEnv, string) []rotationPhase {
		return []rotationPhase{
			{keys: []rotationKey{ksk, zsk}},
			// New RRSIGs: the new keys sign, unpublished.
			{keys: []rotationKey{ksk, zsk, newKSK, newZSK}},
			// New DNSKEY: the new keys are published. Then the DS is swapped.
			{keys: []rotationKey{ksk, zsk, published(newKSK, true), published(newZSK, true)}, checks: []resource.TestCheckFunc{
				checkDSDigest(rotationResource("ksk-ed"), "15"),
			}},
			// DNSKEY removal: the old keys are unpublished, but still sign.
			{keys: []rotationKey{published(ksk, false), published(zsk, false), published(newKSK, true), published(newZSK, true)}},
			// RRSIGs removal.
			{keys: []rotationKey{published(newKSK, true), published(newZSK, true)}},
		}
	})
}

// TestAccDNSSECRotationCSK rolls a CSK like a KSK with double signatures:
// while both are active, both sign every RRset.
func TestAccDNSSECRotationCSK(t *testing.T) {
	csk1, csk2 := rk("csk1", "csk", true), rk("csk2", "csk", true)

	rotationTest(t, "rotation-csk", func(*accEnv, string) []rotationPhase {
		return []rotationPhase{
			{keys: []rotationKey{csk1}, checks: []resource.TestCheckFunc{checkDSDigest(rotationResource("csk1"), "13")}},
			{keys: []rotationKey{csk1, csk2}, checks: []resource.TestCheckFunc{checkDSDigest(rotationResource("csk2"), "13")}},
			{keys: []rotationKey{csk2}},
		}
	})
}
