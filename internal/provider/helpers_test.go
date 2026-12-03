package provider

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/samber/lo"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

func TestFqdn(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, zone, want string }{
		{"www", "example.com.", "www.example.com."},
		{"a.b", "example.com.", "a.b.example.com."},
		{"ns.other.org.", "example.com.", "ns.other.org."},
	}
	for _, tt := range tests {
		if got := fqdn(tt.name, tt.zone); got != tt.want {
			t.Errorf("fqdn(%q, %q) = %q, want %q", tt.name, tt.zone, got, tt.want)
		}
	}
}

func TestRecordFQDN(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, zone, want string }{
		{"", "example.org.", "example.org."},
		{"@", "example.org.", "example.org."},
		{"www", "example.org.", "www.example.org."},
		{"a.b", "example.org.", "a.b.example.org."},
		{"example.org.", "example.org.", "example.org."},
		{"@.sub", "example.org.", "@.sub.example.org."},
	}
	for _, tt := range tests {
		if got := recordFQDN(tt.name, tt.zone); got != tt.want {
			t.Errorf("recordFQDN(%q, %q) = %q, want %q", tt.name, tt.zone, got, tt.want)
		}
	}
}

func TestSameDNSName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		a, b string
		want bool
	}{
		{"tenant-a", "tenant-a.", true},
		{"Tenant-A.", "tenant-a", true},
		{"tenant-a", "tenant-b", false},
		{"", ".", true},
		// Only ASCII letters fold, like DNS: U+212A KELVIN SIGN is not "k".
		{"\u212Aey.", "key.", false},
		{"\u00e9.test.", "\u00c9.test.", false},
		{"\u00e9.test.", "\u00e9.test", true},
	}
	for _, tt := range tests {
		if got := sameDNSName(tt.a, tt.b); got != tt.want {
			t.Errorf("sameDNSName(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestIsNotFound(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err  error
		want bool
	}{
		{&pdns_client.PDNSZoneNotFoundError{}, true},
		{&pdns_client.PDNSTSIGKeyNotFoundError{}, true},
		{&pdns_client.PDNSCryptoKeyNotFoundError{}, true},
		{fmt.Errorf("wrapped: %w", &pdns_client.PDNSZoneNotFoundError{}), true},
		{&pdns_client.PDNSUnauthorizedError{}, false},
		{errors.New("other"), false},
		{nil, false},
	}
	for _, tt := range tests {
		if got := isNotFound(tt.err); got != tt.want {
			t.Errorf("isNotFound(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

func TestHandleClientError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err         error
		wantSummary string
	}{
		{&pdns_client.PDNSUnauthorizedError{}, "Authorization Error"},
		{&pdns_client.PDNSZoneNotFoundError{ZoneID: "z."}, "Zone not found"},
		{&pdns_client.PDNSTSIGKeyNotFoundError{KeyID: "k."}, "TSIG key not found"},
		{&pdns_client.PDNSCryptoKeyNotFoundError{ZoneID: "z.", KeyID: 1}, "DNSSEC key not found"},
		{errors.New("boom"), "Client Error"},
	}
	for _, tt := range tests {
		var diags diag.Diagnostics
		if !handleClientError(&diags, tt.err) {
			t.Errorf("handleClientError(%v) = false, want true", tt.err)
		}
		if len(diags) != 1 || diags[0].Summary() != tt.wantSummary {
			t.Errorf("handleClientError(%v) diags = %v, want summary %q", tt.err, diags, tt.wantSummary)
		}
	}

	var diags diag.Diagnostics
	if handleClientError(&diags, nil) || diags.HasError() {
		t.Error("handleClientError(nil) must return false and add no diagnostics")
	}
}

func TestIncreaseSOASerial(t *testing.T) {
	t.Parallel()
	today := time.Now().Format("20060102")
	for current, want := range map[string]string{"": today + "01", "2000010101": today + "01", today + "01": today + "02"} {
		if got, err := IncreaseSOASerial(current); err != nil || got != want {
			t.Errorf("IncreaseSOASerial(%q) = %q, %v; want %q", current, got, err, want)
		}
	}
}

func TestNextSOASerial(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		current, want string
		wantErr       bool
	}{
		{"", "2026112701", false},
		// An older date serial starts today's serials.
		{"2000010101", "2026112701", false},
		{"2026112600", "2026112701", false},
		{"2026112701", "2026112702", false},
		{"2026112709", "2026112710", false},
		// After 99 changes on one day the serial continues numerically
		// instead of overflowing to YYYYMMDD100.
		{"2026112799", "2026112800", false},
		// Serials ahead of today's date never go backwards.
		{"2026112800", "2026112801", false},
		{"2099010101", "2099010102", false},
		// Imported zones with serials that are no dates.
		{"1", "2026112701", false},
		{"0", "2026112701", false},
		{"3000000000", "3000000001", false},
		// At the maximum of 32 bits the serial wraps around (RFC 1982).
		{"4294967294", "4294967295", false},
		{"4294967295", "2026112701", false},
		{"4294967296", "", true},
		{"-1", "", true},
		{"2026112701xx", "", true},
		{"abc", "", true},
	}
	for _, tt := range tests {
		got, err := nextSOASerial(tt.current, now)
		if (err != nil) != tt.wantErr {
			t.Errorf("nextSOASerial(%q) error = %v, wantErr %v", tt.current, err, tt.wantErr)
			continue
		}
		if got != tt.want {
			t.Errorf("nextSOASerial(%q) = %q, want %q", tt.current, got, tt.want)
		}
	}

	// In the year 2148 today's serial is no longer greater than the maximum
	// in serial arithmetic; the serial wraps to 0.
	if got, err := nextSOASerial("4294967295", time.Date(2148, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil || got != "0" {
		t.Errorf("nextSOASerial at the maximum in 2148 = %q, %v; want 0", got, err)
	}
}

func TestSerialGreater(t *testing.T) {
	t.Parallel()
	tests := []struct {
		a, b uint64
		want bool
	}{
		{2, 1, true},
		{1, 2, false},
		{1, 1, false},
		{0, 4294967295, true},
		{2026112701, 4294967295, true},
		{4294967295, 2026112701, false},
		{1 << 31, 0, false}, // undefined in RFC 1982, treated as not greater
	}
	for _, tt := range tests {
		if got := serialGreater(tt.a, tt.b); got != tt.want {
			t.Errorf("serialGreater(%d, %d) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

func hostnames(ns []Nameserver) []string {
	names := lo.Map(ns, func(n Nameserver, _ int) string { return n.Hostname })
	slices.Sort(names)
	return names
}

func TestDiff(t *testing.T) {
	t.Parallel()
	// Addresses are separate pointers with equal values, as produced by
	// decoding plan and state independently.
	current := []Nameserver{
		{Hostname: "ns1", Address: new("10.0.0.1")},
		{Hostname: "ns2", Address: new("10.0.0.2")},
		{Hostname: "ns3"},
	}
	planned := []Nameserver{
		{Hostname: "ns1", Address: new("10.0.0.1")}, // unchanged
		{Hostname: "ns2", Address: new("10.0.0.9")}, // changed
		{Hostname: "ns3"}, // unchanged, no address
		{Hostname: "ns4", Address: new("10.0.0.4")}, // added
	}

	addedOrChanged, deleted := Diff(planned, current, "example.com.")
	if got := hostnames(addedOrChanged); !slices.Equal(got, []string{"ns2", "ns4"}) {
		t.Errorf("addedOrChanged = %v, want [ns2 ns4]", got)
	}
	if len(deleted) != 0 {
		t.Errorf("deleted = %v, want none", hostnames(deleted))
	}

	addedOrChanged, deleted = Diff(current[:1], current, "example.com.")
	if len(addedOrChanged) != 0 {
		t.Errorf("addedOrChanged = %v, want none", hostnames(addedOrChanged))
	}
	if got := hostnames(deleted); !slices.Equal(got, []string{"ns2", "ns3"}) {
		t.Errorf("deleted = %v, want [ns2 ns3]", got)
	}

	// Removing an address is a change.
	addedOrChanged, _ = Diff([]Nameserver{{Hostname: "ns1"}}, current[:1], "example.com.")
	if got := hostnames(addedOrChanged); !slices.Equal(got, []string{"ns1"}) {
		t.Errorf("addedOrChanged = %v, want [ns1]", got)
	}

	// Respelling a hostname is no change.
	addedOrChanged, deleted = Diff([]Nameserver{
		{Hostname: "ns1.example.com.", Address: new("10.0.0.1")},
		{Hostname: "NS2", Address: new("10.0.0.2")},
		{Hostname: "Ns3.Example.Com."},
	}, current, "example.com.")
	if len(addedOrChanged) != 0 || len(deleted) != 0 {
		t.Errorf("respelled: addedOrChanged = %v, deleted = %v, want none", hostnames(addedOrChanged), hostnames(deleted))
	}

	// The zone name is compared case-insensitively too.
	addedOrChanged, deleted = Diff([]Nameserver{{Hostname: "ns1.EXAMPLE.com.", Address: new("10.0.0.1")}}, current[:1], "Example.Com.")
	if len(addedOrChanged) != 0 || len(deleted) != 0 {
		t.Errorf("zone case: addedOrChanged = %v, deleted = %v, want none", hostnames(addedOrChanged), hostnames(deleted))
	}
}

func TestWithoutReplacedDeletes(t *testing.T) {
	t.Parallel()
	got := withoutReplacedDeletes([]pdns_client.Rrset{
		{Type: "A", Changetype: "REPLACE", Name: "ns1.example.com."},
		{Type: "A", Changetype: "DELETE", Name: "NS1.example.com."},
		{Type: "AAAA", Changetype: "DELETE", Name: "ns1.example.com."},
		{Type: "A", Changetype: "DELETE", Name: "ns2.example.com."},
	})
	want := []pdns_client.Rrset{
		{Type: "A", Changetype: "REPLACE", Name: "ns1.example.com."},
		{Type: "AAAA", Changetype: "DELETE", Name: "ns1.example.com."},
		{Type: "A", Changetype: "DELETE", Name: "ns2.example.com."},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("withoutReplacedDeletes =\n%+v\nwant\n%+v", got, want)
	}
}

func TestDNSNameLists(t *testing.T) {
	t.Parallel()
	list := []string{"a.", "B"}

	if !containsDNSName(list, "a") || !containsDNSName(list, "b.") || containsDNSName(list, "c") {
		t.Error("containsDNSName mismatch")
	}

	if got := setDNSName(list, "c", true); !slices.Equal(got, []string{"a.", "B", "c"}) {
		t.Errorf("add = %v", got)
	}
	if got := setDNSName(list, "a", true); !slices.Equal(got, []string{"B", "a"}) {
		t.Errorf("re-add replaces existing spelling, got %v", got)
	}
	if got := setDNSName(list, "b.", false); !slices.Equal(got, []string{"a."}) {
		t.Errorf("remove = %v", got)
	}
	if got := setDNSName(nil, "x", false); len(got) != 0 {
		t.Errorf("remove from empty = %v", got)
	}
	if !slices.Equal(list, []string{"a.", "B"}) {
		t.Errorf("input list was modified: %v", list)
	}
}

func TestSOAModelFromRecord(t *testing.T) {
	t.Parallel()

	soa, err := soaModelFromRecord("ns1.example.com. hostmaster.example.com. 2024010101 10800 3600 604800 300", "example.com.", "hostmaster", true)
	if err != nil {
		t.Fatal(err)
	}
	want := SOAModel{
		RName:        types.StringValue("hostmaster"),
		Refresh:      types.Int64Value(10800),
		Retry:        types.Int64Value(3600),
		Expire:       types.Int64Value(604800),
		TTL:          types.Int64Value(300),
		CreateRecord: types.BoolValue(true),
	}
	if soa != want {
		t.Errorf("soa = %+v, want %+v", soa, want)
	}

	for _, bad := range []string{"ns1. host. 1 2 3", "ns1. host. 1 x 3 4 5", ""} {
		if _, err := soaModelFromRecord(bad, "example.com.", "hostmaster", true); err == nil {
			t.Errorf("soaModelFromRecord(%q) expected error", bad)
		}
	}

	rnames := []struct{ server, configured, want string }{
		// A fully qualified rname inside the zone keeps its spelling.
		{"hostmaster.example.com.", "hostmaster.example.com.", "hostmaster.example.com."},
		// Changed on the server: the server value shows the drift.
		{"admin.example.com.", "hostmaster.example.com.", "admin"},
		// Names that only contain the zone name are not mangled.
		{"hostmaster.example.com.other.org.", "hostmaster.example.com.other.org.", "hostmaster.example.com.other.org."},
		{"hostmaster.example.com.other.org.", "hostmaster", "hostmaster.example.com.other.org."},
	}
	for _, tt := range rnames {
		soa, err := soaModelFromRecord("ns1.example.com. "+tt.server+" 1 2 3 4 5", "example.com.", tt.configured, true)
		if err != nil {
			t.Fatal(err)
		}
		if got := soa.RName.ValueString(); got != tt.want {
			t.Errorf("rname of %q configured as %q = %q, want %q", tt.server, tt.configured, got, tt.want)
		}
	}
}

func TestDNSNameValidator(t *testing.T) {
	t.Parallel()
	tests := map[string]bool{ // name -> valid
		"ns1":               true,
		"a.b":               true,
		"ns1.example.com.":  true,
		"example.com.":      true,
		"ns-1_x":            true,
		"":                  false,
		"@":                 false,
		".":                 false,
		".ns1":              false,
		"ns1..example.com.": false,
		"ns 1":              false,
	}
	for name, valid := range tests {
		resp := &validator.StringResponse{}
		dnsNameValidator{}.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("hostname"), ConfigValue: types.StringValue(name)}, resp)
		if resp.Diagnostics.HasError() == valid {
			t.Errorf("%q: error = %v, want valid = %v", name, resp.Diagnostics, valid)
		}
	}
	for _, v := range []types.String{types.StringNull(), types.StringUnknown()} {
		resp := &validator.StringResponse{}
		dnsNameValidator{}.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("hostname"), ConfigValue: v}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("%s: unexpected error %v", v, resp.Diagnostics)
		}
	}
}

func TestIPAddressValidator(t *testing.T) {
	t.Parallel()
	tests := map[string]bool{ // address -> valid
		"10.0.0.1":             true,
		"192.0.2.255":          true,
		"2001:db8::1":          true,
		"2001:0DB8:0::1":       true,
		"::1":                  true,
		"cafe":                 false,
		"dead.beef":            false,
		"ns1.example.com":      false,
		"":                     false,
		"10.0.0":               false,
		"10.0.0.256":           false,
		"010.0.0.1":            false,
		"10.0.0.1/24":          false,
		" 10.0.0.1":            false,
		"fe80::1%eth0":         false,
		"::ffff:10.0.0.1":      false,
		"2001:db8::1::2":       false,
		"[2001:db8::1]":        false,
		"2001:db8::g":          false,
		"10.0.0.1:53":          false,
		"0x0a.0.0.1":           false,
		"1.2.3.4.5":            false,
		"::ffff:a00:1":         false,
		"2001:db8:0:0:0:0:2:1": true,
	}
	for address, valid := range tests {
		resp := &validator.StringResponse{}
		ipAddressValidator{}.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("address"), ConfigValue: types.StringValue(address)}, resp)
		if resp.Diagnostics.HasError() == valid {
			t.Errorf("%q: error = %v, want valid = %v", address, resp.Diagnostics, valid)
		}
	}
	for _, v := range []types.String{types.StringNull(), types.StringUnknown()} {
		resp := &validator.StringResponse{}
		ipAddressValidator{}.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("address"), ConfigValue: v}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("%s: unexpected error %v", v, resp.Diagnostics)
		}
	}
}

func TestRelativeName(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, zone, want string }{
		{"ns1.example.com.", "example.com.", "ns1"},
		{"a.b.example.com.", "example.com.", "a.b"},
		// The apex has no relative spelling in the provider.
		{"example.com.", "example.com.", "example.com."},
		{"example.com", "example.com", "example.com."},
		// Trailing dots are optional on both sides.
		{"ns1.example.com", "example.com.", "ns1"},
		{"ns1.example.com.", "example.com", "ns1"},
		// ASCII case-insensitive, the configured spelling of the rest is kept.
		{"NS1.Example.COM.", "example.com.", "NS1"},
		// Only whole labels are a suffix.
		{"ns1.notexample.com.", "example.com.", "ns1.notexample.com."},
		{"ns1.example.com.other.org.", "example.com.", "ns1.example.com.other.org."},
		// Outside the zone: fully qualified, with a trailing dot.
		{"ns.other.org", "example.com.", "ns.other.org."},
		// No Unicode folding: U+212A KELVIN SIGN is not "k".
		{"a.\u212Aey.", "key.", "a.\u212Aey."},
	}
	for _, tt := range tests {
		if got := relativeName(tt.name, tt.zone); got != tt.want {
			t.Errorf("relativeName(%q, %q) = %q, want %q", tt.name, tt.zone, got, tt.want)
		}
	}
}

func TestReadName(t *testing.T) {
	t.Parallel()
	tests := []struct{ server, configured, want string }{
		{"ns1.example.com.", "ns1", "ns1"},
		{"ns1.example.com.", "ns1.example.com.", "ns1.example.com."},
		{"NS1.Example.com.", "ns1.example.com.", "ns1.example.com."},
		{"ns2.example.com.", "ns1.example.com.", "ns2"},
		{"ns2.example.com.", "", "ns2"},
		{"ns.other.org.", "ns.other.org.", "ns.other.org."},
		{"ns.other.org.", "ns1", "ns.other.org."},
		{"a.example.com.other.org.", "", "a.example.com.other.org."},
		{"ns1.notexample.com.", "", "ns1.notexample.com."},
		{"example.com.", "", "example.com."},
	}
	for _, tt := range tests {
		if got := readName(tt.server, tt.configured, "example.com."); got != tt.want {
			t.Errorf("readName(%q, %q) = %q, want %q", tt.server, tt.configured, got, tt.want)
		}
	}
}

func TestSOARrset(t *testing.T) {
	t.Parallel()
	soa := SOA{RName: "hostmaster", Refresh: 1, Retry: 2, Expire: 3, TTL: 4}

	rrset := soaRrset(soa, "ns1.example.com.", "example.com.", "2024010101", 300)
	if rrset.Type != "SOA" || rrset.Name != "example.com." || rrset.Changetype != "" || rrset.TTL != 300 {
		t.Errorf("unexpected rrset: %+v", rrset)
	}
	if got := rrset.Records[0].Content; got != "ns1.example.com. hostmaster.example.com. 2024010101 1 2 3 4" {
		t.Errorf("content = %q", got)
	}

	soa.RName = "admin.other.org."
	if got := soaRrset(soa, "ns1.example.com.", "example.com.", "1", 300).Records[0].Content; !strings.HasPrefix(got, "ns1.example.com. admin.other.org. ") {
		t.Errorf("fully qualified rname must be kept, got %q", got)
	}
}

func TestAddressRecordType(t *testing.T) {
	t.Parallel()
	tests := []struct {
		addr, want string
		ok         bool
	}{
		{"10.0.0.1", "A", true},
		{"2001:db8::1", "AAAA", true},
		{"::ffff:10.0.0.1", "A", true},
		{"nope", "", false},
	}
	for _, tt := range tests {
		got, ok := addressRecordType(tt.addr)
		if got != tt.want || ok != tt.ok {
			t.Errorf("addressRecordType(%q) = %q, %v; want %q, %v", tt.addr, got, ok, tt.want, tt.ok)
		}
	}
}

func TestNameserverRecordChanges(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tests := map[string]struct {
		planned, current []Nameserver
		rewriteAll       bool
		want             []pdns_client.Rrset
	}{
		"added and removed": {
			planned: []Nameserver{
				{Hostname: "ns1", Address: new("10.0.0.1")},
				{Hostname: "ns2"}, // no address: skipped
				{Hostname: "ns3.example.com.", Address: new("2001:db8::3")},
			},
			current: []Nameserver{{Hostname: "old", Address: new("10.0.0.9")}},
			want: []pdns_client.Rrset{
				{Type: "A", Changetype: "REPLACE", Name: "ns1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "10.0.0.1"}}},
				{Type: "AAAA", Changetype: "REPLACE", Name: "ns3.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "2001:db8::3"}}},
				{Type: "A", Changetype: "DELETE", Name: "old.example.com."},
			},
		},
		"removed without address": {
			planned: []Nameserver{{Hostname: "ns1"}},
			current: []Nameserver{{Hostname: "ns1"}, {Hostname: "ns2"}},
			want:    []pdns_client.Rrset{},
		},
		"address removed": {
			planned: []Nameserver{{Hostname: "ns1"}},
			current: []Nameserver{{Hostname: "ns1", Address: new("10.0.0.1")}},
			want:    []pdns_client.Rrset{{Type: "A", Changetype: "DELETE", Name: "ns1.example.com."}},
		},
		"address family changed": {
			planned: []Nameserver{{Hostname: "ns1", Address: new("2001:db8::1")}},
			current: []Nameserver{{Hostname: "ns1", Address: new("10.0.0.1")}},
			want: []pdns_client.Rrset{
				{Type: "A", Changetype: "DELETE", Name: "ns1.example.com."},
				{Type: "AAAA", Changetype: "REPLACE", Name: "ns1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "2001:db8::1"}}},
			},
		},
		"dual-stack created": {
			planned: []Nameserver{{Hostname: "ns1", Addresses: []string{"2001:db8::1", "10.0.0.2", "10.0.0.10"}}},
			want: []pdns_client.Rrset{
				{Type: "A", Changetype: "REPLACE", Name: "ns1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "10.0.0.2"}, {Content: "10.0.0.10"}}},
				{Type: "AAAA", Changetype: "REPLACE", Name: "ns1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "2001:db8::1"}}},
			},
		},
		"ipv6 added": {
			// The A rrset is unchanged and left alone.
			planned: []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}}},
			current: []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1"}}},
			want:    []pdns_client.Rrset{{Type: "AAAA", Changetype: "REPLACE", Name: "ns1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "2001:db8::1"}}}},
		},
		"ipv6 removed": {
			planned: []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1"}}},
			current: []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1", "2001:db8::2"}}},
			want:    []pdns_client.Rrset{{Type: "AAAA", Changetype: "DELETE", Name: "ns1.example.com."}},
		},
		"ipv4 address added": {
			planned: []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1", "10.0.0.2", "2001:db8::1"}}},
			current: []Nameserver{{Hostname: "ns1", Addresses: []string{"2001:db8::1", "10.0.0.1"}}},
			want:    []pdns_client.Rrset{{Type: "A", Changetype: "REPLACE", Name: "ns1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "10.0.0.1"}, {Content: "10.0.0.2"}}}},
		},
		"address to addresses, same address": {
			planned: []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1"}}},
			current: []Nameserver{{Hostname: "ns1", Address: new("10.0.0.1")}},
			want:    []pdns_client.Rrset{},
		},
		"addresses to address, same address": {
			planned: []Nameserver{{Hostname: "ns1", Address: new("2001:db8::1")}},
			current: []Nameserver{{Hostname: "ns1", Addresses: []string{"2001:DB8:0::1"}}},
			want:    []pdns_client.Rrset{},
		},
		"address to dual-stack addresses": {
			planned: []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}}},
			current: []Nameserver{{Hostname: "ns1", Address: new("10.0.0.1")}},
			want:    []pdns_client.Rrset{{Type: "AAAA", Changetype: "REPLACE", Name: "ns1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "2001:db8::1"}}}},
		},
		"dual-stack addresses to address": {
			planned: []Nameserver{{Hostname: "ns1", Address: new("2001:db8::1")}},
			current: []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}}},
			want:    []pdns_client.Rrset{{Type: "A", Changetype: "DELETE", Name: "ns1.example.com."}},
		},
		"dual-stack removed": {
			planned: []Nameserver{{Hostname: "ns2"}},
			current: []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}}, {Hostname: "ns2"}},
			want: []pdns_client.Rrset{
				{Type: "A", Changetype: "DELETE", Name: "ns1.example.com."},
				{Type: "AAAA", Changetype: "DELETE", Name: "ns1.example.com."},
			},
		},
		"dual-stack, ttl changed": {
			planned:    []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}}},
			current:    []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}}},
			rewriteAll: true,
			want: []pdns_client.Rrset{
				{Type: "A", Changetype: "REPLACE", Name: "ns1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "10.0.0.1"}}},
				{Type: "AAAA", Changetype: "REPLACE", Name: "ns1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "2001:db8::1"}}},
			},
		},
		"dual-stack, hostname respelled, ipv6 removed": {
			// The glue written for the new spelling is not deleted for the
			// removed one; the no longer needed AAAA rrset is.
			planned: []Nameserver{{Hostname: "NS1", Addresses: []string{"10.0.0.2"}}},
			current: []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}}},
			want: []pdns_client.Rrset{
				{Type: "A", Changetype: "REPLACE", Name: "NS1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "10.0.0.2"}}},
				{Type: "AAAA", Changetype: "DELETE", Name: "NS1.example.com."},
			},
		},
		"address changed": {
			planned: []Nameserver{{Hostname: "ns1", Address: new("10.0.0.2")}},
			current: []Nameserver{{Hostname: "ns1", Address: new("10.0.0.1")}},
			want:    []pdns_client.Rrset{{Type: "A", Changetype: "REPLACE", Name: "ns1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "10.0.0.2"}}}},
		},
		"hostname respelled": {
			planned: []Nameserver{
				{Hostname: "ns1.example.com.", Address: new("10.0.0.1")},
				{Hostname: "NS2", Address: new("2001:db8::2")},
			},
			current: []Nameserver{
				{Hostname: "ns1", Address: new("10.0.0.1")},
				{Hostname: "ns2", Address: new("2001:db8::2")},
			},
			want: []pdns_client.Rrset{},
		},
		"hostname respelled, address changed": {
			planned: []Nameserver{{Hostname: "NS1", Address: new("10.0.0.2")}},
			current: []Nameserver{{Hostname: "ns1.example.com.", Address: new("10.0.0.1")}},
			want:    []pdns_client.Rrset{{Type: "A", Changetype: "REPLACE", Name: "NS1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "10.0.0.2"}}}},
		},
		"hostname respelled, ttl changed": {
			planned:    []Nameserver{{Hostname: "NS1", Address: new("10.0.0.1")}},
			current:    []Nameserver{{Hostname: "ns1", Address: new("10.0.0.1")}},
			rewriteAll: true,
			want:       []pdns_client.Rrset{{Type: "A", Changetype: "REPLACE", Name: "NS1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "10.0.0.1"}}}},
		},
		"ttl changed": {
			planned:    []Nameserver{{Hostname: "ns1", Address: new("10.0.0.1")}, {Hostname: "ns2"}, {Hostname: "ns3", Address: new("2001:db8::3")}},
			current:    []Nameserver{{Hostname: "ns1", Address: new("10.0.0.1")}, {Hostname: "ns2"}, {Hostname: "ns3", Address: new("2001:db8::3")}},
			rewriteAll: true,
			want: []pdns_client.Rrset{
				{Type: "A", Changetype: "REPLACE", Name: "ns1.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "10.0.0.1"}}},
				{Type: "AAAA", Changetype: "REPLACE", Name: "ns3.example.com.", TTL: 300, Records: []pdns_client.Record{{Content: "2001:db8::3"}}},
			},
		},
	}
	for name, tc := range tests {
		records, diags := nameserverRecordChanges(ctx, tc.planned, tc.current, "example.com.", 300, tc.rewriteAll)
		if diags.HasError() {
			t.Errorf("%s: %v", name, diags)
			continue
		}
		if fmt.Sprint(records) != fmt.Sprint(tc.want) {
			t.Errorf("%s: records =\n%+v\nwant\n%+v", name, records, tc.want)
		}
	}

	// Errors of planned nameservers point at their index in the
	// configuration, not in the list of changes.
	errorCases := map[string]struct {
		planned, current []Nameserver
		wantPath         path.Path
	}{
		"invalid added address": {
			planned:  []Nameserver{{Hostname: "ns1", Address: new("10.0.0.1")}, {Hostname: "ns2"}, {Hostname: "ns3", Address: new("bad")}},
			current:  []Nameserver{{Hostname: "ns1", Address: new("10.0.0.1")}, {Hostname: "ns2"}},
			wantPath: path.Root("nameservers").AtListIndex(2).AtName("address"),
		},
		"invalid added addresses element": {
			planned:  []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1", "bad"}}},
			wantPath: path.Root("nameservers").AtListIndex(0).AtName("addresses").AtSetValue(types.StringValue("bad")),
		},
		// Removed nameservers are not in the configuration.
		"invalid deleted address":   {current: []Nameserver{{Hostname: "ns1", Address: new("bad")}}, wantPath: path.Empty()},
		"invalid deleted addresses": {current: []Nameserver{{Hostname: "ns1", Addresses: []string{"bad"}}}, wantPath: path.Empty()},
	}
	for name, tc := range errorCases {
		_, diags := nameserverRecordChanges(ctx, tc.planned, tc.current, "example.com.", 300, false)
		if !diags.HasError() {
			t.Errorf("%s: expected error", name)
			continue
		}
		var got path.Path
		if d, ok := diags.Errors()[0].(diag.DiagnosticWithPath); ok {
			got = d.Path()
		}
		if got.String() != tc.wantPath.String() {
			t.Errorf("%s: error path = %q, want %q", name, got, tc.wantPath)
		}
	}
}

func TestReadNameservers(t *testing.T) {
	t.Parallel()
	zone := pdns_client.PDNSZone{
		Name: "example.com.",
		Rrsets: []pdns_client.Rrset{
			{Type: "A", Name: "ns1.example.com.", Records: []pdns_client.Record{{Content: "10.0.0.1"}}},
			{Type: "AAAA", Name: "ns2.example.com.", Records: []pdns_client.Record{{Content: "2001:db8::2"}}},
		},
	}

	list, diags := readNameservers(zone, []Nameserver{
		{Hostname: "ns1", Address: new("10.0.0.1")},
		{Hostname: "ns2.example.com.", Address: new("2001:db8::2")},
		{Hostname: "ns3"},
	})
	if diags.HasError() {
		t.Fatal(diags)
	}

	var got []Nameserver
	if diags := list.ElementsAs(context.Background(), &got, false); diags.HasError() {
		t.Fatal(diags)
	}
	// Hostnames keep their configured spelling.
	if len(got) != 3 || got[0].Hostname != "ns1" || *got[0].Address != "10.0.0.1" ||
		got[1].Hostname != "ns2.example.com." || *got[1].Address != "2001:db8::2" ||
		got[2].Hostname != "ns3" || got[2].Address != nil {
		t.Errorf("unexpected nameservers: %+v", got)
	}

	// A changed address is read back as drift instead of failing.
	list, diags = readNameservers(zone, []Nameserver{{Hostname: "ns1", Address: new("10.0.0.99")}})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if diags := list.ElementsAs(context.Background(), &got, false); diags.HasError() {
		t.Fatal(diags)
	}
	if len(got) != 1 || got[0].Address == nil || *got[0].Address != "10.0.0.1" {
		t.Errorf("changed address: unexpected nameservers: %+v", got)
	}
}

func TestReadAddress(t *testing.T) {
	t.Parallel()
	rrset := func(typ, name string, contents ...string) pdns_client.Rrset {
		return pdns_client.Rrset{Type: typ, Name: name, Records: lo.Map(contents, func(c string, _ int) pdns_client.Record { return pdns_client.Record{Content: c} })}
	}
	tests := map[string]struct {
		rrsets     []pdns_client.Rrset
		configured string
		want       *string
	}{
		"unchanged":         {[]pdns_client.Rrset{rrset("A", "ns1.example.com.", "10.0.0.1")}, "10.0.0.1", new("10.0.0.1")},
		"changed":           {[]pdns_client.Rrset{rrset("A", "ns1.example.com.", "10.0.0.2")}, "10.0.0.1", new("10.0.0.2")},
		"missing":           {[]pdns_client.Rrset{rrset("A", "ns2.example.com.", "10.0.0.1")}, "10.0.0.1", nil},
		"empty rrset":       {[]pdns_client.Rrset{rrset("A", "ns1.example.com.")}, "10.0.0.1", nil},
		"additional record": {[]pdns_client.Rrset{rrset("A", "ns1.example.com.", "10.0.0.1", "10.0.0.3")}, "10.0.0.1", new("10.0.0.3")},
		"other type":        {[]pdns_client.Rrset{rrset("AAAA", "ns1.example.com.", "2001:db8::1")}, "10.0.0.1", new("2001:db8::1")},
		"other type ignored": {[]pdns_client.Rrset{
			rrset("A", "ns1.example.com.", "10.0.0.1"),
			rrset("AAAA", "ns1.example.com.", "2001:db8::1"),
		}, "10.0.0.1", new("10.0.0.1")},
		"ipv6 spelling": {[]pdns_client.Rrset{rrset("AAAA", "ns1.example.com.", "2001:db8::1")}, "2001:0db8:0::1", new("2001:0db8:0::1")},
		"name case":     {[]pdns_client.Rrset{rrset("A", "NS1.example.com.", "10.0.0.1")}, "10.0.0.1", new("10.0.0.1")},
	}
	for name, tt := range tests {
		got := readAddress(pdns_client.PDNSZone{Name: "example.com.", Rrsets: tt.rrsets}, "ns1.example.com.", tt.configured)
		if (got == nil) != (tt.want == nil) || (got != nil && *got != *tt.want) {
			t.Errorf("%s: readAddress = %v, want %v", name, lo.FromPtr(got), lo.FromPtr(tt.want))
		}
	}
}

func TestImportNameservers(t *testing.T) {
	t.Parallel()
	zone := pdns_client.PDNSZone{
		Name: "example.com.",
		Rrsets: []pdns_client.Rrset{
			{Type: "NS", Name: "example.com.", Records: []pdns_client.Record{
				{Content: "ns1.example.com."}, {Content: "ns2.example.com."}, {Content: "ns3.example.com."},
				{Content: "ns.other.org."}, {Content: "ns.example.com.other.org."},
			}},
			// Several glue addresses import as addresses, IPv4 first, each sorted by IP.
			{Type: "AAAA", Name: "ns1.example.com.", Records: []pdns_client.Record{{Content: "2001:db8::10"}, {Content: "2001:db8::9"}}},
			{Type: "A", Name: "ns1.example.com.", Records: []pdns_client.Record{{Content: "10.0.0.10"}, {Content: "10.0.0.9"}}},
			{Type: "AAAA", Name: "ns2.example.com.", Records: []pdns_client.Record{{Content: "2001:db8::2"}}},
			{Type: "A", Name: "ns.other.org.", Records: []pdns_client.Record{{Content: "10.0.0.9"}}},
		},
	}
	imported := func(zone pdns_client.PDNSZone) []string {
		return lo.Map(importNameservers(zone), func(ns Nameserver, _ int) string {
			if ns.Address != nil && ns.Addresses != nil {
				return ns.Hostname + "=address and addresses"
			}
			if ns.Addresses != nil {
				return ns.Hostname + "=[" + strings.Join(ns.Addresses, ",") + "]"
			}
			return ns.Hostname + "=" + lo.FromPtrOr(ns.Address, "-")
		})
	}
	// Sorted by name: the server's record order depends on the backend.
	ns1 := "ns1=[10.0.0.9,10.0.0.10,2001:db8::9,2001:db8::10]"
	want := []string{"ns.example.com.other.org.=-", "ns.other.org.=-", ns1, "ns2=[2001:db8::2]", "ns3=-"}
	if got := imported(zone); !slices.Equal(got, want) {
		t.Errorf("importNameservers = %v, want %v", got, want)
	}

	// The primary nameserver of the SOA record comes first.
	zone.Rrsets = append(zone.Rrsets, pdns_client.Rrset{Type: "SOA", Name: "example.com.", Records: []pdns_client.Record{
		{Content: "NS3.example.com. hostmaster.example.com. 1 2 3 4 5"},
	}})
	want = []string{"ns3=-", "ns.example.com.other.org.=-", "ns.other.org.=-", ns1, "ns2=[2001:db8::2]"}
	if got := imported(zone); !slices.Equal(got, want) {
		t.Errorf("importNameservers with SOA = %v, want %v", got, want)
	}
	if got := importNameservers(pdns_client.PDNSZone{Name: "example.com."}); len(got) != 0 {
		t.Errorf("without NS rrset: %v", got)
	}
}

func TestImportNameserversIsDeterministic(t *testing.T) {
	t.Parallel()
	// gpgsql returns records in arbitrary order; import must not depend on it.
	zone := func(order ...string) pdns_client.PDNSZone {
		ns := pdns_client.Rrset{Name: "example.test.", Type: "NS"}
		for _, n := range order {
			ns.Records = append(ns.Records, pdns_client.Record{Content: n})
		}
		return pdns_client.PDNSZone{Name: "example.test.", Rrsets: []pdns_client.Rrset{
			ns,
			{Name: "example.test.", Type: "SOA", Records: []pdns_client.Record{{Content: "ns2.example.test. hostmaster.example.test. 1 2 3 4 5"}}},
			{Name: "ns1.example.test.", Type: "A", Records: []pdns_client.Record{{Content: "10.0.0.9"}, {Content: "10.0.0.1"}}},
		}}
	}
	names := func(ns []Nameserver) []string {
		return lo.Map(ns, func(n Nameserver, _ int) string { return n.Hostname })
	}

	want := []string{"ns2", "ns1", "ns3.other.org."} // SOA primary first, then sorted
	for _, order := range [][]string{
		{"ns1.example.test.", "ns2.example.test.", "ns3.other.org."},
		{"ns3.other.org.", "ns1.example.test.", "ns2.example.test."},
		{"ns2.example.test.", "ns3.other.org.", "ns1.example.test."},
	} {
		got := importNameservers(zone(order...))
		if !slices.Equal(names(got), want) {
			t.Errorf("order %v: nameservers = %v, want %v", order, names(got), want)
		}
		if a := got[1].Addresses; !slices.Equal(a, []string{"10.0.0.1", "10.0.0.9"}) || got[1].Address != nil {
			t.Errorf("order %v: ns1 addresses = %v, want the sorted glue addresses [10.0.0.1 10.0.0.9]", order, a)
		}
	}
}

func TestReadSOAImport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	null := types.ObjectNull(SOAModel{}.AttributeTypes())
	tests := map[string]struct {
		content string
		want    SOAModel
	}{
		"managed": {"ns1.example.com. admin.example.com. 1 10 20 30 40", SOAModel{
			RName: types.StringValue("admin"), Refresh: types.Int64Value(10), Retry: types.Int64Value(20),
			Expire: types.Int64Value(30), TTL: types.Int64Value(40), CreateRecord: types.BoolValue(true),
		}},
		"powerdns default": {pdnsDefaultSOAMName + " hostmaster.example.com. 0 10800 3600 604800 3600", SOAModel{
			RName: types.StringValue("hostmaster"), Refresh: types.Int64Value(defaultSOARefresh), Retry: types.Int64Value(defaultSOARetry),
			Expire: types.Int64Value(defaultSOAExpire), TTL: types.Int64Value(defaultSOATTL), CreateRecord: types.BoolValue(false),
		}},
	}
	for name, tt := range tests {
		zone := pdns_client.PDNSZone{Name: "example.com.", Rrsets: []pdns_client.Rrset{
			{Type: "SOA", Name: "example.com.", Records: []pdns_client.Record{{Content: tt.content}}},
		}}
		obj, diags := readSOA(ctx, zone, null)
		if diags.HasError() {
			t.Fatalf("%s: %v", name, diags)
		}
		var got SOAModel
		if diags := obj.As(ctx, &got, basetypes.ObjectAsOptions{}); diags.HasError() {
			t.Fatalf("%s: %v", name, diags)
		}
		if got != tt.want {
			t.Errorf("%s: soa = %+v, want %+v", name, got, tt.want)
		}
	}

	// The zone name is compared like DNS.
	zone := pdns_client.PDNSZone{Name: "example.com.", Rrsets: []pdns_client.Rrset{
		{Type: "SOA", Name: "Example.COM", Records: []pdns_client.Record{{Content: "ns1.example.com. admin.example.com. 1 10 20 30 40"}}},
	}}
	if obj, diags := readSOA(ctx, zone, null); diags.HasError() || obj.IsNull() {
		t.Errorf("SOA record in other spelling not found: %v, %v", obj, diags)
	}

	// Without a SOA record the attribute stays as it is.
	if obj, diags := readSOA(ctx, pdns_client.PDNSZone{Name: "example.com."}, null); diags.HasError() || !obj.IsNull() {
		t.Errorf("without SOA record: %v, %v", obj, diags)
	}
}

func zoneModel(t *testing.T, nameservers []Nameserver, soa SOAModel) ZoneResourceModel {
	t.Helper()
	ctx := context.Background()

	nsList, diags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: nameserverAttrTypes}, nameservers)
	if diags.HasError() {
		t.Fatal(diags)
	}
	soaObj, diags := types.ObjectValueFrom(ctx, soa.AttributeTypes(), soa)
	if diags.HasError() {
		t.Fatal(diags)
	}

	return ZoneResourceModel{
		Name:        types.StringValue("example.com."),
		Kind:        types.StringValue("Native"),
		Nameservers: nsList,
		SOA:         soaObj,
		Masters:     types.ListNull(types.StringType),
		TTL:         types.Int64Value(300),
	}
}

func TestCreateZoneFromData(t *testing.T) {
	t.Parallel()
	soa := SOAModel{
		RName:        types.StringValue("hostmaster"),
		Refresh:      types.Int64Value(1),
		Retry:        types.Int64Value(2),
		Expire:       types.Int64Value(3),
		TTL:          types.Int64Value(4),
		CreateRecord: types.BoolValue(true),
	}
	data := zoneModel(t, []Nameserver{
		{Hostname: "ns1", Address: new("10.0.0.1")},
		{Hostname: "ns2.other.org.", Address: new("2001:db8::2")},
		{Hostname: "ns3"},
	}, soa)

	zone, serial, diags := createZoneFromData(context.Background(), data)
	if diags.HasError() {
		t.Fatal(diags)
	}

	if want := time.Now().Format("20060102") + "01"; serial != want {
		t.Errorf("serial = %q, want %q", serial, want)
	}
	if zone.Name != "example.com." || zone.Kind != "Native" {
		t.Errorf("unexpected zone: %+v", zone)
	}
	// The NS records are sent as rrset, with the zone's TTL.
	if len(zone.Nameservers) != 0 {
		t.Errorf("nameservers = %v, want them in the NS rrset", zone.Nameservers)
	}

	got := lo.Map(zone.Rrsets, func(r pdns_client.Rrset, _ int) string {
		contents := lo.Map(r.Records, func(rec pdns_client.Record, _ int) string { return rec.Content })
		return fmt.Sprintf("%s %s %d %s", r.Type, r.Name, r.TTL, strings.Join(contents, ","))
	})
	want := []string{
		"SOA example.com. 300 ns1.example.com. hostmaster.example.com. " + serial + " 1 2 3 4",
		"NS example.com. 300 ns1.example.com.,ns2.other.org.,ns3.example.com.",
		"A ns1.example.com. 300 10.0.0.1",
		"AAAA ns2.other.org. 300 2001:db8::2",
	}
	if !slices.Equal(got, want) {
		t.Errorf("rrsets =\n%v\nwant\n%v", got, want)
	}

	// Without create_record no SOA record and no serial.
	soa.CreateRecord = types.BoolValue(false)
	zone, serial, diags = createZoneFromData(context.Background(), zoneModel(t, []Nameserver{{Hostname: "ns1"}}, soa))
	if diags.HasError() {
		t.Fatal(diags)
	}
	if serial != "" || len(zone.Rrsets) != 1 || zone.Rrsets[0].Type != "NS" {
		t.Errorf("expected only the NS rrset and no serial, got serial %q rrsets %+v", serial, zone.Rrsets)
	}
}

func TestCreateZoneFromDataInvalidAddress(t *testing.T) {
	t.Parallel()
	soa := SOAModel{
		RName: types.StringValue("hostmaster"), Refresh: types.Int64Value(1), Retry: types.Int64Value(1),
		Expire: types.Int64Value(1), TTL: types.Int64Value(1), CreateRecord: types.BoolValue(true),
	}
	_, _, diags := createZoneFromData(context.Background(), zoneModel(t, []Nameserver{{Hostname: "ns1"}, {Hostname: "ns2", Address: new("bad")}}, soa))
	if !diags.HasError() {
		t.Fatal("expected error for invalid address")
	}
	if want := path.Root("nameservers").AtListIndex(1).AtName("address"); !diags[0].(diag.DiagnosticWithPath).Path().Equal(want) {
		t.Errorf("error path = %s, want %s", diags[0].(diag.DiagnosticWithPath).Path(), want)
	}
}

func TestBase64Validator(t *testing.T) {
	t.Parallel()
	tests := []struct {
		value   types.String
		wantErr bool
	}{
		{types.StringValue("YWFhYQ=="), false},
		{types.StringValue("not base64!"), true},
		{types.StringValue("YWFhYQ"), true}, // missing padding
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	}
	for _, tt := range tests {
		resp := &validator.StringResponse{}
		base64Validator{}.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("key"), ConfigValue: tt.value}, resp)
		if resp.Diagnostics.HasError() != tt.wantErr {
			t.Errorf("value %s: error = %v, want %v", tt.value, resp.Diagnostics.HasError(), tt.wantErr)
		}
	}

	if (base64Validator{}).Description(context.Background()) == "" || (base64Validator{}).MarkdownDescription(context.Background()) == "" {
		t.Error("empty description")
	}
}

func TestZoneTSIGStatePurposes(t *testing.T) {
	t.Parallel()
	state := zoneTSIGState{
		masterIDs:      []string{"a."},
		slaveIDs:       []string{"B."},
		dnsupdateNames: []string{"a", "c"},
	}

	if got := state.purposesFor("a.", "a"); got != (tsigPurposes{DNSUpdate: true, AXFR: true}) {
		t.Errorf("a: %+v", got)
	}
	if got := state.purposesFor("b.", "b"); got != (tsigPurposes{Secondary: true}) {
		t.Errorf("b: %+v", got)
	}
	if got := state.purposesFor("x.", "x"); got.any() {
		t.Errorf("x: %+v", got)
	}
	if !(tsigPurposes{Secondary: true}).any() {
		t.Error("any() must be true with one purpose")
	}
}

func TestLockZone(t *testing.T) {
	t.Parallel()
	data := &PDNSProviderData{}

	// Spellings that differ by case or trailing dot share one lock.
	var inside, maxInside atomic.Int32
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			unlock := data.lockZone([]string{"Example.com.", "example.com"}[i%2])
			defer unlock()
			n := inside.Add(1)
			for {
				m := maxInside.Load()
				if n <= m || maxInside.CompareAndSwap(m, n) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			inside.Add(-1)
		})
	}
	wg.Wait()

	if maxInside.Load() != 1 {
		t.Errorf("lock allowed %d concurrent holders", maxInside.Load())
	}

	// Different zones do not block each other.
	unlockA := data.lockZone("a.")
	done := make(chan struct{})
	go func() {
		data.lockZone("b.")()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("lock on b. blocked by lock on a.")
	}
	unlockA()
}

func TestSleepCtx(t *testing.T) {
	t.Parallel()
	if err := sleepCtx(context.Background(), time.Millisecond); err != nil {
		t.Errorf("sleepCtx = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepCtx(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("sleepCtx on cancelled ctx = %v", err)
	}
}

func TestValidateUniqueNameservers(t *testing.T) {
	t.Parallel()
	soa := SOAModel{
		RName: types.StringValue("hostmaster"), Refresh: types.Int64Value(1), Retry: types.Int64Value(1),
		Expire: types.Int64Value(1), TTL: types.Int64Value(1), CreateRecord: types.BoolValue(true),
	}
	tests := map[string]struct {
		hostnames []string
		wantPaths []path.Path
	}{
		"distinct":            {[]string{"ns1", "ns2", "ns1.other.org.", "ns1.example.com.other.org."}, nil},
		"relative and fqdn":   {[]string{"ns1", "ns1.example.com."}, []path.Path{path.Root("nameservers").AtListIndex(1).AtName("hostname")}},
		"case":                {[]string{"NS1", "ns2", "ns1"}, []path.Path{path.Root("nameservers").AtListIndex(2).AtName("hostname")}},
		"out of zone, thrice": {[]string{"ns.other.org.", "NS.other.org.", "ns.other.org"}, []path.Path{path.Root("nameservers").AtListIndex(1).AtName("hostname")}},
	}
	for name, tt := range tests {
		data := zoneModel(t, lo.Map(tt.hostnames, func(h string, _ int) Nameserver { return Nameserver{Hostname: h} }), soa)
		diags := validateUniqueNameservers(data)
		got := lo.Map(diags.Errors(), func(d diag.Diagnostic, _ int) path.Path { return d.(diag.DiagnosticWithPath).Path() })
		if len(got) != len(tt.wantPaths) {
			t.Errorf("%s: errors at %v, want %v", name, got, tt.wantPaths)
			continue
		}
		for i := range got {
			if !got[i].Equal(tt.wantPaths[i]) {
				t.Errorf("%s: errors at %v, want %v", name, got, tt.wantPaths)
			}
		}
	}

	// An unknown zone name is not validated.
	data := zoneModel(t, []Nameserver{{Hostname: "ns1"}, {Hostname: "ns1"}}, soa)
	data.Name = types.StringUnknown()
	if diags := validateUniqueNameservers(data); diags.HasError() {
		t.Errorf("unknown zone name: %v", diags)
	}
}

func TestRNameValidator(t *testing.T) {
	t.Parallel()
	tests := map[string]string{ // rname -> suggested spelling, "" if valid
		"hostmaster":              "",
		"hostmaster.example.com.": "",
		`john\.doe.example.com.`:  "",
		"@":                       "", // left to dnsNameValidator
		"user@domain":             `"user.domain."`,
		"hostmaster@example.com.": `"hostmaster.example.com."`,
		"john.doe@example.com":    `"john\\.doe.example.com."`,
		"@example.com":            `"user.example.com."`,
		"user@":                   `"user.example.com."`,
		"a@b@example.com":         `"user.example.com."`,
	}
	for rname, hint := range tests {
		resp := &validator.StringResponse{}
		rnameValidator{}.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("rname"), ConfigValue: types.StringValue(rname)}, resp)
		if resp.Diagnostics.HasError() != (hint != "") {
			t.Errorf("%q: error = %v, want error %v", rname, resp.Diagnostics, hint != "")
			continue
		}
		if hint != "" && !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), "Write "+hint+" instead") {
			t.Errorf("%q: detail %q does not suggest %s", rname, resp.Diagnostics.Errors()[0].Detail(), hint)
		}
	}
	for _, v := range []types.String{types.StringNull(), types.StringUnknown()} {
		resp := &validator.StringResponse{}
		rnameValidator{}.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("rname"), ConfigValue: v}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("%s: unexpected error %v", v, resp.Diagnostics)
		}
	}
}

func TestDiffGlueAddresses(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		planned, current Nameserver
		changed          bool
	}{
		"address to addresses":       {Nameserver{Hostname: "ns1", Addresses: []string{"10.0.0.1"}}, Nameserver{Hostname: "ns1", Address: new("10.0.0.1")}, false},
		"addresses to address":       {Nameserver{Hostname: "ns1", Address: new("10.0.0.1")}, Nameserver{Hostname: "ns1", Addresses: []string{"10.0.0.1"}}, false},
		"addresses reordered":        {Nameserver{Hostname: "ns1", Addresses: []string{"2001:db8::1", "10.0.0.1"}}, Nameserver{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}}, false},
		"ipv6 respelled":             {Nameserver{Hostname: "ns1", Addresses: []string{"2001:DB8:0::1"}}, Nameserver{Hostname: "ns1", Addresses: []string{"2001:db8::1"}}, false},
		"ipv6 added":                 {Nameserver{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}}, Nameserver{Hostname: "ns1", Address: new("10.0.0.1")}, true},
		"ipv6 removed":               {Nameserver{Hostname: "ns1", Addresses: []string{"10.0.0.1"}}, Nameserver{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}}, true},
		"addresses removed":          {Nameserver{Hostname: "ns1"}, Nameserver{Hostname: "ns1", Addresses: []string{"10.0.0.1"}}, true},
		"address changed in a set":   {Nameserver{Hostname: "ns1", Addresses: []string{"10.0.0.2", "2001:db8::1"}}, Nameserver{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}}, true},
		"no glue either way":         {Nameserver{Hostname: "ns1"}, Nameserver{Hostname: "ns1"}, false},
		"empty addresses as no glue": {Nameserver{Hostname: "ns1", Addresses: []string{}}, Nameserver{Hostname: "ns1"}, false},
	}
	for name, tt := range tests {
		addedOrChanged, deleted := Diff([]Nameserver{tt.planned}, []Nameserver{tt.current}, "example.com.")
		if (len(addedOrChanged) == 1) != tt.changed || len(deleted) != 0 {
			t.Errorf("%s: addedOrChanged = %v, deleted = %v, want changed = %v", name, hostnames(addedOrChanged), hostnames(deleted), tt.changed)
		}
	}
}

func TestGlueRecords(t *testing.T) {
	t.Parallel()
	glue, invalid := glueRecords([]string{"2001:db8::10", "10.0.0.10", "bad", "2001:db8::9", "10.0.0.9"})
	if !slices.Equal(glue["A"], []string{"10.0.0.9", "10.0.0.10"}) || !slices.Equal(glue["AAAA"], []string{"2001:db8::9", "2001:db8::10"}) {
		t.Errorf("glue = %v, want A and AAAA sorted by IP", glue)
	}
	if !slices.Equal(invalid, []string{"bad"}) {
		t.Errorf("invalid = %v, want [bad]", invalid)
	}
	if glue, invalid := glueRecords(nil); len(glue) != 0 || len(invalid) != 0 {
		t.Errorf("no addresses: glue = %v, invalid = %v", glue, invalid)
	}
}

func TestReadAddresses(t *testing.T) {
	t.Parallel()
	rrset := func(typ string, contents ...string) pdns_client.Rrset {
		return pdns_client.Rrset{Type: typ, Name: "ns1.example.com.", Records: lo.Map(contents, func(c string, _ int) pdns_client.Record { return pdns_client.Record{Content: c} })}
	}
	dualStack := []pdns_client.Rrset{rrset("A", "10.0.0.1"), rrset("AAAA", "2001:db8::1")}
	tests := map[string]struct {
		rrsets     []pdns_client.Rrset
		configured []string
		want       []string
	}{
		"unchanged":                {dualStack, []string{"2001:db8::1", "10.0.0.1"}, []string{"2001:db8::1", "10.0.0.1"}},
		"ipv6 spelling kept":       {dualStack, []string{"10.0.0.1", "2001:DB8:0::1"}, []string{"10.0.0.1", "2001:DB8:0::1"}},
		"ipv6 removed":             {dualStack[:1], []string{"10.0.0.1", "2001:db8::1"}, []string{"10.0.0.1"}},
		"ipv4 changed":             {[]pdns_client.Rrset{rrset("A", "10.0.0.2"), dualStack[1]}, []string{"10.0.0.1", "2001:DB8::1"}, []string{"10.0.0.2", "2001:DB8::1"}},
		"ipv6 added out of band":   {dualStack, []string{"10.0.0.1"}, []string{"10.0.0.1", "2001:db8::1"}},
		"ipv4 extended":            {[]pdns_client.Rrset{rrset("A", "10.0.0.1", "10.0.0.3"), dualStack[1]}, []string{"10.0.0.1", "2001:db8::1"}, []string{"10.0.0.1", "10.0.0.3", "2001:db8::1"}},
		"missing":                  {nil, []string{"10.0.0.1", "2001:db8::1"}, nil},
		"empty rrsets":             {[]pdns_client.Rrset{rrset("A"), rrset("AAAA")}, []string{"10.0.0.1"}, nil},
		"other name ignored":       {[]pdns_client.Rrset{{Type: "A", Name: "ns2.example.com.", Records: []pdns_client.Record{{Content: "10.0.0.1"}}}}, []string{"10.0.0.1"}, nil},
		"several of both families": {[]pdns_client.Rrset{rrset("AAAA", "2001:db8::2", "2001:db8::1"), rrset("A", "10.0.0.2", "10.0.0.1")}, []string{"10.0.0.1", "10.0.0.2", "2001:db8::1", "2001:db8::2"}, []string{"10.0.0.1", "10.0.0.2", "2001:db8::1", "2001:db8::2"}},
	}
	for name, tt := range tests {
		got := readAddresses(pdns_client.PDNSZone{Name: "example.com.", Rrsets: tt.rrsets}, "ns1.example.com.", tt.configured)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: readAddresses = %v, want %v", name, got, tt.want)
		}
	}
}

func TestReadNameserversAddresses(t *testing.T) {
	t.Parallel()
	zone := pdns_client.PDNSZone{
		Name: "example.com.",
		Rrsets: []pdns_client.Rrset{
			{Type: "A", Name: "ns1.example.com.", Records: []pdns_client.Record{{Content: "10.0.0.1"}}},
			{Type: "AAAA", Name: "ns1.example.com.", Records: []pdns_client.Record{{Content: "2001:db8::1"}}},
		},
	}
	read := func(current Nameserver) Nameserver {
		t.Helper()
		list, diags := readNameservers(zone, []Nameserver{current})
		if diags.HasError() {
			t.Fatal(diags)
		}
		var got []Nameserver
		if diags := list.ElementsAs(context.Background(), &got, false); diags.HasError() {
			t.Fatal(diags)
		}
		return got[0]
	}

	// The configured attribute is kept: address reads the rrset of its
	// family only, addresses both.
	if got := read(Nameserver{Hostname: "ns1", Address: new("10.0.0.1")}); got.Addresses != nil || lo.FromPtr(got.Address) != "10.0.0.1" {
		t.Errorf("address: %+v", got)
	}
	got := read(Nameserver{Hostname: "ns1", Addresses: []string{"10.0.0.1"}})
	slices.Sort(got.Addresses)
	if got.Address != nil || !slices.Equal(got.Addresses, []string{"10.0.0.1", "2001:db8::1"}) {
		t.Errorf("addresses: %+v", got)
	}
	// Without glue records, addresses is null like address.
	if got := read(Nameserver{Hostname: "ns2", Addresses: []string{"10.0.0.2"}}); got.Address != nil || got.Addresses != nil {
		t.Errorf("addresses without glue: %+v", got)
	}
	if got := read(Nameserver{Hostname: "ns2"}); got.Address != nil || got.Addresses != nil {
		t.Errorf("no glue configured: %+v", got)
	}
}

func TestCreateZoneFromDataDualStack(t *testing.T) {
	t.Parallel()
	soa := SOAModel{
		RName: types.StringValue("hostmaster"), Refresh: types.Int64Value(1), Retry: types.Int64Value(2),
		Expire: types.Int64Value(3), TTL: types.Int64Value(4), CreateRecord: types.BoolValue(false),
	}
	zone, _, diags := createZoneFromData(context.Background(), zoneModel(t, []Nameserver{
		{Hostname: "ns1", Addresses: []string{"2001:db8::1", "10.0.0.10", "10.0.0.9"}},
		{Hostname: "ns2", Address: new("10.0.0.2")},
	}, soa))
	if diags.HasError() {
		t.Fatal(diags)
	}
	got := lo.Map(zone.Rrsets, func(r pdns_client.Rrset, _ int) string {
		contents := lo.Map(r.Records, func(rec pdns_client.Record, _ int) string { return rec.Content })
		return fmt.Sprintf("%s %s %d %s", r.Type, r.Name, r.TTL, strings.Join(contents, ","))
	})
	want := []string{
		"NS example.com. 300 ns1.example.com.,ns2.example.com.",
		"A ns1.example.com. 300 10.0.0.9,10.0.0.10",
		"AAAA ns1.example.com. 300 2001:db8::1",
		"A ns2.example.com. 300 10.0.0.2",
	}
	if !slices.Equal(got, want) {
		t.Errorf("rrsets =\n%v\nwant\n%v", got, want)
	}

	_, _, diags = createZoneFromData(context.Background(), zoneModel(t, []Nameserver{{Hostname: "ns1", Addresses: []string{"10.0.0.1", "bad"}}}, soa))
	want0 := path.Root("nameservers").AtListIndex(0).AtName("addresses").AtSetValue(types.StringValue("bad"))
	if !diags.HasError() || !diags[0].(diag.DiagnosticWithPath).Path().Equal(want0) {
		t.Errorf("invalid addresses element: %v, want error at %s", diags, want0)
	}
}

func TestDistinctIPAddressesValidator(t *testing.T) {
	t.Parallel()
	set := func(addresses ...string) types.Set {
		return types.SetValueMust(types.StringType, lo.Map(addresses, func(a string, _ int) attr.Value { return types.StringValue(a) }))
	}
	tests := map[string]struct {
		value types.Set
		valid bool
	}{
		"distinct":           {set("10.0.0.1", "10.0.0.2", "2001:db8::1"), true},
		"ipv6 respelled":     {set("2001:db8::1", "2001:DB8:0::1"), false},
		"invalid is skipped": {set("bad", "10.0.0.1"), true},
		"null":               {types.SetNull(types.StringType), true},
		"unknown":            {types.SetUnknown(types.StringType), true},
	}
	for name, tt := range tests {
		resp := &validator.SetResponse{}
		distinctIPAddressesValidator{}.ValidateSet(context.Background(), validator.SetRequest{Path: path.Root("addresses"), ConfigValue: tt.value}, resp)
		if resp.Diagnostics.HasError() == tt.valid {
			t.Errorf("%s: error = %v, want valid = %v", name, resp.Diagnostics, tt.valid)
		}
	}
}

func TestValidateNameserverAddresses(t *testing.T) {
	t.Parallel()
	soa := SOAModel{
		RName: types.StringValue("hostmaster"), Refresh: types.Int64Value(1), Retry: types.Int64Value(1),
		Expire: types.Int64Value(1), TTL: types.Int64Value(1), CreateRecord: types.BoolValue(true),
	}
	data := zoneModel(t, []Nameserver{
		{Hostname: "ns1", Addresses: []string{"10.0.0.1", "2001:db8::1"}},
		{Hostname: "ns2.other.org.", Addresses: []string{"10.0.0.2", "2001:db8::2"}},
		{Hostname: "ns3.other.org.", Address: new("10.0.0.3")},
		{Hostname: "ns4.other.org."},
		{Hostname: "example.com.", Addresses: []string{"10.0.0.5"}},
	}, soa)
	got := lo.Map(validateNameserverAddresses(data).Errors(), func(d diag.Diagnostic, _ int) string { return d.(diag.DiagnosticWithPath).Path().String() })
	want := []string{`nameservers[1].addresses`, `nameservers[2].address`}
	if !slices.Equal(got, want) {
		t.Errorf("errors at %v, want %v", got, want)
	}
}
