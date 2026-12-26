package provider

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

const fakeAPIKey = "test-api-key"

// fakePDNS is an in-memory stand-in for the PowerDNS Authoritative HTTP API.
// It implements the endpoints the provider uses and mirrors the behavior
// observed on pdns-auth 5.1 where the provider depends on it.
type fakePDNS struct {
	t   *testing.T
	srv *httptest.Server
	// client keeps enough idle connections for many concurrent callers;
	// the default of 2 per host makes them open (and exhaust) new ports.
	client *http.Client

	mu    sync.Mutex
	zones map[string]*fakeZone
	keys  map[string]*pdns_client.TSIGKey

	// afterWrite, if set, runs (with mu held) after every successful write.
	afterWrite func(f *fakePDNS, r *http.Request)
	// reject, if set, makes requests it returns true for fail with 500.
	reject func(r *http.Request) bool
	// onPatch, if set, runs for every PATCH before the fake's mutex is taken,
	// so tests can observe concurrent requests.
	onPatch func(r *http.Request)

	// reuseCryptoKeyIDs makes DNSSEC key ids reusable like on gsqlite3, see
	// nextCryptoKeyID. lastCryptoKeyID is the last id given out otherwise;
	// cryptoKeySerial makes the material of every generated key unique.
	reuseCryptoKeyIDs bool
	lastCryptoKeyID   int
	cryptoKeySerial   int
	// mangleImports makes the fake store every imported key with an empty
	// public key, as PowerDNS does for some malformed keys it accepts (e.g.
	// a PrivateKey that is not base64), see fakeImportCryptoKey.
	mangleImports bool
	// privateKeys records every privatekey a POST carried, for tests that
	// check where a private key ends up.
	privateKeys []string
}

type fakeZone struct {
	name     string
	kind     string
	serial   int64
	rrsets   []pdns_client.Rrset
	master   []string
	slave    []string
	metadata map[string][]string
	masters  []string

	cryptoKeys []*fakeCryptoKey
	// rectified counts the PUT /rectify calls.
	rectified int
	// puts records the bodies of the zone's PUT requests.
	puts []map[string]json.RawMessage
}

func newFakePDNS(t *testing.T) *fakePDNS {
	t.Helper()
	f := &fakePDNS{
		t:     t,
		zones: map[string]*fakeZone{},
		keys:  map[string]*pdns_client.TSIGKey{},
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(f.srv.Close)

	transport := f.srv.Client().Transport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = 64
	f.client = &http.Client{Transport: transport}
	t.Cleanup(transport.CloseIdleConnections)
	return f
}

// providerConfig returns the provider block pointing at the fake server.
func (f *fakePDNS) providerConfig() string {
	return `
provider "pdns" {
  endpoint = "` + f.srv.URL + `"
  api_key  = "` + fakeAPIKey + `"
}
`
}

func fakeKey(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	// json.Marshal, not an Encoder: the Encoder's trailing newline is never
	// read by the client's decoder, so the connection could not be reused
	// and concurrent tests would exhaust local ports.
	data, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (f *fakePDNS) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-API-Key") != fakeAPIKey {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	if r.URL.EscapedPath() == "/api/v1/servers/localhost" && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]string{"id": "localhost", "type": "Server", "daemon_type": "authoritative"})
		return
	}
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/v1/servers/localhost/")
	if !ok {
		writeError(w, http.StatusNotFound, "Not Found")
		return
	}
	segments := strings.Split(rest, "/")
	for i, s := range segments {
		if u, err := url.PathUnescape(s); err == nil {
			segments[i] = u
		}
	}

	if f.onPatch != nil && r.Method == http.MethodPatch {
		f.onPatch(r)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.reject != nil && f.reject(r) {
		writeError(w, http.StatusInternalServerError, "rejected by test")
		return
	}

	written := false
	switch segments[0] {
	case "zones":
		written = f.serveZones(w, r, segments[1:])
	case "tsigkeys":
		written = f.serveTSIGKeys(w, r, segments[1:])
	default:
		writeError(w, http.StatusNotFound, "Not Found")
	}

	if written && f.afterWrite != nil {
		f.afterWrite(f, r)
	}
}

// serveZones handles /zones[/{id}[/metadata[/{kind}]|/cryptokeys[/{id}]|/rectify]]
// and reports whether state was modified.
func (f *fakePDNS) serveZones(w http.ResponseWriter, r *http.Request, segments []string) bool {
	if len(segments) == 0 || segments[0] == "" {
		if r.Method == http.MethodPost {
			return f.createZone(w, r)
		}
		writeJSON(w, http.StatusOK, f.zoneList())
		return false
	}

	zone, ok := f.zones[fakeKey(segments[0])]
	if !ok {
		writeError(w, http.StatusNotFound, "Not Found")
		return false
	}

	if len(segments) == 3 && segments[1] == "metadata" {
		return f.serveMetadata(w, r, zone, segments[2])
	}
	if len(segments) == 2 && segments[1] == "metadata" && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, zone.metadataList())
		return false
	}
	if len(segments) >= 2 && segments[1] == "cryptokeys" {
		return f.serveCryptoKeys(w, r, zone, segments[2:])
	}
	if len(segments) == 2 && segments[1] == "rectify" {
		return f.serveRectify(w, r, zone)
	}

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, zone.view(r.URL.Query()))
		return false
	case http.MethodPut:
		return f.updateZone(w, r, zone)
	case http.MethodPatch:
		return f.patchZone(w, r, zone)
	case http.MethodDelete:
		delete(f.zones, fakeKey(zone.name))
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	return false
}

func (f *fakePDNS) zoneList() []map[string]string {
	out := make([]map[string]string, 0, len(f.zones))
	for _, z := range f.zones {
		out = append(out, map[string]string{"id": z.name, "name": z.name})
	}
	return out
}

func (f *fakePDNS) createZone(w http.ResponseWriter, r *http.Request) bool {
	var in pdns_client.PDNSZone
	body, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(body, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	if _, exists := f.zones[fakeKey(in.Name)]; exists {
		writeError(w, http.StatusConflict, "Conflict")
		return false
	}
	if rejectOutOfZone(w, in.Name, in.Rrsets) {
		return false
	}
	if len(in.Nameservers) > 0 && slices.ContainsFunc(in.Rrsets, func(rr pdns_client.Rrset) bool {
		return rr.Type == "NS" && fakeKey(rr.Name) == fakeKey(in.Name)
	}) {
		writeError(w, http.StatusUnprocessableEntity, "Nameservers list MUST NOT be mixed with zone-level NS in rrsets")
		return false
	}

	var settings map[string]json.RawMessage
	_ = json.Unmarshal(body, &settings)
	settingsCheck := fakeCheckDNSSECSettings(in.Name, false, settings)

	// Like PowerDNS, store the zone and owner names lowercased.
	in.Name = strings.ToLower(in.Name)
	zone := &fakeZone{name: in.Name, kind: in.Kind, metadata: map[string][]string{}}
	if settingsCheck != nil {
		// PowerDNS creates the zone before it applies the settings, and
		// keeps it empty when they fail.
		f.zones[fakeKey(in.Name)] = zone
		writeError(w, settingsCheck.status, settingsCheck.msg)
		return true
	}
	for _, rr := range in.Rrsets {
		zone.rrsets = append(zone.rrsets, fakeStoreRrset(rr))
	}
	zone.setMasters(in.Masters)
	if _, ok := zone.rrset(in.Name, "SOA"); !ok {
		// Like PowerDNS, create a default SOA record if none is given.
		zone.rrsets = append(zone.rrsets, pdns_client.Rrset{Name: in.Name, Type: "SOA", TTL: 3600, Records: []pdns_client.Record{{
			Content: "a.misconfigured.dns.server.invalid. hostmaster." + in.Name + " 0 10800 3600 604800 3600",
		}}})
	}
	if len(in.Nameservers) > 0 {
		ns := pdns_client.Rrset{Name: in.Name, Type: "NS", TTL: 3600}
		for _, n := range in.Nameservers {
			ns.Records = append(ns.Records, pdns_client.Record{Content: n})
		}
		zone.rrsets = append(zone.rrsets, ns)
	}
	zone.updateSerial()
	f.zones[fakeKey(in.Name)] = zone
	f.applyDNSSECSettings(zone, settings)

	writeJSON(w, http.StatusCreated, zone.view(nil))
	return true
}

func (f *fakePDNS) updateZone(w http.ResponseWriter, r *http.Request, zone *fakeZone) bool {
	var in map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	zone.puts = append(zone.puts, in)
	if failed := fakeCheckDNSSECSettings(zone.name, zone.secured(), in); failed != nil {
		writeError(w, failed.status, failed.msg)
		return false
	}

	lists := map[string]*[]string{"master_tsig_key_ids": &zone.master, "slave_tsig_key_ids": &zone.slave}
	updated := map[string][]string{}
	for field := range lists {
		raw, ok := in[field]
		if !ok {
			continue
		}
		var ids []string
		if err := json.Unmarshal(raw, &ids); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return false
		}
		if field == "slave_tsig_key_ids" && len(ids) > 1 {
			writeError(w, http.StatusUnprocessableEntity, "Only one TSIG secondary key is currently allowed")
			return false
		}
		for _, id := range ids {
			if _, ok := f.keys[fakeKey(id)]; !ok {
				writeError(w, http.StatusUnprocessableEntity, "A TSIG key with the name '"+strings.TrimSuffix(id, ".")+"' does not exist")
				return false
			}
		}
		updated[field] = ids
	}

	for field, ids := range updated {
		*lists[field] = ids
	}
	if raw, ok := in["kind"]; ok {
		_ = json.Unmarshal(raw, &zone.kind)
	}
	f.applyDNSSECSettings(zone, in)
	zone.updateMasters(in)

	w.WriteHeader(http.StatusNoContent)
	return true
}

func (f *fakePDNS) patchZone(w http.ResponseWriter, r *http.Request, zone *fakeZone) bool {
	var in pdns_client.PDNSZone
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	if rejectOutOfZone(w, zone.name, in.Rrsets) {
		return false
	}
	for _, rr := range in.Rrsets {
		// The apex always holds SOA and NS, so PowerDNS refuses a CNAME there.
		if rr.Changetype == "REPLACE" && strings.EqualFold(rr.Type, "CNAME") && fakeKey(rr.Name) == fakeKey(zone.name) {
			writeError(w, http.StatusUnprocessableEntity, "RRset "+rr.Name+" IN CNAME: Conflicts with pre-existing RRset")
			return false
		}
	}

	for _, change := range in.Rrsets {
		change = fakeStoreRrset(change)
		if old, ok := zone.rrset(change.Name, change.Type); ok && change.Comments == nil {
			// Like PowerDNS, a REPLACE without comments keeps them.
			change.Comments = old.Comments
		}
		zone.rrsets = slices.DeleteFunc(zone.rrsets, func(rr pdns_client.Rrset) bool {
			return rr.Name == change.Name && rr.Type == change.Type
		})
		switch change.Changetype {
		case "REPLACE":
			change.Changetype = ""
			zone.rrsets = append(zone.rrsets, change)
		case "DELETE":
		default:
			writeError(w, http.StatusUnprocessableEntity, "invalid changetype "+change.Changetype)
			return false
		}
	}
	zone.updateSerial()

	w.WriteHeader(http.StatusNoContent)
	return true
}

// fakeMetadataKinds are the metadata kinds of PowerDNS 5.1
// (isValidMetadataKind), true for those that are read-only through the
// metadata API. X-* kinds are valid as well. Kinds outside this list (e.g.
// API-RECTIFY, SOA-EDIT-API) are refused by the single-kind endpoint, but
// listed by GET /metadata.
var fakeMetadataKinds = map[string]bool{
	"ALLOW-AXFR-FROM": false, "ALLOW-DNSUPDATE-FROM": false, "ALSO-NOTIFY": false, "AXFR-MASTER-TSIG": true,
	"AXFR-SOURCE": false, "FORWARD-DNSUPDATE": false, "GSS-ACCEPTOR-PRINCIPAL": false, "GSS-ALLOW-AXFR-PRINCIPAL": false,
	"IXFR": false, "LUA-AXFR-SCRIPT": true, "NOTIFY-DNSUPDATE": false, "NSEC3NARROW": true, "NSEC3PARAM": true,
	"PRESIGNED": true, "PUBLISH-CDNSKEY": false, "PUBLISH-CDS": false, "RFC1123-CONFORMANCE": false,
	"SIGNALING-ZONE": false, "SLAVE-RENOTIFY": false, "SOA-EDIT": true, "SOA-EDIT-DNSUPDATE": false,
	"TSIG-ALLOW-AXFR": false, "TSIG-ALLOW-DNSUPDATE": false,
}

// fakeValidMetadataKind reports whether the single-kind endpoint accepts a
// kind, for reading or for writing.
func fakeValidMetadataKind(kind string, write bool) bool {
	if strings.HasPrefix(kind, "X-") {
		return true
	}
	readOnly, ok := fakeMetadataKinds[kind]
	return ok && (!write || !readOnly)
}

// serveMetadata handles /zones/{zone}/metadata/{kind} like PowerDNS 5.1: an
// unknown kind (also when reading) or writing a read-only one is 422
// "Unsupported metadata kind '<kind>'"; the values are stored as given,
// without any check, and an empty list (or DELETE, 204) removes the kind.
func (f *fakePDNS) serveMetadata(w http.ResponseWriter, r *http.Request, zone *fakeZone, kind string) bool {
	if !fakeValidMetadataKind(kind, r.Method != http.MethodGet) {
		writeError(w, http.StatusUnprocessableEntity, "Unsupported metadata kind '"+kind+"'")
		return false
	}
	switch r.Method {
	case http.MethodGet:
		values := zone.metadata[kind]
		if values == nil {
			values = []string{}
		}
		writeJSON(w, http.StatusOK, pdns_client.Metadata{Kind: kind, Metadata: values})
		return false
	case http.MethodPut:
		var in struct {
			Metadata *[]string `json:"metadata"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Metadata == nil {
			writeError(w, http.StatusUnprocessableEntity, "metadata is not specified or not an array")
			return false
		}
		if len(*in.Metadata) == 0 {
			delete(zone.metadata, kind)
		} else {
			zone.metadata[kind] = *in.Metadata
		}
		writeJSON(w, http.StatusOK, pdns_client.Metadata{Kind: kind, Metadata: *in.Metadata})
		return true
	case http.MethodDelete:
		delete(zone.metadata, kind)
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	return false
}

// metadataList renders all metadata of the zone as GET /metadata does,
// including kinds such as API-RECTIFY that the single-kind endpoint refuses.
func (z *fakeZone) metadataList() []pdns_client.Metadata {
	out := make([]pdns_client.Metadata, 0, len(z.metadata))
	for _, kind := range slices.Sorted(maps.Keys(z.metadata)) {
		out = append(out, pdns_client.Metadata{Kind: kind, Metadata: slices.Clone(z.metadata[kind])})
	}
	return out
}

// serveTSIGKeys handles /tsigkeys[/{id}] and reports whether state was modified.
func (f *fakePDNS) serveTSIGKeys(w http.ResponseWriter, r *http.Request, segments []string) bool {
	if len(segments) == 0 || segments[0] == "" {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return false
		}
		var in pdns_client.TSIGKey
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return false
		}
		if in.Algorithm == "" {
			writeError(w, http.StatusUnprocessableEntity, "Key 'algorithm' not present or not a String")
			return false
		}
		if _, exists := f.keys[fakeKey(in.Name)]; exists {
			writeError(w, http.StatusConflict, "Conflict")
			return false
		}
		key := &pdns_client.TSIGKey{ID: fakeKey(in.Name) + ".", Name: in.Name, Algorithm: in.Algorithm, Key: in.Key, Type: "TSIGKey"}
		f.keys[fakeKey(in.Name)] = key
		writeJSON(w, http.StatusCreated, key)
		return true
	}

	key, ok := f.keys[fakeKey(segments[0])]
	if !ok {
		writeError(w, http.StatusNotFound, "TSIG key with name '"+segments[0]+"' not found")
		return false
	}

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, key)
		return false
	case http.MethodPut:
		var in pdns_client.TSIGKey
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return false
		}
		if in.Key != "" {
			key.Key = in.Key
		}
		if in.Algorithm != "" {
			key.Algorithm = in.Algorithm
		}
		writeJSON(w, http.StatusOK, key)
		return true
	case http.MethodDelete:
		delete(f.keys, fakeKey(key.Name))
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	return false
}

// updateSerial sets the zone serial from its SOA record, like PowerDNS does.
func (z *fakeZone) updateSerial() {
	for _, rr := range z.rrsets {
		if rr.Type == "SOA" && len(rr.Records) > 0 {
			if fields := strings.Fields(rr.Records[0].Content); len(fields) >= 3 {
				z.serial, _ = strconv.ParseInt(fields[2], 10, 64)
			}
		}
	}
}

// view renders the zone as the API returns it, honoring the rrsets and
// rrset_name query parameters.
func (z *fakeZone) view(query url.Values) map[string]any {
	out := map[string]any{
		"id":                  z.name,
		"name":                z.name,
		"kind":                z.kind,
		"dnssec":              z.secured(),
		"nsec3param":          z.nsec3Param(),
		"nsec3narrow":         z.secured() && slices.Equal(z.metadata["NSEC3NARROW"], []string{"1"}),
		"api_rectify":         slices.Equal(z.metadata["API-RECTIFY"], []string{"1"}),
		"serial":              z.serial,
		"master_tsig_key_ids": nonNil(z.master),
		"slave_tsig_key_ids":  nonNil(z.slave),
		"masters":             nonNil(z.masters),
	}
	if query.Get("rrsets") == "false" {
		return out
	}

	rrsets := z.rrsets
	if name := query.Get("rrset_name"); name != "" {
		rrsets = slices.DeleteFunc(slices.Clone(rrsets), func(rr pdns_client.Rrset) bool { return fakeKey(rr.Name) != fakeKey(name) })
	}
	out["rrsets"] = nonNil(rrsets)
	return out
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// Accessors for tests. They lock the fake so they are safe to call between
// or during Terraform steps.

func (f *fakePDNS) zone(name string) (fakeZone, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	z, ok := f.zones[fakeKey(name)]
	if !ok {
		return fakeZone{}, false
	}
	cp := *z
	cp.rrsets = slices.Clone(z.rrsets)
	cp.master = slices.Clone(z.master)
	cp.slave = slices.Clone(z.slave)
	cp.masters = slices.Clone(z.masters)
	cp.metadata = map[string][]string{}
	for k, v := range z.metadata {
		cp.metadata[k] = slices.Clone(v)
	}
	cp.puts = slices.Clone(z.puts)
	cp.cryptoKeys = nil
	for _, k := range z.cryptoKeys {
		ck := *k
		cp.cryptoKeys = append(cp.cryptoKeys, &ck)
	}
	return cp, true
}

func (f *fakePDNS) key(name string) (pdns_client.TSIGKey, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[fakeKey(name)]
	if !ok {
		return pdns_client.TSIGKey{}, false
	}
	return *k, true
}

func (f *fakePDNS) mutate(fn func(f *fakePDNS)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakePDNS) addZone(name string) {
	f.mutate(func(f *fakePDNS) {
		f.zones[fakeKey(name)] = &fakeZone{name: name, kind: "Native", metadata: map[string][]string{}}
	})
}

func (f *fakePDNS) addKey(name, secret string) {
	f.mutate(func(f *fakePDNS) {
		f.keys[fakeKey(name)] = &pdns_client.TSIGKey{ID: fakeKey(name) + ".", Name: name, Algorithm: "hmac-sha256", Key: secret}
	})
}

func (z fakeZone) rrset(name, typ string) (pdns_client.Rrset, bool) {
	for _, rr := range z.rrsets {
		if rr.Name == name && rr.Type == typ {
			return rr, true
		}
	}
	return pdns_client.Rrset{}, false
}

// setMasters stores the primaries of a zone in the spelling PowerDNS uses.
func (z *fakeZone) setMasters(masters []string) {
	z.masters = nil
	for _, m := range masters {
		if c, ok := canonicalPrimary(m); ok {
			m = c
		}
		z.masters = append(z.masters, m)
	}
}

// updateMasters applies the masters of a zone PUT body, if given.
func (z *fakeZone) updateMasters(in map[string]json.RawMessage) {
	if raw, ok := in["masters"]; ok {
		var masters []string
		_ = json.Unmarshal(raw, &masters)
		z.setMasters(masters)
	}
}

// rejectOutOfZone fails the request with 422, like PowerDNS, if an rrset is
// not inside the zone, and reports whether it did.
func rejectOutOfZone(w http.ResponseWriter, zoneName string, rrsets []pdns_client.Rrset) bool {
	for _, rr := range rrsets {
		if !inZone(rr.Name, zoneName) {
			writeError(w, http.StatusUnprocessableEntity, "RRset "+rr.Name+" IN "+rr.Type+": Name is out of zone")
			return true
		}
	}
	return false
}

// secured reports whether PowerDNS reports the zone as signed
// (isSecuredZone): it has at least one active key. Published does not
// matter; pre-signed zones are not supported by the fake.
func (z *fakeZone) secured() bool {
	return slices.ContainsFunc(z.cryptoKeys, func(k *fakeCryptoKey) bool { return k.active })
}

// nsec3Param returns the nsec3param PowerDNS reports: the NSEC3PARAM
// metadata of a signed zone, "" for an unsigned one whatever it holds.
func (z *fakeZone) nsec3Param() string {
	if !z.secured() || len(z.metadata["NSEC3PARAM"]) == 0 {
		return ""
	}
	return z.metadata["NSEC3PARAM"][0]
}

// fakeMaxNSEC3Iterations is PowerDNS's default max-nsec3-iterations.
const fakeMaxNSEC3Iterations = 100

type fakeFailure struct {
	status int
	msg    string
}

// fakeCheckDNSSECSettings returns the error PowerDNS 5.1
// (updateDomainSettingsFromDocument) answers to the DNSSEC settings of a zone
// POST or PUT body, or nil. secured is whether the zone is signed before the
// request. The fake checks them before it changes anything; PowerDNS applies
// the whole request in a transaction, but a failed POST leaves the zone
// created and empty.
func fakeCheckDNSSECSettings(name string, secured bool, in map[string]json.RawMessage) *fakeFailure {
	var dnssec bool
	if raw, ok := in["dnssec"]; ok && json.Unmarshal(raw, &dnssec) == nil {
		secured = dnssec
	}
	var param string
	if raw, ok := in["nsec3param"]; !ok || json.Unmarshal(raw, &param) != nil || param == "" {
		return nil
	}
	if !secured {
		return &fakeFailure{http.StatusUnprocessableEntity, "NSEC3PARAM value provided for zone '" + name + "', but zone is not DNSSEC secured."}
	}
	fields := strings.Fields(param)
	if len(fields) < 4 {
		return &fakeFailure{http.StatusInternalServerError, "missing field at the end of record content '" + param + "'"}
	}
	numbers := make([]int, 3)
	for i := range numbers {
		n, err := strconv.Atoi(fields[i])
		if err != nil {
			return &fakeFailure{http.StatusInternalServerError, "expected digits at position 0 in '" + fields[i] + "'"}
		}
		numbers[i] = n
	}
	if fields[3] != "-" && len(fields[3])%2 != 0 {
		return &fakeFailure{http.StatusInternalServerError, "Hexadecimal blob '" + fields[3] + "' contains an odd number of hex digits"}
	}
	var problems []string
	if numbers[2] > fakeMaxNSEC3Iterations {
		problems = append(problems, "Number of NSEC3 iterations is above 'max-nsec3-iterations'.")
	}
	if numbers[0] != 1 {
		problems = append(problems, "Invalid hash algorithm for NSEC3: '"+fields[0]+"', the only valid value is '1'.")
	}
	if len(problems) > 0 {
		return &fakeFailure{http.StatusUnprocessableEntity, "NSEC3PARAMs provided for zone '" + name + "' are invalid. " + strings.Join(problems, " ")}
	}
	return nil
}

// applyDNSSECSettings applies the DNSSEC settings of a zone POST or PUT body
// that passed fakeCheckDNSSECSettings, like PowerDNS 5.1:
//   - api_rectify sets the API-RECTIFY metadata to "1" or "0";
//   - dnssec true adds a default key (an active and published ECDSA P-256
//     key with flags 257) to a zone without an active key, also when it has
//     inactive keys; dnssec false deletes all keys of a signed zone and
//     leaves the inactive keys of an unsigned one alone; both reset the
//     zone to NSEC unless nsec3param is given, when they change it;
//   - nsec3param "" removes NSEC3PARAM and NSEC3NARROW, another value sets
//     NSEC3PARAM (single spaces, the salt in lower case, flags as given) and
//     NSEC3NARROW from nsec3narrow (default false), which is ignored
//     without nsec3param.
func (f *fakePDNS) applyDNSSECSettings(zone *fakeZone, in map[string]json.RawMessage) {
	var rectify bool
	if raw, ok := in["api_rectify"]; ok && json.Unmarshal(raw, &rectify) == nil {
		zone.metadata["API-RECTIFY"] = []string{map[bool]string{true: "1", false: "0"}[rectify]}
	}

	resetNSEC3 := false
	var dnssec bool
	if raw, ok := in["dnssec"]; ok && json.Unmarshal(raw, &dnssec) == nil {
		switch {
		case dnssec && !zone.secured():
			f.addDefaultCryptoKey(zone)
			resetNSEC3 = true
		case !dnssec && zone.secured():
			zone.cryptoKeys = nil
			resetNSEC3 = true
		}
	}

	var param string
	raw, given := in["nsec3param"]
	given = given && json.Unmarshal(raw, &param) == nil
	if !given && !resetNSEC3 {
		return
	}
	if param == "" {
		delete(zone.metadata, "NSEC3PARAM")
		delete(zone.metadata, "NSEC3NARROW")
		return
	}
	fields := strings.Fields(param)
	zone.metadata["NSEC3PARAM"] = []string{strings.Join(fields[:3], " ") + " " + strings.ToLower(fields[3])}
	if fakeBool(in, "nsec3narrow", false) {
		zone.metadata["NSEC3NARROW"] = []string{"1"}
	} else {
		delete(zone.metadata, "NSEC3NARROW")
	}
}
