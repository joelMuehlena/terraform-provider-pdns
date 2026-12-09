package provider

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

// fakeCryptoKey is a DNSSEC key of the fake, see serveCryptoKeys.
type fakeCryptoKey struct {
	id        int
	flags     int
	active    bool
	published bool
	algorithm int
	bits      int
	// material stands in for the key pair: the public key in dnskey and the
	// private key are derived from it.
	material string
}

// fakeAlgorithms maps the algorithm mnemonics PowerDNS accepts on POST
// (shorthand2algorithm, case-insensitive) to their numbers, for those the
// fake supports.
var fakeAlgorithms = map[string]int{
	"rsasha1": 5, "rsasha1-nsec3-sha1": 7, "rsasha256": 8, "rsasha512": 10,
	"ecdsa256": 13, "ecdsap256sha256": 13, "ecdsa384": 14, "ecdsap384sha384": 14,
	"ed25519": 15, "ed448": 16,
}

// fakeAlgorithmNames are the names PowerDNS returns (algorithm2name).
var fakeAlgorithmNames = map[int]string{
	5: "RSASHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512",
	13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448",
}

// fakeAlgorithmBits are the sizes of the algorithms with a fixed size.
var fakeAlgorithmBits = map[int]int{13: 256, 14: 384, 15: 256, 16: 456}

func fakeIsRSA(algorithm int) bool { return algorithm <= 10 }

// nextCryptoKeyID returns the id for a new key. Ids are unique across zones.
// With reuseCryptoKeyIDs, like gsqlite3 (INTEGER PRIMARY KEY without
// AUTOINCREMENT), the id after the highest existing one is used, so the id
// of a deleted key with the highest id is given out again; otherwise, like
// gpgsql, ids are never reused.
func (f *fakePDNS) nextCryptoKeyID() int {
	if f.reuseCryptoKeyIDs {
		highest := 0
		for _, z := range f.zones {
			for _, k := range z.cryptoKeys {
				highest = max(highest, k.id)
			}
		}
		return highest + 1
	}
	f.lastCryptoKeyID++
	return f.lastCryptoKeyID
}

// serveCryptoKeys handles /zones/{zone}/cryptokeys[/{id}] like PowerDNS 5.1
// and reports whether state was modified:
//   - POST answers 201 with the key including privatekey, GET of one key
//     answers 200 including privatekey, GET of all keys omits it;
//   - PUT requires a bool active, defaults published to true and answers
//     204, DELETE answers 204;
//   - an id that is not a key of the zone (or of another zone) gives 404,
//     invalid input 422;
//   - keytype is computed, see cryptoKeyView.
//
// Unlike PowerDNS 5.x, key changes do not bump the zone serial, the zone
// dnssec flag does not follow the keys, and the list is in creation order
// (PowerDNS 5.1 with gsqlite3 lists keys in no particular order).
func (f *fakePDNS) serveCryptoKeys(w http.ResponseWriter, r *http.Request, zone *fakeZone, segments []string) bool {
	if len(segments) == 0 || segments[0] == "" {
		switch r.Method {
		case http.MethodGet:
			out := make([]map[string]any, 0, len(zone.cryptoKeys))
			for _, k := range zone.cryptoKeys {
				out = append(out, zone.cryptoKeyView(k, false))
			}
			writeJSON(w, http.StatusOK, out)
			return false
		case http.MethodPost:
			return f.createCryptoKey(w, r, zone)
		}
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return false
	}

	id, err := strconv.Atoi(segments[0])
	if err != nil {
		// Like PowerDNS 5.1, which fails to parse the id with a non-API
		// exception.
		writeError(w, http.StatusInternalServerError, "stoll")
		return false
	}
	i := slices.IndexFunc(zone.cryptoKeys, func(k *fakeCryptoKey) bool { return k.id == id })
	if i < 0 || len(segments) > 1 {
		writeError(w, http.StatusNotFound, "Not Found")
		return false
	}
	key := zone.cryptoKeys[i]

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, zone.cryptoKeyView(key, true))
		return false
	case http.MethodPut:
		var in map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return false
		}
		var active bool
		if raw, ok := in["active"]; !ok || json.Unmarshal(raw, &active) != nil {
			writeError(w, http.StatusUnprocessableEntity, "Key 'active' not present or not a Bool")
			return false
		}
		key.active = active
		key.published = fakeBool(in, "published", true)
		w.WriteHeader(http.StatusNoContent)
		return true
	case http.MethodDelete:
		zone.cryptoKeys = slices.Delete(zone.cryptoKeys, i, i+1)
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	return false
}

// fakeBool reads a bool like PowerDNS's boolFromJson with a default: a
// missing value, or one that is not a JSON bool, yields def.
func fakeBool(in map[string]json.RawMessage, field string, def bool) bool {
	var v bool
	if raw, ok := in[field]; ok && json.Unmarshal(raw, &v) == nil {
		return v
	}
	return def
}

var (
	fakeISCAlgorithm  = regexp.MustCompile(`(?im)^algorithm:\s*(\d+)`)
	fakeISCPrivateKey = regexp.MustCompile(`(?im)^privatekey:\s*(\S+)`)
)

func (f *fakePDNS) createCryptoKey(w http.ResponseWriter, r *http.Request, zone *fakeZone) bool {
	var in map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}

	var keyType string
	_ = json.Unmarshal(in["keytype"], &keyType)
	flags := 257
	switch keyType {
	case "ksk", "csk":
	case "zsk":
		flags = 256
	default:
		writeError(w, http.StatusUnprocessableEntity, "Invalid keytype "+keyType)
		return false
	}
	key := &fakeCryptoKey{flags: flags, active: fakeBool(in, "active", false), published: fakeBool(in, "published", true)}

	var privateKey string
	if raw, ok := in["privatekey"]; ok && string(raw) != "null" {
		_ = json.Unmarshal(raw, &privateKey)
	} else if raw, ok := in["content"]; ok && string(raw) != "null" {
		_ = json.Unmarshal(raw, &privateKey)
	}

	var msg string
	if privateKey != "" {
		msg = fakeImportCryptoKey(key, in, privateKey)
	} else {
		msg = fakeGenerateCryptoKey(key, in, keyType)
		f.cryptoKeySerial++
		key.material = fmt.Sprintf("generated-%d", f.cryptoKeySerial)
	}
	if msg != "" {
		writeError(w, http.StatusUnprocessableEntity, msg)
		return false
	}

	key.id = f.nextCryptoKeyID()
	zone.cryptoKeys = append(zone.cryptoKeys, key)
	writeJSON(w, http.StatusCreated, zone.cryptoKeyView(key, true))
	return true
}

// fakeImportCryptoKey sets up key from an ISC private key, or returns the
// error message of PowerDNS.
func fakeImportCryptoKey(key *fakeCryptoKey, in map[string]json.RawMessage, privateKey string) string {
	if !fakeNull(in, "algorithm") || !fakeNull(in, "bits") {
		return "Either you submit just the 'privatekey' field or you leave 'privatekey' empty and submit the other fields."
	}
	m := fakeISCAlgorithm.FindStringSubmatch(privateKey)
	algorithm := 0
	if m != nil {
		algorithm, _ = strconv.Atoi(m[1])
	}
	if _, ok := fakeAlgorithmNames[algorithm]; !ok || !strings.Contains(privateKey, "Private-key-format:") {
		return "Key could not be parsed. Make sure your key format is correct."
	}
	if algorithm == 7 {
		// Like PowerDNS, which stores an imported algorithm 7 key as 5.
		algorithm = 5
	}
	key.algorithm = algorithm
	key.bits = fakeAlgorithmBits[algorithm]
	if fakeIsRSA(algorithm) {
		key.bits = 2048
	}
	// The same key material imports as the same DNSKEY, whatever the
	// formatting of the text, and a key exported from the fake (see
	// cryptoKeyView) imports with its DNSKEY.
	key.material = strings.Join(strings.Fields(fakeISCAlgorithm.ReplaceAllString(privateKey, "")), " ")
	if m := fakeISCPrivateKey.FindStringSubmatch(privateKey); m != nil {
		if material, err := base64.StdEncoding.DecodeString(m[1]); err == nil {
			key.material = string(material)
		}
	}
	return ""
}

// fakeGenerateCryptoKey sets the algorithm and size of a key to generate, or
// returns the error message of PowerDNS.
func fakeGenerateCryptoKey(key *fakeCryptoKey, in map[string]json.RawMessage, keyType string) string {
	algorithm, msg := fakeKeyAlgorithm(in, keyType)
	if msg != "" {
		return msg
	}
	bits := 0
	if raw, ok := in["bits"]; ok && string(raw) != "null" {
		if json.Unmarshal(raw, &bits) != nil || bits < 0 {
			return "'bits' must be a positive integer value"
		}
	}
	switch fixed := fakeAlgorithmBits[algorithm]; {
	case fakeIsRSA(algorithm) && bits == 0:
		return "Creating an algorithm " + strconv.Itoa(algorithm) + " (" + fakeAlgorithmNames[algorithm] + ") key requires the size (in bits) to be passed."
	case !fakeIsRSA(algorithm) && bits == 0:
		bits = fixed
	case !fakeIsRSA(algorithm) && bits != fixed:
		return "The algorithm does not support the given bit size."
	}
	key.algorithm = algorithm
	key.bits = bits
	return ""
}

// fakeNull reports whether field is absent or null.
func fakeNull(in map[string]json.RawMessage, field string) bool {
	raw, ok := in[field]
	return !ok || string(raw) == "null"
}

// fakeKeyAlgorithm returns the algorithm of a key to generate, or the error
// message of PowerDNS. Without an algorithm PowerDNS uses
// default-ksk-algorithm (ecdsa256) for a KSK or CSK and default-zsk-algorithm,
// empty by default, for a ZSK, which then fails.
func fakeKeyAlgorithm(in map[string]json.RawMessage, keyType string) (int, string) {
	raw, ok := in["algorithm"]
	if !ok || string(raw) == "null" {
		if keyType == "zsk" {
			return 0, "Creating an algorithm -1 (Unallocated/Reserved) key requires the size (in bits) to be passed."
		}
		return 13, ""
	}
	var number int
	if json.Unmarshal(raw, &number) == nil {
		if _, ok := fakeAlgorithmNames[number]; !ok {
			return 0, "Unknown algorithm: " + string(raw)
		}
		return number, ""
	}
	var name string
	_ = json.Unmarshal(raw, &name)
	number, ok = fakeAlgorithms[strings.ToLower(name)]
	if !ok {
		return 0, "Unknown algorithm: " + name
	}
	return number, ""
}

// cryptoKeyType computes the keytype PowerDNS reports (DNSSECKeeper::getKeys):
// an algorithm with at least one active flags-257 and one active flags-256
// key reports its keys as ksk and zsk; otherwise all its keys are csk.
func (z *fakeZone) cryptoKeyType(key *fakeCryptoKey) string {
	var ksk, zsk bool
	for _, k := range z.cryptoKeys {
		if k.algorithm == key.algorithm && k.active {
			ksk = ksk || k.flags == 257
			zsk = zsk || k.flags == 256
		}
	}
	switch {
	case !ksk || !zsk:
		return "csk"
	case key.flags == 257:
		return "ksk"
	default:
		return "zsk"
	}
}

// cryptoKeyView renders a key as the API returns it: ds only for a ksk or
// csk, cds only if PUBLISH-CDS selects some of its digests, privatekey only
// for a single key.
func (z *fakeZone) cryptoKeyView(key *fakeCryptoKey, withPrivateKey bool) map[string]any {
	pub := sha256.Sum256([]byte(key.material))
	dnskey := fmt.Sprintf("%d 3 %d %s", key.flags, key.algorithm, base64.StdEncoding.EncodeToString(pub[:]))
	keyType := z.cryptoKeyType(key)
	out := map[string]any{
		"type":      "Cryptokey",
		"id":        key.id,
		"active":    key.active,
		"published": key.published,
		"keytype":   keyType,
		"flags":     key.flags,
		"dnskey":    dnskey,
		"algorithm": fakeAlgorithmNames[key.algorithm],
		"bits":      key.bits,
	}
	if keyType != "zsk" {
		tag := int(pub[0])<<8 | int(pub[1])
		sum256 := sha256.Sum256([]byte(dnskey))
		sum384 := sha512.Sum384([]byte(dnskey))
		ds := []string{
			fmt.Sprintf("%d %d 2 %s", tag, key.algorithm, hex.EncodeToString(sum256[:])),
			fmt.Sprintf("%d %d 4 %s", tag, key.algorithm, hex.EncodeToString(sum384[:])),
		}
		out["ds"] = ds
		var digests []string
		for _, v := range z.metadata["PUBLISH-CDS"] {
			digests = append(digests, strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })...)
		}
		var cds []string
		for _, d := range ds {
			if slices.Contains(digests, strings.Fields(d)[2]) {
				cds = append(cds, d)
			}
		}
		if len(cds) > 0 {
			out["cds"] = cds
		}
	}
	if withPrivateKey {
		out["privatekey"] = fmt.Sprintf("Private-key-format: v1.2\nAlgorithm: %d (%s)\nPrivateKey: %s\n",
			key.algorithm, fakeAlgorithmNames[key.algorithm], base64.StdEncoding.EncodeToString([]byte(key.material)))
	}
	return out
}

// serveRectify handles PUT /zones/{zone}/rectify: 422 for a pre-signed zone,
// else 200 {"result":"Rectified"}.
func (f *fakePDNS) serveRectify(w http.ResponseWriter, r *http.Request, zone *fakeZone) bool {
	if r.Method != http.MethodPut {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return false
	}
	if slices.Equal(zone.metadata["PRESIGNED"], []string{"1"}) {
		writeError(w, http.StatusUnprocessableEntity, "Zone '"+zone.name+"' is pre-signed, not rectifying.")
		return false
	}
	zone.rectified++
	writeJSON(w, http.StatusOK, map[string]string{"result": "Rectified"})
	return false
}

// The tests below check the fake's cryptokey semantics through the client,
// so that resource tests against the fake can rely on them.

// keyShape summarizes the attributes of a key that the fake computes.
func keyShape(k pdns_client.CryptoKey) string {
	return fmt.Sprintf("%s flags=%d active=%t published=%t %s/%d ds=%d", k.KeyType, k.Flags, k.Active, k.Published, k.Algorithm, k.Bits, len(k.DS))
}

func mustCreateCryptoKey(t *testing.T, client *pdns_client.PDNSClient, zone string, req pdns_client.CryptoKeyCreate) pdns_client.CryptoKey {
	t.Helper()
	key, err := client.CreateCryptoKey(context.Background(), zone, req)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestFakeCryptoKeys(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	client := pdns_client.NewPDNSClient(fake.client, fake.srv.URL, "localhost", fakeAPIKey)
	ctx := context.Background()

	// A lone KSK is reported as csk, with its DS.
	ksk := mustCreateCryptoKey(t, client, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "ksk", Active: true, Published: true, Algorithm: "ecdsa256"})
	if got, want := keyShape(ksk), "csk flags=257 active=true published=true ECDSAP256SHA256/256 ds=2"; got != want || !strings.HasPrefix(ksk.DNSKey, "257 3 13 ") {
		t.Errorf("ksk = %s (%s), want %s", got, ksk.DNSKey, want)
	}

	// An inactive ZSK does not split the algorithm.
	zsk := mustCreateCryptoKey(t, client, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "zsk", Published: true, Algorithm: "ECDSAP256SHA256"})
	if got, want := keyShape(zsk), "csk flags=256 active=false published=true ECDSAP256SHA256/256 ds=2"; got != want || zsk.ID == ksk.ID {
		t.Errorf("zsk = %s (id %d), want %s", got, zsk.ID, want)
	}

	// An active one does: the keys are reported as ksk and zsk, the ZSK
	// without DS.
	if err := client.UpdateCryptoKey(ctx, "example.com.", zsk.ID, true, false); err != nil {
		t.Fatal(err)
	}
	keys, err := client.ListCryptoKeys(ctx, "example.com.")
	if err != nil {
		t.Fatal(err)
	}
	var shapes []string
	for _, k := range keys {
		shapes = append(shapes, keyShape(k))
	}
	want := []string{
		"ksk flags=257 active=true published=true ECDSAP256SHA256/256 ds=2",
		"zsk flags=256 active=true published=false ECDSAP256SHA256/256 ds=0",
	}
	if !slices.Equal(shapes, want) {
		t.Errorf("keys = %q, want %q", shapes, want)
	}

	got, err := client.GetCryptoKey(ctx, "example.com.", ksk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.DNSKey != ksk.DNSKey || got.KeyType != "ksk" {
		t.Errorf("get = %+v", got)
	}
}

func TestFakeCryptoKeyNotFound(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("example.com.")
	client := pdns_client.NewPDNSClient(fake.client, fake.srv.URL, "localhost", fakeAPIKey)
	ctx := context.Background()

	ksk, err := client.CreateCryptoKey(ctx, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "csk", Algorithm: "ecdsa256"})
	if err != nil {
		t.Fatal(err)
	}
	zsk, err := client.CreateCryptoKey(ctx, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "zsk", Algorithm: "ecdsa256"})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteCryptoKey(ctx, "example.com.", zsk.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := client.GetCryptoKey(ctx, "example.com.", zsk.ID); !isCryptoKeyNotFound(err) {
		t.Errorf("get deleted key: %v", err)
	}
	if err := client.DeleteCryptoKey(ctx, "example.com.", zsk.ID); !isCryptoKeyNotFound(err) {
		t.Errorf("delete deleted key: %v", err)
	}
	if err := client.UpdateCryptoKey(ctx, "example.com.", zsk.ID, true, true); !isCryptoKeyNotFound(err) {
		t.Errorf("update deleted key: %v", err)
	}
	if _, err := client.ListCryptoKeys(ctx, "gone.com."); !isZoneNotFound(err) {
		t.Errorf("list of a missing zone: %v", err)
	}
	if _, err := client.GetCryptoKey(ctx, "gone.com.", ksk.ID); !isZoneNotFound(err) {
		t.Errorf("get in a missing zone: %v", err)
	}

	// Ids are unique across zones and scoped to their zone.
	fake.addZone("other.com.")
	if _, err := client.GetCryptoKey(ctx, "other.com.", ksk.ID); !isCryptoKeyNotFound(err) {
		t.Errorf("get of another zone's key: %v", err)
	}
	other, err := client.CreateCryptoKey(ctx, "other.com.", pdns_client.CryptoKeyCreate{KeyType: "csk", Algorithm: "ed25519"})
	if err != nil {
		t.Fatal(err)
	}
	// Without reuse, the deleted ZSK's id is not given out again. The client
	// always sends published, so the server default does not apply.
	if other.ID <= zsk.ID || other.Active || other.Published || other.Algorithm != "ED25519" {
		t.Errorf("other = %+v", other)
	}
}

func isCryptoKeyNotFound(err error) bool {
	_, ok := errors.AsType[*pdns_client.PDNSCryptoKeyNotFoundError](err)
	return ok
}

func isZoneNotFound(err error) bool {
	_, ok := errors.AsType[*pdns_client.PDNSZoneNotFoundError](err)
	return ok
}

// Like on PowerDNS, a key exported from one zone imports into another with
// the same DNSKEY, and a non-bool active is ignored.
func TestFakeCryptoKeyExportImport(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.addZone("a.com.")
	fake.addZone("b.com.")
	_, created := rawFakeRequest(t, fake, http.MethodPost, "zones/a.com./cryptokeys", `{"keytype":"ksk","algorithm":"ecdsa256"}`)
	privateKey, _ := json.Marshal(created["privatekey"])
	status, imported := rawFakeRequest(t, fake, http.MethodPost, "zones/b.com./cryptokeys", `{"keytype":"ksk","active":"true","privatekey":`+string(privateKey)+`}`)
	if status != http.StatusCreated || imported["dnskey"] != created["dnskey"] || imported["active"] != false {
		t.Errorf("status %d, imported %v, created %v", status, imported, created)
	}
}

func TestFakeCryptoKeyIDReuse(t *testing.T) {
	t.Parallel()
	fake := newFakePDNS(t)
	fake.reuseCryptoKeyIDs = true
	fake.addZone("example.com.")
	client := pdns_client.NewPDNSClient(fake.client, fake.srv.URL, "localhost", fakeAPIKey)
	ctx := context.Background()

	first, err := client.CreateCryptoKey(ctx, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "csk", Algorithm: "ecdsa256"})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteCryptoKey(ctx, "example.com.", first.ID); err != nil {
		t.Fatal(err)
	}
	second, err := client.CreateCryptoKey(ctx, "example.com.", pdns_client.CryptoKeyCreate{KeyType: "csk", Algorithm: "ecdsa256"})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID || second.DNSKey == first.DNSKey {
		t.Errorf("first = %+v, second = %+v: want the same id with another key", first, second)
	}
}

// rawFakeRequest sends body to the fake and returns the status and the
// decoded response.
func rawFakeRequest(t *testing.T, fake *fakePDNS, method, path, body string) (int, map[string]any) {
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
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestFakeCryptoKeyRequests(t *testing.T) {
	t.Parallel()
	const privateKey = `"Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: a2V5\n"`

	tests := []struct {
		name, body string
		status     int
		check      func(map[string]any) bool
	}{
		{"generated key includes privatekey", `{"keytype":"csk","algorithm":"ecdsa256"}`, http.StatusCreated, func(m map[string]any) bool {
			return m["privatekey"] != nil && m["active"] == false && m["published"] == true && m["flags"] == 257.0
		}},
		{"numeric algorithm", `{"keytype":"zsk","algorithm":15}`, http.StatusCreated, func(m map[string]any) bool { return m["algorithm"] == "ED25519" && m["flags"] == 256.0 }},
		{"non-bool flags are ignored", `{"keytype":"csk","algorithm":"ecdsa256","active":"true","published":"false"}`, http.StatusCreated, func(m map[string]any) bool {
			return m["active"] == false && m["published"] == true
		}},
		{"import", `{"keytype":"ksk","active":true,"privatekey":` + privateKey + `}`, http.StatusCreated, func(m map[string]any) bool {
			return m["algorithm"] == "ECDSAP256SHA256" && m["active"] == true && m["privatekey"] != nil
		}},
		{"import with algorithm", `{"keytype":"ksk","algorithm":"ecdsa256","privatekey":` + privateKey + `}`, http.StatusUnprocessableEntity, nil},
		{"unparsable import", `{"keytype":"ksk","privatekey":"garbage"}`, http.StatusUnprocessableEntity, nil},
		{"zsk without algorithm", `{"keytype":"zsk"}`, http.StatusUnprocessableEntity, nil},
		{"ksk without algorithm uses ecdsa256", `{"keytype":"ksk"}`, http.StatusCreated, func(m map[string]any) bool { return m["algorithm"] == "ECDSAP256SHA256" }},
		{"invalid keytype", `{"keytype":"KSK","algorithm":"ecdsa256"}`, http.StatusUnprocessableEntity, nil},
		{"unknown algorithm", `{"keytype":"csk","algorithm":"13"}`, http.StatusUnprocessableEntity, nil},
		{"rsa without bits", `{"keytype":"csk","algorithm":"rsasha256"}`, http.StatusUnprocessableEntity, nil},
		{"rsa with bits", `{"keytype":"csk","algorithm":"rsasha256","bits":2048}`, http.StatusCreated, func(m map[string]any) bool { return m["bits"] == 2048.0 }},
		{"wrong ecdsa size", `{"keytype":"csk","algorithm":"ecdsa256","bits":384}`, http.StatusUnprocessableEntity, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fake := newFakePDNS(t)
			fake.addZone("example.com.")
			status, out := rawFakeRequest(t, fake, http.MethodPost, "zones/example.com./cryptokeys", tt.body)
			if status != tt.status || (tt.check != nil && !tt.check(out)) {
				t.Errorf("status %d, body %v", status, out)
			}
		})
	}
}

func TestFakeCryptoKeyBehavior(t *testing.T) {
	t.Parallel()

	t.Run("list omits privatekey", func(t *testing.T) {
		t.Parallel()
		fake := newFakePDNS(t)
		fake.addZone("example.com.")
		_, created := rawFakeRequest(t, fake, http.MethodPost, "zones/example.com./cryptokeys", `{"keytype":"csk","algorithm":"ecdsa256"}`)
		if created["privatekey"] == nil {
			t.Fatalf("created = %v", created)
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, fake.srv.URL+"/api/v1/servers/localhost/zones/example.com./cryptokeys", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-API-Key", fakeAPIKey)
		resp, err := fake.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var list []map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 || list[0]["dnskey"] != created["dnskey"] || list[0]["privatekey"] != nil {
			t.Errorf("list = %v", list)
		}
	})

	t.Run("put requires active and defaults published", func(t *testing.T) {
		t.Parallel()
		fake := newFakePDNS(t)
		fake.addZone("example.com.")
		_, created := rawFakeRequest(t, fake, http.MethodPost, "zones/example.com./cryptokeys", `{"keytype":"csk","algorithm":"ecdsa256","published":false}`)
		path := fmt.Sprintf("zones/example.com./cryptokeys/%v", created["id"])
		if status, _ := rawFakeRequest(t, fake, http.MethodPut, path, `{"published":true}`); status != http.StatusUnprocessableEntity {
			t.Errorf("PUT without active: %d", status)
		}
		if status, _ := rawFakeRequest(t, fake, http.MethodPut, path, `{"active":true}`); status != http.StatusNoContent {
			t.Errorf("PUT: %d", status)
		}
		zone, _ := fake.zone("example.com.")
		if k := zone.cryptoKeys[0]; !k.active || !k.published {
			t.Errorf("key = %+v", k)
		}
	})

	t.Run("cds follows PUBLISH-CDS", func(t *testing.T) {
		t.Parallel()
		fake := newFakePDNS(t)
		fake.addZone("example.com.")
		fake.mutate(func(f *fakePDNS) { f.zones["example.com"].metadata["PUBLISH-CDS"] = []string{"2"} })
		_, out := rawFakeRequest(t, fake, http.MethodPost, "zones/example.com./cryptokeys", `{"keytype":"csk","algorithm":"ecdsa256"}`)
		cds, _ := out["cds"].([]any)
		if len(cds) != 1 || !strings.Contains(cds[0].(string), " 13 2 ") {
			t.Errorf("cds = %v", out["cds"])
		}
	})

	t.Run("rectify", func(t *testing.T) {
		t.Parallel()
		fake := newFakePDNS(t)
		fake.addZone("example.com.")
		client := pdns_client.NewPDNSClient(fake.client, fake.srv.URL, "localhost", fakeAPIKey)
		if err := client.RectifyZone(context.Background(), "example.com."); err != nil {
			t.Fatal(err)
		}
		if zone, _ := fake.zone("example.com."); zone.rectified != 1 {
			t.Errorf("rectified = %d", zone.rectified)
		}
		fake.mutate(func(f *fakePDNS) { f.zones["example.com"].metadata["PRESIGNED"] = []string{"1"} })
		if _, ok := errors.AsType[*pdns_client.PDNSZonePresignedError](client.RectifyZone(context.Background(), "example.com.")); !ok {
			t.Error("expected PDNSZonePresignedError")
		}
		if !isZoneNotFound(client.RectifyZone(context.Background(), "gone.com.")) {
			t.Error("expected PDNSZoneNotFoundError")
		}
	})
}
