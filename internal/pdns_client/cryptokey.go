package pdns_client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// CryptoKey is a DNSSEC key of a zone as returned by the PowerDNS API
// (/zones/{zone}/cryptokeys).
//
// It deliberately has no field for the private key: PowerDNS returns
// "privatekey" in the responses of POST and of GET /cryptokeys/{id}, also for
// keys it generated, and decoding into this type drops it, so it can never
// end up in Terraform state, logs or errors.
type CryptoKey struct {
	ID int `json:"id"`
	// KeyType is "ksk", "zsk" or "csk" as computed by PowerDNS from all
	// active keys of the zone: a key is only reported as ksk or zsk while its
	// algorithm has both an active flags-257 and an active flags-256 key,
	// otherwise as csk. It can change when other keys change; Flags is the
	// stored, stable form.
	KeyType   string `json:"keytype"`
	Active    bool   `json:"active"`
	Published bool   `json:"published"`
	// Flags is 257 for a KSK or CSK and 256 for a ZSK.
	Flags int `json:"flags"`
	// DNSKey is the DNSKEY record content, e.g. "257 3 13 <base64>".
	DNSKey string `json:"dnskey"`
	// Algorithm is the upper case mnemonic, e.g. "ECDSAP256SHA256".
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits"`
	// DS is only returned while KeyType is ksk or csk.
	DS []string `json:"ds,omitempty"`
	// CDS is the part of DS whose digest types are in the zone's PUBLISH-CDS
	// metadata, only returned when not empty.
	CDS []string `json:"cds,omitempty"`
}

// CryptoKeyCreate is the body of a cryptokey POST. PowerDNS generates the key
// unless PrivateKey is set; then Algorithm and Bits must be empty, as
// PowerDNS rejects them together with a private key.
//
// The private key must never be logged or printed: Format, String, GoString,
// LogValue and MarshalJSON redact it, so it does not leak through fmt verbs,
// wrapped errors, slog or a JSON log field. The client sends the key through
// an unexported wire type. fmt cannot call these methods on a value in an
// unexported struct field and prints its fields as they are, so never keep a
// request in one.
type CryptoKeyCreate struct {
	// KeyType is "ksk", "zsk" or "csk" (csk is stored like ksk, flags 257).
	KeyType string
	// Active defaults to false and Published to true on the server; both are
	// always sent.
	Active    bool
	Published bool
	// Algorithm is a mnemonic such as "ecdsa256", "ed25519" or "rsasha256".
	// PowerDNS has no default ZSK algorithm, so it should always be set in
	// generate mode.
	Algorithm string
	// Bits is the key size; required for RSA, 0 means the algorithm's size.
	Bits int
	// PrivateKey is an ISC "Private-key-format: v1.2" key to import.
	PrivateKey string
}

const redacted = "REDACTED"

// cryptoKeyCreateWire is what CreateCryptoKey sends.
type cryptoKeyCreateWire struct {
	KeyType    string `json:"keytype"`
	Active     bool   `json:"active"`
	Published  bool   `json:"published"`
	Algorithm  string `json:"algorithm,omitempty"`
	Bits       int    `json:"bits,omitempty"`
	PrivateKey string `json:"privatekey,omitempty"`
}

func (c CryptoKeyCreate) wire() cryptoKeyCreateWire {
	return cryptoKeyCreateWire(c)
}

// redactedWire is the request with a set private key replaced.
func (c CryptoKeyCreate) redactedWire() cryptoKeyCreateWire {
	w := c.wire()
	if w.PrivateKey != "" {
		w.PrivateKey = redacted
	}
	return w
}

func (c CryptoKeyCreate) String() string {
	return fmt.Sprintf("%+v", c.redactedWire())
}

func (c CryptoKeyCreate) GoString() string {
	return fmt.Sprintf("%#v", c.redactedWire())
}

// Format implements fmt.Formatter. fmt only uses String and GoString for
// %v, %s, %q, %x and %X; every other verb, such as %d, would print the fields
// of the struct, the private key included.
func (c CryptoKeyCreate) Format(f fmt.State, verb rune) {
	switch {
	case verb == 'v' && f.Flag('#'):
		_, _ = io.WriteString(f, c.GoString())
	case verb == 'v' || verb == 's' || verb == 'q':
		_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), c.String())
	default:
		_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), c.redactedWire())
	}
}

// LogValue implements slog.LogValuer.
func (c CryptoKeyCreate) LogValue() slog.Value {
	w := c.redactedWire()
	return slog.GroupValue(
		slog.String("keytype", w.KeyType),
		slog.Bool("active", w.Active),
		slog.Bool("published", w.Published),
		slog.String("algorithm", w.Algorithm),
		slog.Int("bits", w.Bits),
		slog.String("privatekey", w.PrivateKey),
	)
}

// MarshalJSON returns the request with the private key redacted, for logs.
// It is not what is sent to PowerDNS.
func (c CryptoKeyCreate) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.redactedWire())
}

// cryptoKeyUpdate is the body of a cryptokey PUT. Both fields are always
// sent: PowerDNS requires active and defaults published to true when it is
// missing, which would publish an unpublished key.
type cryptoKeyUpdate struct {
	Active    bool `json:"active"`
	Published bool `json:"published"`
}

// maxCryptoKeyResponse bounds the size of a decoded cryptokey response.
const maxCryptoKeyResponse = 4 << 20

func cryptoKeysPath(zoneID string) string {
	return "zones/" + url.PathEscape(zoneID) + "/cryptokeys"
}

func cryptoKeyPath(zoneID string, keyID int) string {
	return cryptoKeysPath(zoneID) + "/" + url.PathEscape(strconv.Itoa(keyID))
}

// errCryptoKey404 marks a 404 of a single-key request, which PowerDNS
// answers for an unknown zone as well as for an unknown key; see
// cryptoKeyNotFound.
var errCryptoKey404 = errors.New("cryptokey 404")

// cryptoKeyNotFound tells the two causes of a 404 of a single-key request
// apart, which PowerDNS answers with the same empty "Not Found", by looking
// up the zone. It returns a PDNSZoneNotFoundError if the zone is gone and a
// PDNSCryptoKeyNotFoundError otherwise.
func (client *PDNSClient) cryptoKeyNotFound(ctx context.Context, zoneID string, keyID int) error {
	if _, err := client.GetZone(ctx, zoneID, false, ""); err != nil {
		return err
	}
	return &PDNSCryptoKeyNotFoundError{ZoneID: zoneID, KeyID: keyID}
}

// privateKeyField matches a JSON "privatekey" (or legacy "content") member,
// but not PowerDNS's 422 message that mentions the 'privatekey' field.
var privateKeyField = regexp.MustCompile(`"(privatekey|content)"\s*:`)

// doCryptoKeys runs a cryptokey request. An unexpected response that looks
// like it carries a private key (a single-key response with an unexpected
// status, e.g. from a proxy) has its body withheld from the error, which
// otherwise includes it.
func (client *PDNSClient) doCryptoKeys(ctx context.Context, method, apiPath string, notFound error, body io.Reader, wantStatus int) (*http.Response, error) {
	resp, err := client.do(ctx, method, apiPath, notFound, body, wantStatus)
	if se, ok := errors.AsType[*statusError](err); ok && (privateKeyField.MatchString(se.Body) || strings.Contains(se.Body, "Private-key-format")) {
		return nil, &statusError{StatusCode: se.StatusCode, Body: "(body withheld, it may contain a private key)"}
	}
	return resp, err
}

// doCryptoKey runs a request for a single key and maps a 404 to the zone or
// key not found error.
func (client *PDNSClient) doCryptoKey(ctx context.Context, method, zoneID string, keyID int, body io.Reader, wantStatus int) (*http.Response, error) {
	resp, err := client.doCryptoKeys(ctx, method, cryptoKeyPath(zoneID, keyID), errCryptoKey404, body, wantStatus)
	if errors.Is(err, errCryptoKey404) {
		return nil, client.cryptoKeyNotFound(ctx, zoneID, keyID)
	}
	return resp, err
}

func decodeCryptoKeyResponse(resp *http.Response, v any) error {
	defer func() { _ = resp.Body.Close() }()
	return json.NewDecoder(io.LimitReader(resp.Body, maxCryptoKeyResponse)).Decode(v)
}

// CreateCryptoKey adds a DNSSEC key to a zone. PowerDNS does not rectify the
// zone after key changes; call RectifyZone.
func (client *PDNSClient) CreateCryptoKey(ctx context.Context, zoneID string, key CryptoKeyCreate) (CryptoKey, error) {
	data, err := json.Marshal(key.wire())
	if err != nil {
		return CryptoKey{}, err
	}

	resp, err := client.doCryptoKeys(ctx, http.MethodPost, cryptoKeysPath(zoneID), &PDNSZoneNotFoundError{ZoneID: zoneID}, bytes.NewReader(data), http.StatusCreated)
	if err != nil {
		return CryptoKey{}, err
	}

	var out CryptoKey
	if err := decodeCryptoKeyResponse(resp, &out); err != nil {
		return CryptoKey{}, err
	}
	return out, nil
}

// GetCryptoKey returns one DNSSEC key of a zone. PowerDNS sends the private
// key with every answer to this request, so to read keys repeatedly, such as
// on refresh, prefer ListCryptoKeys, whose answer has none.
func (client *PDNSClient) GetCryptoKey(ctx context.Context, zoneID string, keyID int) (CryptoKey, error) {
	resp, err := client.doCryptoKey(ctx, http.MethodGet, zoneID, keyID, nil, http.StatusOK)
	if err != nil {
		return CryptoKey{}, err
	}

	var out CryptoKey
	if err := decodeCryptoKeyResponse(resp, &out); err != nil {
		return CryptoKey{}, err
	}
	return out, nil
}

// ListCryptoKeys returns all DNSSEC keys of a zone.
func (client *PDNSClient) ListCryptoKeys(ctx context.Context, zoneID string) ([]CryptoKey, error) {
	resp, err := client.doCryptoKeys(ctx, http.MethodGet, cryptoKeysPath(zoneID), &PDNSZoneNotFoundError{ZoneID: zoneID}, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}

	var out []CryptoKey
	if err := decodeCryptoKeyResponse(resp, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateCryptoKey sets whether a key signs the zone (active) and whether its
// DNSKEY is in the zone (published). PowerDNS applies the two one after the
// other, so a failure can leave the key half changed.
func (client *PDNSClient) UpdateCryptoKey(ctx context.Context, zoneID string, keyID int, active, published bool) error {
	data, err := json.Marshal(cryptoKeyUpdate{Active: active, Published: published})
	if err != nil {
		return err
	}

	resp, err := client.doCryptoKey(ctx, http.MethodPut, zoneID, keyID, bytes.NewReader(data), http.StatusNoContent)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// DeleteCryptoKey removes a key from a zone. PowerDNS does not stop the last
// active key from being deleted, which leaves the zone unsigned.
func (client *PDNSClient) DeleteCryptoKey(ctx context.Context, zoneID string, keyID int) error {
	resp, err := client.doCryptoKey(ctx, http.MethodDelete, zoneID, keyID, nil, http.StatusNoContent)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// RectifyZone rectifies a zone (PUT /zones/{zone}/rectify), which cryptokey
// changes do not do by themselves. A pre-signed zone, which PowerDNS refuses
// to rectify, yields a PDNSZonePresignedError.
func (client *PDNSClient) RectifyZone(ctx context.Context, zoneID string) error {
	resp, err := client.do(ctx, http.MethodPut, "zones/"+url.PathEscape(zoneID)+"/rectify", &PDNSZoneNotFoundError{ZoneID: zoneID}, nil, http.StatusOK)
	if err != nil {
		if se, ok := errors.AsType[*statusError](err); ok && se.StatusCode == http.StatusUnprocessableEntity && strings.Contains(se.Body, "is pre-signed") {
			return &PDNSZonePresignedError{ZoneID: zoneID}
		}
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxCryptoKeyResponse))
	_ = resp.Body.Close()
	return nil
}
