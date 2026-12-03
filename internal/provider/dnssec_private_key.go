package provider

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

// This file checks the ISC ("Private-key-format: v1.2") private keys of
// privatekey_wo before they are sent to PowerDNS, and derives their public
// key, to verify the DNSKEY PowerDNS stores for them.
//
// PowerDNS does not check an imported key: it stores a key whose PrivateKey
// is not base64 or is zero with an empty public key ("256 3 13 "), reduces an
// ECDSA scalar that is too large, keeps RSA CRT parameters that do not belong
// to the key (and then signs wrongly), and answers HTTP 500 for a missing
// field. Hence the checks here, and the comparison of the stored DNSKEY with
// the public key derived here after the import.
//
// The key text is secret. Nothing here may put any part of it into an error:
// errors name only the line number and field names from iscFields, never
// values or unknown names, which could be key material pasted in the wrong
// place. Decoded secret values are cleared after use; this is best effort, as
// the key text itself is an immutable string and math/big copies values.

// maxISCPrivateKeyLength bounds privatekey_wo. An RSA-4096 key, the largest
// PowerDNS supports, is about 3.3 KB.
const maxISCPrivateKeyLength = 64 << 10

// iscFields are the fields of an ISC private key PowerDNS reads
// (DNSCryptoKeyEngine::makeFromISCString), by their lower case name.
var iscFields = map[string]string{
	"private-key-format": "Private-key-format",
	"algorithm":          "Algorithm",
	"modulus":            "Modulus",
	"publicexponent":     "PublicExponent",
	"privateexponent":    "PrivateExponent",
	"prime1":             "Prime1",
	"prime2":             "Prime2",
	"exponent1":          "Exponent1",
	"exponent2":          "Exponent2",
	"coefficient":        "Coefficient",
	"privatekey":         "PrivateKey",
	"flags":              "Flags",
	"engine":             "Engine",
	"slot":               "Slot",
	"pin":                "PIN",
	"label":              "Label",
	"publabel":           "PubLabel",
}

var (
	rsaISCFields   = []string{"modulus", "publicexponent", "privateexponent", "prime1", "prime2", "exponent1", "exponent2", "coefficient"}
	otherISCFields = []string{"privatekey"}
	pkcs11Fields   = []string{"engine", "slot", "pin", "label", "publabel"}
)

// iscAlgorithms are the DNSSEC algorithms PowerDNS imports (its OpenSSL
// signers): RSA, ECDSA and EdDSA.
var iscAlgorithms = map[int]string{
	5: "RSASHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512",
	13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448",
}

// iscAlgorithmNumbers returns the numbers of iscAlgorithms for messages.
func iscAlgorithmNumbers() string {
	return "5, 7, 8, 10 (RSA), 13, 14 (ECDSA), 15 and 16 (EdDSA)"
}

var (
	iscFormatVersion = regexp.MustCompile(`^v1\.[23]$`)
	// iscAlgorithmValue is "13" or "13 (ECDSAP256SHA256)".
	iscAlgorithmValue = regexp.MustCompile(`^(\d{1,3})(?:\s+\([A-Za-z0-9-]*\))?$`)
)

// iscKey is what the provider keeps of a private key: no secret.
type iscKey struct {
	algorithm int
	// publicKey is the public key field of the DNSKEY record, nil for Ed448,
	// which the Go standard library cannot derive.
	publicKey []byte
	// publicKeyLength is the length of the public key field.
	publicKeyLength int
}

// parseISCPrivateKey checks an ISC private key and derives its public key.
// Its errors never contain any part of text.
func parseISCPrivateKey(text string) (iscKey, error) {
	fields, err := readISCFields(text)
	if err != nil {
		return iscKey{}, err
	}
	algorithm, err := iscAlgorithm(fields)
	if err != nil {
		return iscKey{}, err
	}
	decoded, err := decodeISCFields(fields, algorithm)
	defer func() {
		for _, v := range decoded {
			clear(v)
		}
	}()
	if err != nil {
		return iscKey{}, err
	}

	key := iscKey{algorithm: algorithm}
	switch algorithm {
	case 5, 7, 8, 10:
		key.publicKey, err = rsaPublicKey(decoded)
	case 13:
		key.publicKey, err = ecdsaPublicKey(ecdh.P256(), 32, decoded["privatekey"])
	case 14:
		key.publicKey, err = ecdsaPublicKey(ecdh.P384(), 48, decoded["privatekey"])
	case 15:
		if len(decoded["privatekey"]) != ed25519.SeedSize {
			return iscKey{}, fmt.Errorf("the field PrivateKey of an Ed25519 key must be %d bytes long", ed25519.SeedSize)
		}
		key.publicKey = ed25519.NewKeyFromSeed(decoded["privatekey"]).Public().(ed25519.PublicKey)
	case 16:
		if len(decoded["privatekey"]) != 57 {
			return iscKey{}, errors.New("the field PrivateKey of an Ed448 key must be 57 bytes long")
		}
		key.publicKeyLength = 57
	}
	if err != nil {
		return iscKey{}, err
	}
	if key.publicKey != nil {
		key.publicKeyLength = len(key.publicKey)
	}
	return key, nil
}

// readISCFields returns the known fields of an ISC private key by their
// lower case name, after checking its layout.
func readISCFields(text string) (map[string]string, error) {
	if len(text) > maxISCPrivateKeyLength {
		return nil, fmt.Errorf("it is longer than %d bytes", maxISCPrivateKeyLength)
	}

	fields := map[string]string{}
	first := true
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("line %d is not a `Field: value` line", i+1)
		}
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		if first && (name != "private-key-format" || !iscFormatVersion.MatchString(value)) {
			return nil, errors.New("it does not start with `Private-key-format: v1.2` (or v1.3)")
		}
		first = false
		canonical, known := iscFields[name]
		if !known {
			// Unknown fields, e.g. the timing metadata of BIND (Created,
			// Publish, Activate), are ignored by PowerDNS.
			continue
		}
		if _, dup := fields[name]; dup {
			return nil, fmt.Errorf("line %d repeats the field %s", i+1, canonical)
		}
		fields[name] = value
	}
	if first {
		return nil, errors.New("it is empty")
	}
	for _, name := range pkcs11Fields {
		if _, ok := fields[name]; ok {
			return nil, errors.New("PKCS#11 keys (Engine, Slot, PIN, Label, PubLabel) cannot be imported through the API")
		}
	}
	return fields, nil
}

// iscAlgorithm returns the supported algorithm of the Algorithm field.
func iscAlgorithm(fields map[string]string) (int, error) {
	raw, ok := fields["algorithm"]
	if !ok {
		return 0, errors.New("the field Algorithm is missing")
	}
	m := iscAlgorithmValue.FindStringSubmatch(raw)
	if m == nil {
		return 0, errors.New("the field Algorithm is not a number")
	}
	algorithm, _ := strconv.Atoi(m[1])
	if _, ok := iscAlgorithms[algorithm]; !ok {
		return 0, fmt.Errorf("the algorithm %d is not supported; PowerDNS imports the algorithms %s", algorithm, iscAlgorithmNumbers())
	}
	return algorithm, nil
}

// decodeISCFields decodes the base64 fields of a key of the algorithm, all
// of which must be present and none of another algorithm. The caller clears
// the result, also on error.
func decodeISCFields(fields map[string]string, algorithm int) (map[string][]byte, error) {
	used, unused := otherISCFields, rsaISCFields
	if isRSAAlgorithmNumber(algorithm) {
		used, unused = unused, used
	}
	for _, name := range unused {
		if _, ok := fields[name]; ok {
			return nil, fmt.Errorf("the field %s does not belong to a key of algorithm %d", iscFields[name], algorithm)
		}
	}
	decoded := make(map[string][]byte, len(used))
	for _, name := range used {
		value, ok := fields[name]
		if !ok {
			return decoded, fmt.Errorf("the field %s is missing", iscFields[name])
		}
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return decoded, fmt.Errorf("the field %s is not valid base64", iscFields[name])
		}
		if len(raw) == 0 {
			return decoded, fmt.Errorf("the field %s is empty", iscFields[name])
		}
		decoded[name] = raw
	}
	return decoded, nil
}

func isRSAAlgorithmNumber(algorithm int) bool {
	return algorithm <= 10
}

// ecdsaPublicKey returns the DNSKEY public key (RFC 6605: X and Y) of an
// ECDSA private scalar. A scalar shorter than the curve size is padded, as
// older PowerDNS versions export it without leading zeros.
func ecdsaPublicKey(curve ecdh.Curve, size int, scalar []byte) ([]byte, error) {
	if len(scalar) > size {
		return nil, fmt.Errorf("the field PrivateKey of this ECDSA key must be at most %d bytes long", size)
	}
	padded := make([]byte, size)
	defer clear(padded)
	copy(padded[size-len(scalar):], scalar)
	private, err := curve.NewPrivateKey(padded)
	if err != nil {
		// Zero, or not below the order of the curve.
		return nil, errors.New("the field PrivateKey is not a valid private key for the curve")
	}
	// Uncompressed point: 0x04 || X || Y.
	return private.PublicKey().Bytes()[1:], nil
}

// rsaPublicKey checks an RSA key, including the CRT parameters that
// PowerDNS signs with, and returns its DNSKEY public key (RFC 3110).
func rsaPublicKey(fields map[string][]byte) ([]byte, error) {
	n := new(big.Int).SetBytes(fields["modulus"])
	e := new(big.Int).SetBytes(fields["publicexponent"])
	if bits := n.BitLen(); bits < 1024 || bits > 4096 {
		return nil, fmt.Errorf("the modulus of an RSA key must be 1024 to 4096 bits long, not %d", bits)
	}
	if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
		return nil, errors.New("the field PublicExponent is out of range")
	}
	key := &rsa.PrivateKey{
		N:      n,
		E:      int(e.Int64()),
		D:      new(big.Int).SetBytes(fields["privateexponent"]),
		Primes: []*big.Int{new(big.Int).SetBytes(fields["prime1"]), new(big.Int).SetBytes(fields["prime2"])},
	}
	defer func() {
		key.D.SetInt64(0)
		key.Primes[0].SetInt64(0)
		key.Primes[1].SetInt64(0)
	}()
	if err := key.Validate(); err != nil {
		return nil, errors.New("the fields Modulus, PublicExponent, PrivateExponent, Prime1 and Prime2 do not form a valid RSA key")
	}
	key.Precompute()
	if key.Precomputed.Dp == nil ||
		key.Precomputed.Dp.Cmp(new(big.Int).SetBytes(fields["exponent1"])) != 0 ||
		key.Precomputed.Dq.Cmp(new(big.Int).SetBytes(fields["exponent2"])) != 0 ||
		key.Precomputed.Qinv.Cmp(new(big.Int).SetBytes(fields["coefficient"])) != 0 {
		return nil, errors.New("the fields Exponent1, Exponent2 and Coefficient do not belong to the key")
	}

	exponent := e.Bytes()
	var out []byte
	if len(exponent) < 256 {
		out = append(out, byte(len(exponent)))
	} else {
		out = append(out, 0, byte(len(exponent)>>8), byte(len(exponent)))
	}
	out = append(out, exponent...)
	return append(out, n.Bytes()...), nil
}

// checkDNSKey reports whether dnskey, the DNSKEY content PowerDNS returned
// for the imported key, is the key with the given flags. PowerDNS returns an
// imported algorithm 7 key with algorithm 7 or 5, as it stores it as 5.
func (k iscKey) checkDNSKey(flags int, dnskey string) error {
	parts := strings.Fields(dnskey)
	if len(parts) != 4 {
		return errors.New("it has no public key")
	}
	if parts[0] != strconv.Itoa(flags) || parts[1] != "3" {
		return errors.New("its flags differ")
	}
	if parts[2] != strconv.Itoa(k.algorithm) && (k.algorithm != 7 || parts[2] != "5") {
		return errors.New("its algorithm differs")
	}
	public, err := base64.StdEncoding.DecodeString(parts[3])
	switch {
	case err != nil:
		return errors.New("its public key is not valid base64")
	case k.publicKey == nil && len(public) != k.publicKeyLength:
		return errors.New("its public key has the wrong length")
	case k.publicKey != nil && !bytes.Equal(public, k.publicKey):
		return errors.New("its public key differs")
	}
	return nil
}

// canVerify reports whether the public key was derived, so checkDNSKey
// compares the whole key rather than its length.
func (k iscKey) canVerify() bool {
	return k.publicKey != nil
}
