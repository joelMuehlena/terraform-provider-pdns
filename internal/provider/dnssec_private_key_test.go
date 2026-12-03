package provider

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
)

// testISCKey is a private key in the ISC format of dnssec-keygen and
// pdnsutil, generated with Go's crypto packages, with the public key field
// of its DNSKEY record computed here, independently of the provider. For
// Ed448, which Go does not implement, the private key is random bytes and
// publicKey is empty.
type testISCKey struct {
	algorithm int
	text      string
	publicKey string
	// values are the base64 values of the key's fields: what must never
	// appear in state, plan, logs or diagnostics.
	values []string
}

func (k testISCKey) dnskey(flags int) string {
	return fmt.Sprintf("%d 3 %d %s", flags, k.algorithm, k.publicKey)
}

// leaks returns the first of the key's values (or its whole text) that s
// contains.
func (k testISCKey) leaks(s string) (string, bool) {
	for _, v := range append([]string{k.text}, k.values...) {
		if strings.Contains(s, v) {
			return v, true
		}
	}
	return "", false
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// rsaKeys caches RSA keys, whose generation is slow, per size.
var rsaKeys sync.Map

// newTestISCKey returns a new key of the algorithm (5, 7, 8 and 10 RSA with
// 2048 bits, 13, 14, 15, 16).
func newTestISCKey(t testing.TB, algorithm int) testISCKey {
	t.Helper()
	key := testISCKey{algorithm: algorithm}
	header := fmt.Sprintf("Private-key-format: v1.2\nAlgorithm: %d (%s)\n", algorithm, iscAlgorithms[algorithm])
	field := func(name string, value []byte) string {
		v := b64(value)
		key.values = append(key.values, v)
		return name + ": " + v + "\n"
	}
	switch algorithm {
	case 13, 14:
		curve, size := elliptic.P256(), 32
		if algorithm == 14 {
			curve, size = elliptic.P384(), 48
		}
		private, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		public, err := private.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		scalar, err := private.Bytes()
		if err != nil || len(scalar) != size {
			t.Fatal(err, len(scalar))
		}
		key.text = header + field("PrivateKey", scalar)
		key.publicKey = b64(public[1:])
	case 15:
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key.text = header + field("PrivateKey", private.Seed())
		key.publicKey = b64(public)
	case 16:
		seed := make([]byte, 57)
		_, _ = rand.Read(seed)
		key.text = header + field("PrivateKey", seed)
	case 5, 7, 8, 10:
		v, _ := rsaKeys.LoadOrStore(algorithm, sync.OnceValue(func() *rsa.PrivateKey {
			private, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			private.Precompute()
			return private
		}))
		private := v.(func() *rsa.PrivateKey)()
		e := big.NewInt(int64(private.E)).Bytes()
		key.text = header +
			field("Modulus", private.N.Bytes()) +
			field("PublicExponent", e) +
			field("PrivateExponent", private.D.Bytes()) +
			field("Prime1", private.Primes[0].Bytes()) +
			field("Prime2", private.Primes[1].Bytes()) +
			field("Exponent1", private.Precomputed.Dp.Bytes()) +
			field("Exponent2", private.Precomputed.Dq.Bytes()) +
			field("Coefficient", private.Precomputed.Qinv.Bytes())
		key.publicKey = b64(append(append([]byte{byte(len(e))}, e...), private.N.Bytes()...))
	default:
		t.Fatalf("no test key for algorithm %d", algorithm)
	}
	return key
}

func TestParseISCPrivateKey(t *testing.T) {
	t.Parallel()
	for _, algorithm := range []int{5, 7, 8, 10, 13, 14, 15, 16} {
		t.Run(fmt.Sprint(algorithm), func(t *testing.T) {
			t.Parallel()
			k := newTestISCKey(t, algorithm)
			got, err := parseISCPrivateKey(k.text)
			if err != nil {
				t.Fatal(err)
			}
			if got.algorithm != algorithm {
				t.Errorf("algorithm = %d", got.algorithm)
			}
			if algorithm == 16 {
				if got.canVerify() || got.publicKeyLength != 57 {
					t.Errorf("ed448 = %+v", got)
				}
				return
			}
			if b64(got.publicKey) != k.publicKey || !got.canVerify() {
				t.Errorf("public key = %s, want %s", b64(got.publicKey), k.publicKey)
			}
		})
	}
}

// Variants that dnssec-keygen, pdnsutil or an editor produce.
func TestParseISCPrivateKeyVariants(t *testing.T) {
	t.Parallel()
	k := newTestISCKey(t, 13)

	// An ECDSA scalar with a leading zero byte, as older PowerDNS versions
	// export it without the zero.
	var short testISCKey
	for {
		short = newTestISCKey(t, 13)
		if s, _ := base64.StdEncoding.DecodeString(short.values[0]); s[0] == 0 {
			short.text = strings.Replace(short.text, short.values[0], b64(s[1:]), 1)
			break
		}
	}

	tests := map[string]struct {
		text string
		want string
	}{
		"bind v1.3 with timing metadata": {"Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: " + k.values[0] +
			"\nCreated: 20260101000000\nPublish: 20260101000000\nActivate: 20260101000000\n", k.publicKey},
		"crlf and blank lines": {"\r\n" + strings.ReplaceAll(k.text, "\n", "\r\n\r\n"), k.publicKey},
		"no algorithm name":    {strings.Replace(k.text, "13 (ECDSAP256SHA256)", "13", 1), k.publicKey},
		"case and spacing":     {"private-key-format:v1.2\nALGORITHM:   13\nprivatekey:\t" + k.values[0], k.publicKey},
		"short scalar":         {short.text, short.publicKey},
		"flags are ignored":    {k.text + "Flags: 256\n", k.publicKey},
	}
	for name, tt := range tests {
		got, err := parseISCPrivateKey(tt.text)
		if err != nil || b64(got.publicKey) != tt.want {
			t.Errorf("%s: %v, public key %s, want %s", name, err, b64(got.publicKey), tt.want)
		}
	}
}

func TestParseISCPrivateKeyInvalid(t *testing.T) {
	t.Parallel()
	ec := newTestISCKey(t, 13)
	ed := newTestISCKey(t, 15)
	rsaKey := newTestISCKey(t, 8)
	other := newTestISCKey(t, 10)
	ecScalar := ec.values[0]
	order := elliptic.P256().Params().N

	replace := func(k testISCKey, old, new string) string {
		if !strings.Contains(k.text, old) {
			t.Fatalf("%q not in key", old)
		}
		return strings.Replace(k.text, old, new, 1)
	}
	without := func(k testISCKey, field string) string {
		var lines []string
		for line := range strings.SplitSeq(k.text, "\n") {
			if !strings.HasPrefix(line, field+":") {
				lines = append(lines, line)
			}
		}
		return strings.Join(lines, "\n")
	}
	rsaField := func(name string) string {
		for line := range strings.SplitSeq(rsaKey.text, "\n") {
			if v, ok := strings.CutPrefix(line, name+": "); ok {
				return v
			}
		}
		t.Fatalf("no field %s", name)
		return ""
	}

	tests := map[string]struct {
		text string
		want string
	}{
		"empty":                {"", "it is empty"},
		"blank":                {"\n \n", "it is empty"},
		"too long":             {ec.text + strings.Repeat("Created: 1\n", 7000), "longer than 65536 bytes"},
		"no format line":       {strings.TrimPrefix(ec.text, "Private-key-format: v1.2\n"), "does not start with `Private-key-format: v1.2`"},
		"format not first":     {"Algorithm: 13\nPrivate-key-format: v1.2\nPrivateKey: " + ecScalar, "does not start with"},
		"format v2":            {replace(ec, "v1.2", "v2.0"), "does not start with"},
		"pem":                  {"-----BEGIN EC PRIVATE KEY-----\n" + ecScalar + "\n-----END EC PRIVATE KEY-----", "line 1 is not a `Field: value` line"},
		"line without colon":   {ec.text + ecScalar + "\n", "line 4 is not a `Field: value` line"},
		"duplicate field":      {ec.text + "privatekey: " + ecScalar + "\n", "line 4 repeats the field PrivateKey"},
		"no algorithm":         {without(ec, "Algorithm"), "the field Algorithm is missing"},
		"algorithm not number": {replace(ec, "13 (ECDSAP256SHA256)", "ECDSAP256SHA256"), "the field Algorithm is not a number"},
		"algorithm garbage":    {replace(ec, "13 (ECDSAP256SHA256)", "13 "+ecScalar), "the field Algorithm is not a number"},
		"gost":                 {replace(ec, "13 (ECDSAP256SHA256)", "12"), "the algorithm 12 is not supported"},
		"dsa":                  {replace(ec, "13 (ECDSAP256SHA256)", "3"), "the algorithm 3 is not supported"},
		"pkcs11":               {"Private-key-format: v1.2\nAlgorithm: 13\nEngine: pkcs11\nSlot: 0\nPIN: 1234\nLabel: k\n", "PKCS#11 keys"},
		"no private key":       {without(ec, "PrivateKey"), "the field PrivateKey is missing"},
		"empty private key":    {replace(ec, ecScalar, ""), "the field PrivateKey is empty"},
		"not base64":           {replace(ec, ecScalar, "!!!notbase64"), "the field PrivateKey is not valid base64"},
		"unpadded base64":      {replace(ec, ecScalar, strings.TrimRight(ecScalar, "=")), "not valid base64"},
		"zero scalar":          {replace(ec, ecScalar, b64(make([]byte, 32))), "not a valid private key for the curve"},
		"scalar above order":   {replace(ec, ecScalar, b64(order.Bytes())), "not a valid private key for the curve"},
		"scalar too long":      {replace(ec, ecScalar, b64(append([]byte{1}, make([]byte, 32)...))), "at most 32 bytes long"},
		"rsa field in ecdsa":   {ec.text + "Modulus: " + ecScalar + "\n", "the field Modulus does not belong to a key of algorithm 13"},
		"ed25519 short":        {replace(ed, ed.values[0], b64(make([]byte, 31))), "must be 32 bytes long"},
		"ed448 short":          {"Private-key-format: v1.2\nAlgorithm: 16\nPrivateKey: " + b64(make([]byte, 32)), "must be 57 bytes long"},
		"rsa no coefficient":   {without(rsaKey, "Coefficient"), "the field Coefficient is missing"},
		"private key in rsa":   {rsaKey.text + "PrivateKey: " + ecScalar + "\n", "the field PrivateKey does not belong to a key of algorithm 8"},
		"rsa wrong prime":      {replace(rsaKey, rsaField("Prime1"), b64(big.NewInt(65537).Bytes())), "do not form a valid RSA key"},
		"rsa crt of other key": {replace(rsaKey, rsaField("Coefficient"), b64([]byte("x"))), "Exponent1, Exponent2 and Coefficient do not belong"},
		"rsa other modulus":    {replace(rsaKey, rsaField("Modulus"), other.values[0]), "do not form a valid RSA key"},
		"rsa 512 bits":         {replace(rsaKey, rsaField("Modulus"), b64(make([]byte, 64))), "must be 1024 to 4096 bits long"},
		"rsa exponent 1":       {replace(rsaKey, rsaField("PublicExponent"), b64([]byte{1})), "PublicExponent is out of range"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := parseISCPrivateKey(tt.text)
			if err == nil {
				t.Fatal("no error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q, want %q", err, tt.want)
			}
			// No error may contain any part of the key.
			for _, k := range []testISCKey{ec, ed, rsaKey, other} {
				if v, ok := k.leaks(err.Error()); ok {
					t.Errorf("error %q contains the key value %q", err, v)
				}
			}
			for line := range strings.SplitSeq(tt.text, "\n") {
				_, value, _ := strings.Cut(line, ":")
				if value = strings.TrimSpace(value); len(value) > 4 && strings.Contains(err.Error(), value) {
					t.Errorf("error %q contains the value %q", err, value)
				}
			}
		})
	}
}

func TestISCKeyCheckDNSKey(t *testing.T) {
	t.Parallel()
	ec := newTestISCKey(t, 13)
	key, err := parseISCPrivateKey(ec.text)
	if err != nil {
		t.Fatal(err)
	}
	other := newTestISCKey(t, 13)
	ed448, err := parseISCPrivateKey(newTestISCKey(t, 16).text)
	if err != nil {
		t.Fatal(err)
	}
	rsa7, err := parseISCPrivateKey(newTestISCKey(t, 7).text)
	if err != nil {
		t.Fatal(err)
	}
	rsaPublic := b64(rsa7.publicKey)

	tests := []struct {
		key    iscKey
		flags  int
		dnskey string
		want   string
	}{
		{key, 257, ec.dnskey(257), ""},
		{key, 256, ec.dnskey(256), ""},
		{key, 257, "257 3 13 ", "it has no public key"},
		{key, 257, "257 3 13", "it has no public key"},
		{key, 257, "", "it has no public key"},
		{key, 257, ec.dnskey(256), "its flags differ"},
		{key, 257, "257 2 13 " + ec.publicKey, "its flags differ"},
		{key, 257, "257 3 14 " + ec.publicKey, "its algorithm differs"},
		{key, 257, "257 3 13 !!!", "not valid base64"},
		{key, 257, other.dnskey(257), "its public key differs"},
		{key, 257, "257 3 13 AA==", "its public key differs"},
		{ed448, 257, "257 3 16 " + b64(make([]byte, 57)), ""},
		{ed448, 257, "257 3 16 " + b64(make([]byte, 32)), "wrong length"},
		{rsa7, 256, "256 3 7 " + rsaPublic, ""},
		{rsa7, 256, "256 3 5 " + rsaPublic, ""},
		{rsa7, 256, "256 3 8 " + rsaPublic, "its algorithm differs"},
	}
	for i, tt := range tests {
		err := tt.key.checkDNSKey(tt.flags, tt.dnskey)
		switch {
		case tt.want == "" && err != nil:
			t.Errorf("%d: %v", i, err)
		case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("%d: error %v, want %q", i, err, tt.want)
		}
	}
}

func TestRedactPrivateKey(t *testing.T) {
	t.Parallel()
	k := newTestISCKey(t, 13)
	plain := errors.New("unexpected status code 422: Key could not be parsed.")
	if got := redactPrivateKey(plain, k.text); got != plain {
		t.Errorf("redacted %v", got)
	}
	for _, echo := range []string{k.values[0], "PrivateKey: " + k.values[0], k.text} {
		got := redactPrivateKey(fmt.Errorf("unexpected status code 400: bad request %q", echo), k.text)
		if _, leaks := k.leaks(got.Error()); leaks || !strings.Contains(got.Error(), "withheld") {
			t.Errorf("not redacted: %v", got)
		}
	}
	if redactPrivateKey(nil, k.text) != nil {
		t.Error("nil error")
	}
}
