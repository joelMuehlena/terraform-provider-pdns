package provider

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// nsec3Param is a parsed NSEC3PARAM value of a zone ("1 0 0 -": hash
// algorithm, flags, iterations, salt), see parseNSEC3Param.
type nsec3Param struct {
	flags      uint8
	iterations uint16
	// salt is in lower case hex, empty for no salt ("-").
	salt string
}

// String returns the parameters in the form PowerDNS stores and returns
// them: single spaces, the salt in lower case or "-".
func (p nsec3Param) String() string {
	salt := p.salt
	if salt == "" {
		salt = "-"
	}
	return fmt.Sprintf("1 %d %d %s", p.flags, p.iterations, salt)
}

// maxNSEC3SaltLength is the maximum salt length in hex digits: the salt
// length field of NSEC3PARAM is one octet (RFC 5155).
const maxNSEC3SaltLength = 2 * 255

// parseNSEC3Param parses an NSEC3PARAM value "<algorithm> <flags>
// <iterations> <salt>". It accepts what PowerDNS accepts, except values
// PowerDNS stores but that are wrong: the hash algorithm must be 1 (SHA-1,
// the only one defined), flags 0 or 1 (1 is opt-out; PowerDNS also stores
// other values), the salt "-" (none) or hex digits, an even number of them
// (PowerDNS fails odd ones with HTTP 500). The iterations are only checked
// to fit the field; the server's max-nsec3-iterations (default 100) is the
// actual limit, which PowerDNS enforces with an error.
func parseNSEC3Param(value string) (nsec3Param, error) {
	fields := strings.Fields(value)
	if len(fields) != 4 {
		return nsec3Param{}, fmt.Errorf("it must have 4 fields separated by spaces, \"<algorithm> <flags> <iterations> <salt>\", e.g. \"1 0 0 -\", not %d", len(fields))
	}
	if algorithm, err := strconv.ParseUint(fields[0], 10, 8); err != nil || algorithm != 1 {
		return nsec3Param{}, fmt.Errorf("the hash algorithm %q is not supported, the only one is 1 (SHA-1)", fields[0])
	}
	flags, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil || flags > 1 {
		return nsec3Param{}, fmt.Errorf("the flags %q are invalid, they must be 0 or 1 (opt-out)", fields[1])
	}
	iterations, err := strconv.ParseUint(fields[2], 10, 16)
	if err != nil {
		return nsec3Param{}, fmt.Errorf("the iterations %q are not a number from 0 to 65535", fields[2])
	}
	salt := strings.ToLower(fields[3])
	if salt == "-" {
		salt = ""
	} else if _, err := hex.DecodeString(salt); err != nil || len(salt) > maxNSEC3SaltLength {
		return nsec3Param{}, fmt.Errorf("the salt %q is invalid, it must be \"-\" (no salt) or an even number of hex digits, at most %d", fields[3], maxNSEC3SaltLength)
	}
	return nsec3Param{flags: uint8(flags), iterations: uint16(iterations), salt: salt}, nil
}

// sameNSEC3Param reports whether two NSEC3PARAM values are the same
// parameters, in any spelling (salt case, spaces, leading zeros). Empty
// values (NSEC) are only the same as each other.
func sameNSEC3Param(a, b string) bool {
	if a == b {
		return true
	}
	pa, errA := parseNSEC3Param(a)
	pb, errB := parseNSEC3Param(b)
	return errA == nil && errB == nil && pa == pb
}

// nsec3ParamValue returns the nsec3param attribute for the server's value,
// keeping the current spelling while it names the same parameters, so that
// e.g. a salt in upper case does not show a diff.
func nsec3ParamValue(server string, current types.String) types.String {
	if !current.IsNull() && !current.IsUnknown() && sameNSEC3Param(server, current.ValueString()) {
		return current
	}
	return types.StringValue(server)
}

// nsec3ParamValidator validates nsec3param, see parseNSEC3Param, and warns
// about parameters RFC 9276 advises against.
type nsec3ParamValidator struct{}

func (v nsec3ParamValidator) Description(context.Context) string {
	return `must be empty (NSEC) or "1 <flags 0|1> <iterations> <salt in hex or ->"`
}

func (v nsec3ParamValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v nsec3ParamValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() || req.ConfigValue.ValueString() == "" {
		return
	}
	param, err := parseNSEC3Param(req.ConfigValue.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid NSEC3 parameters",
			fmt.Sprintf("%q is not a valid nsec3param: %s. Use \"\" for NSEC.", req.ConfigValue.ValueString(), err))
		return
	}
	if param.iterations > 0 || param.salt != "" {
		resp.Diagnostics.AddAttributeWarning(req.Path, "NSEC3 iterations or salt",
			fmt.Sprintf("RFC 9276 recommends no additional iterations and no salt (\"1 0 0 -\", or \"1 1 0 -\" for opt-out): "+
				"they add work for the server and for resolvers, but no protection against zone walking. Validating resolvers "+
				"may treat zones with many iterations as insecure or fail to resolve them, and PowerDNS refuses more than its "+
				"max-nsec3-iterations (default 100). %q has %d iterations and %s.",
				req.ConfigValue.ValueString(), param.iterations, map[bool]string{true: "a salt", false: "no salt"}[param.salt != ""]))
	}
}
