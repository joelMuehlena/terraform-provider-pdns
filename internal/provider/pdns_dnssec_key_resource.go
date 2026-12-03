package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

var (
	_ resource.Resource                   = &DNSSECKeyResource{}
	_ resource.ResourceWithImportState    = &DNSSECKeyResource{}
	_ resource.ResourceWithConfigure      = &DNSSECKeyResource{}
	_ resource.ResourceWithValidateConfig = &DNSSECKeyResource{}
	_ resource.ResourceWithModifyPlan     = &DNSSECKeyResource{}
)

// dnssecAlgorithms maps the algorithm mnemonics pdns_dnssec_key accepts (a
// subset of PowerDNS's shorthand2algorithm, which matches them
// case-insensitively) to the name PowerDNS returns for the key
// (algorithm2name). Only algorithms PowerDNS can generate keys for are
// listed: RSA, ECDSA and EdDSA.
var dnssecAlgorithms = map[string]string{
	"rsasha1":            "RSASHA1",
	"rsasha1-nsec3-sha1": "RSASHA1-NSEC3-SHA1",
	"rsasha256":          "RSASHA256",
	"rsasha512":          "RSASHA512",
	"ecdsa256":           "ECDSAP256SHA256",
	"ecdsap256sha256":    "ECDSAP256SHA256",
	"ecdsa384":           "ECDSAP384SHA384",
	"ecdsap384sha384":    "ECDSAP384SHA384",
	"ed25519":            "ED25519",
	"ed448":              "ED448",
}

// dnssecAlgorithmNames returns the accepted mnemonics, sorted.
func dnssecAlgorithmNames() []string {
	names := make([]string, 0, len(dnssecAlgorithms))
	for name := range dnssecAlgorithms {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// sameDNSSECAlgorithm reports whether two algorithm names (a mnemonic or the
// name PowerDNS returns, in any case) denote the same algorithm.
func sameDNSSECAlgorithm(a, b string) bool {
	canonical := func(s string) string {
		s = strings.ToLower(s)
		if name, ok := dnssecAlgorithms[s]; ok {
			return name
		}
		return strings.ToUpper(s)
	}
	return canonical(a) == canonical(b)
}

func isRSAAlgorithm(algorithm string) bool {
	return strings.HasPrefix(strings.ToLower(algorithm), "rsa")
}

// dnssecKeyFlags returns the DNSKEY flags PowerDNS stores for a key_type:
// it treats csk exactly like ksk.
func dnssecKeyFlags(keyType string) int {
	if keyType == "zsk" {
		return 256
	}
	return 257
}

// keyTypeForFlags returns the key_type to keep in state for a key with the
// given flags: prior if it matches them, otherwise (on import) zsk for a
// flags-256 key and, for a flags-257 key, what PowerDNS reports, which is ksk
// or csk.
func keyTypeForFlags(prior string, flags int, serverKeyType string) string {
	switch {
	case (prior == "ksk" || prior == "csk" || prior == "zsk") && dnssecKeyFlags(prior) == flags:
		return prior
	case flags == 256:
		return "zsk"
	case serverKeyType == "ksk":
		return "ksk"
	default:
		return "csk"
	}
}

func NewDNSSECKeyResource() resource.Resource {
	return &DNSSECKeyResource{}
}

type DNSSECKeyResource struct {
	providerData *PDNSProviderData
}

type DNSSECKeyResourceModel struct {
	ID            types.String `tfsdk:"id"`
	Zone          types.String `tfsdk:"zone"`
	KeyType       types.String `tfsdk:"key_type"`
	Algorithm     types.String `tfsdk:"algorithm"`
	Bits          types.Int64  `tfsdk:"bits"`
	Active        types.Bool   `tfsdk:"active"`
	Published     types.Bool   `tfsdk:"published"`
	KeyID         types.Int64  `tfsdk:"key_id"`
	Flags         types.Int64  `tfsdk:"flags"`
	DNSKey        types.String `tfsdk:"dnskey"`
	ServerKeyType types.String `tfsdk:"server_key_type"`
	DS            types.List   `tfsdk:"ds"`
	CDS           types.List   `tfsdk:"cds"`
	// PrivateKeyWO is write-only: only the config has it, the plan and
	// state always hold null.
	PrivateKeyWO        types.String `tfsdk:"privatekey_wo"`
	PrivateKeyWOVersion types.Int64  `tfsdk:"privatekey_wo_version"`
}

// dnssecKeyID is the id of the resource, <zone>/<key_id>.
func dnssecKeyID(zone string, keyID int) string {
	return zone + "/" + strconv.Itoa(keyID)
}

// setFromServer copies a key as PowerDNS returns it into the model. The
// user's spelling of algorithm and the choice between ksk and csk (which
// PowerDNS stores alike) are kept, as is privatekey_wo_version, which only
// the configuration knows.
func (m *DNSSECKeyResourceModel) setFromServer(zone string, k pdns_client.CryptoKey) {
	m.ID = types.StringValue(dnssecKeyID(zone, k.ID))
	m.KeyID = types.Int64Value(int64(k.ID))
	m.KeyType = types.StringValue(keyTypeForFlags(m.KeyType.ValueString(), k.Flags, k.KeyType))
	if !sameDNSSECAlgorithm(m.Algorithm.ValueString(), k.Algorithm) {
		m.Algorithm = types.StringValue(strings.ToLower(k.Algorithm))
	}
	m.Bits = types.Int64Value(int64(k.Bits))
	m.Active = types.BoolValue(k.Active)
	m.Published = types.BoolValue(k.Published)
	m.Flags = types.Int64Value(int64(k.Flags))
	m.DNSKey = types.StringValue(k.DNSKey)
	m.ServerKeyType = types.StringValue(k.KeyType)
	m.DS = stringList(k.DS)
	m.CDS = stringList(k.CDS)
	// Never stored; PowerDNS does not return it in this form anyway.
	m.PrivateKeyWO = types.StringNull()
}

// stringList returns a known list, empty for nil.
func stringList(values []string) types.List {
	elems := make([]attr.Value, 0, len(values))
	for _, v := range values {
		elems = append(elems, types.StringValue(v))
	}
	return types.ListValueMust(types.StringType, elems)
}

func (r *DNSSECKeyResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dnssec_key"
}

// requiresReplaceUnlessKeyTypeAlias replaces the key unless key_type only
// changes between ksk and csk, which PowerDNS stores alike (flags 257).
var requiresReplaceUnlessKeyTypeAlias = stringplanmodifier.RequiresReplaceIf(
	func(_ context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
		resp.RequiresReplace = dnssecKeyTypeReplaces(req.StateValue, req.PlanValue)
	},
	"Changing between ksk/csk and zsk replaces the key; ksk and csk are stored alike and change in place.",
	"Changing between `ksk`/`csk` and `zsk` replaces the key; `ksk` and `csk` are stored alike and change in place.",
)

// requiresReplaceUnlessAlgorithmAlias replaces the key unless the algorithm
// is only spelled differently (e.g. ecdsa256 and ECDSAP256SHA256).
var requiresReplaceUnlessAlgorithmAlias = stringplanmodifier.RequiresReplaceIf(
	func(_ context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
		resp.RequiresReplace = dnssecAlgorithmReplaces(req.StateValue, req.PlanValue)
	},
	"Changing the algorithm replaces the key; another spelling of the same algorithm changes in place.",
	"Changing the algorithm replaces the key; another spelling of the same algorithm changes in place.",
)

// requiresReplaceUnlessSameImportedKey replaces the key when
// privatekey_wo_version changes, unless privatekey_wo is the key the resource
// already has. That is the case after `terraform import`, which cannot set
// privatekey_wo_version, or when a key PowerDNS generated is taken over as an
// imported one; re-importing the same key would only change its id.
var requiresReplaceUnlessSameImportedKey = int64planmodifier.RequiresReplaceIf(
	func(ctx context.Context, req planmodifier.Int64Request, resp *int64planmodifier.RequiresReplaceIfFuncResponse) {
		var state DNSSECKeyResourceModel
		var privateKey types.String
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("privatekey_wo"), &privateKey)...)
		if resp.Diagnostics.HasError() {
			return
		}
		resp.RequiresReplace = !isStateKey(state, privateKey)
	},
	"Changing the version imports privatekey_wo, which replaces the key, unless privatekey_wo is the key the resource already has.",
	"Changing the version imports `privatekey_wo`, which replaces the key, unless `privatekey_wo` is the key the resource already has.",
)

// isStateKey reports whether privateKey is known to be the key in state: its
// public key and flags match the DNSKEY in state. It is false for an Ed448
// key, whose public key the provider cannot derive.
func isStateKey(state DNSSECKeyResourceModel, privateKey types.String) bool {
	if privateKey.IsNull() || privateKey.IsUnknown() || state.DNSKey.ValueString() == "" {
		return false
	}
	key, err := parseISCPrivateKey(privateKey.ValueString())
	if err != nil || !key.canVerify() {
		return false
	}
	return key.checkDNSKey(int(state.Flags.ValueInt64()), state.DNSKey.ValueString()) == nil
}

func dnssecKeyTypeReplaces(state, plan types.String) bool {
	return plan.IsUnknown() || dnssecKeyFlags(state.ValueString()) != dnssecKeyFlags(plan.ValueString())
}

func dnssecAlgorithmReplaces(state, plan types.String) bool {
	return plan.IsUnknown() || !sameDNSSECAlgorithm(state.ValueString(), plan.ValueString())
}

func (r *DNSSECKeyResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a DNSSEC key (cryptokey) of a zone. Either PowerDNS generates the key pair (set `algorithm`), " +
			"or the resource imports an existing private key through the write-only `privatekey_wo` (requires Terraform >= 1.11 " +
			"or OpenTofu >= 1.11). Private keys never leave PowerDNS through this resource, and `privatekey_wo` is not stored in " +
			"state or plan. The [DNSSEC guide](../guides/dnssec.md) shows how to sign zones and roll keys.\n\n" +
			"A zone is signed as soon as one of its keys is `active`. PowerDNS does not rectify a zone after key changes, " +
			"so the provider rectifies it after every create, update and delete (except for pre-signed zones).\n\n" +
			"**With `pdns_zone`:** leave `dnssec` of the zone unset. The zone then reports `dnssec = true` once a key is " +
			"active, without changing anything. Do not set `dnssec = false`: PowerDNS then **deletes all keys of the zone**, " +
			"including those managed by this resource (the apply fails instead, unless the provider applied `dnssec = true` to the " +
			"zone). Do not set `dnssec = true` either: PowerDNS then adds a default key of its own to a zone without an active key. `nsec3param` of the zone can only be " +
			"set once a key is active, so add it in a later apply than the first active key.\n\n" +
			"Set `zone` from the zone resource (`zone = pdns_zone.example.name`), so that Terraform creates and changes the " +
			"zone before its keys and destroys the keys before the zone.\n\n" +
			"**Replacement and deletion:** changing `zone`, `algorithm`, `bits` or between `zsk` and `ksk`/`csk` replaces " +
			"the key, and Terraform by default deletes the old key before it creates the new one, without waiting for any " +
			"TTL. If the old key is the zone's only active key, the zone is unsigned in between; if it is a KSK or CSK, " +
			"the DS record at the parent no longer matches the new key and validating resolvers fail to resolve the zone. " +
			"The provider warns at plan time when an active key would be replaced. Roll keys in stages instead (add the " +
			"new key, wait, switch `active`, wait, remove the old key; the [DNSSEC guide](../guides/dnssec.md) has the " +
			"phases and waits of each rollover), set `lifecycle { create_before_destroy = true }` " +
			"so that a replacement adds the new key first, and `lifecycle { prevent_destroy = true }` on keys whose DS " +
			"is at the parent.\n\n" +
			"**Importing a private key:** set `privatekey_wo` to the key in the ISC format of `dnssec-keygen` and `pdnsutil " +
			"zone export-key` (`Private-key-format: v1.2` with `Algorithm:` and the key fields), and `privatekey_wo_version` " +
			"to any number, and leave `algorithm` and `bits` unset: PowerDNS takes them from the key and reports them. The " +
			"provider checks the key before it sends it, and verifies that the DNSKEY PowerDNS stored is the public key of " +
			"the private key (PowerDNS itself stores some malformed keys with an empty public key); otherwise it deletes the " +
			"new key again and fails. If the request fails in a way that leaves open whether PowerDNS created the key (e.g. a " +
			"timeout or an interrupted apply), the provider looks for it and deletes it; an Ed448 key, which it cannot " +
			"compare, is only reported. Flags in the key text are ignored, `key_type` decides them. As write-only values are " +
			"not stored, a changed `privatekey_wo` is only imported when `privatekey_wo_version` changes too, which replaces " +
			"the key: by default Terraform deletes the old key first, with the consequences described above. To roll an " +
			"imported key, add the new key as another resource (e.g. a `for_each` over the key versions) and remove the old one " +
			"in a later apply, or at least set `lifecycle { create_before_destroy = true }`. The provider warns at plan time " +
			"when `privatekey_wo` no longer matches the key in PowerDNS while `privatekey_wo_version` is unchanged (except " +
			"for Ed448 keys).\n\n" +
			"**`terraform import` of an imported key:** the import cannot know that the key came from `privatekey_wo`, so " +
			"`privatekey_wo_version` is not set in state. The next plan compares `privatekey_wo` from the configuration with " +
			"the DNSKEY of the key: if it is the same key, only `privatekey_wo_version` is set in state, without replacing the " +
			"key; otherwise the key is replaced. Ed448 keys cannot be compared, so the provider replaces them; to keep an " +
			"imported Ed448 key, add `lifecycle { ignore_changes = [privatekey_wo_version] }` before the apply (it also " +
			"keeps later changes of the version from importing a new key, until it is removed again).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "Identifier of the key in the form `<zone>/<key_id>`.",
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"zone": schema.StringAttribute{
				MarkdownDescription: "Name of the zone the key belongs to. Must end with a dot `.`. Changing it replaces the key.",
				Required:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(regexp.MustCompile(`\.$`), "Name must end with a dot"),
				},
			},
			"key_type": schema.StringAttribute{
				MarkdownDescription: "Type of the key: `ksk` (key signing key), `zsk` (zone signing key) or `csk` (combined " +
					"signing key). PowerDNS stores `ksk` and `csk` alike, as a key with DNSKEY flags 257, and `zsk` with flags " +
					"256; changing between `ksk` and `csk` therefore only changes the state, while changing to or from `zsk` " +
					"replaces the key. Which type PowerDNS reports for a key depends on the zone's other keys, see `server_key_type`.",
				Required: true,
				PlanModifiers: []planmodifier.String{
					requiresReplaceUnlessKeyTypeAlias,
				},
				Validators: []validator.String{
					stringvalidator.OneOf("ksk", "zsk", "csk"),
				},
			},
			"algorithm": schema.StringAttribute{
				MarkdownDescription: fmt.Sprintf("DNSSEC algorithm of the key, case-insensitive: one of `%s`. "+
					"Which algorithms are available depends on how PowerDNS was built (`pdnsutil list-algorithms`). "+
					"`ecdsa256` and `ed25519` are good defaults; the SHA-1 based `rsasha1` and `rsasha1-nsec3-sha1` "+
					"should not be used for new keys (RFC 8624). Changing the algorithm replaces the key; another "+
					"spelling of the same algorithm (e.g. `ecdsa256` and `ecdsap256sha256`) changes in place. "+
					"Exactly one of `algorithm` and `privatekey_wo` must be set; with `privatekey_wo`, the algorithm of "+
					"the imported key is reported here in lower case.",
					strings.Join(dnssecAlgorithmNames(), "`, `")),
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					requiresReplaceUnlessAlgorithmAlias,
				},
				Validators: []validator.String{
					stringvalidator.OneOfCaseInsensitive(dnssecAlgorithmNames()...),
				},
			},
			"bits": schema.Int64Attribute{
				MarkdownDescription: "Size of the key in bits. Required for the RSA algorithms (1024 to 4096; use at least 2048, " +
					"or rather an ECDSA or EdDSA algorithm) and not allowed for the others, whose size is fixed: PowerDNS reports it here. Changing it " +
					"replaces the key. Not allowed with `privatekey_wo`; the size of the imported key is reported here.",
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
					int64planmodifier.RequiresReplace(),
				},
				Validators: []validator.Int64{
					int64validator.Between(1024, 4096),
				},
			},
			"active": schema.BoolAttribute{
				MarkdownDescription: "Whether the key signs the zone (creates RRSIG records). Defaults to `false`. " +
					"Changes in place. A zone is signed while at least one of its keys is active; deactivating the last " +
					"active key leaves the zone unsigned.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"published": schema.BoolAttribute{
				MarkdownDescription: "Whether the DNSKEY record of the key is in the zone. Defaults to `true`. Changes in place.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
			},
			"key_id": schema.Int64Attribute{
				MarkdownDescription: "ID of the key in PowerDNS, as used by `pdnsutil` and the API.",
				Computed:            true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
			},
			"flags": schema.Int64Attribute{
				MarkdownDescription: "DNSKEY flags of the key: 257 for `ksk` and `csk`, 256 for `zsk`.",
				Computed:            true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
			},
			"dnskey": schema.StringAttribute{
				MarkdownDescription: "Content of the DNSKEY record of the key: flags, protocol, algorithm and public key, " +
					"e.g. `257 3 13 <base64>`.",
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"server_key_type": schema.StringAttribute{
				MarkdownDescription: "Type of the key as PowerDNS reports it: `ksk` or `zsk` only while the algorithm of " +
					"the key has both an active flags-257 and an active flags-256 key in the zone, otherwise `csk`. It can " +
					"change when other keys of the zone change.",
				Computed: true,
			},
			"ds": schema.ListAttribute{
				MarkdownDescription: "DS records of the key for the parent zone, as `<key tag> <algorithm> <digest type> <digest>` " +
					"(PowerDNS 5.x: digest types 2 and 4; 4.9 also 1 and 3). Pick one by its digest type, not by its " +
					"position. PowerDNS only returns them while `server_key_type` is `ksk` or `csk`, otherwise the list is empty.",
				ElementType: types.StringType,
				Computed:    true,
			},
			"cds": schema.ListAttribute{
				MarkdownDescription: "The entries of `ds` whose digest type the zone publishes as CDS records " +
					"(`publish_cds` of `pdns_zone`, the `PUBLISH-CDS` zone metadata), otherwise empty. It follows a change " +
					"of `publish_cds` with the next refresh.",
				ElementType: types.StringType,
				Computed:    true,
			},
			"privatekey_wo": schema.StringAttribute{
				MarkdownDescription: fmt.Sprintf("Private key to import, as a write-only attribute: it is never stored in "+
					"plan or state. ISC format as written by `dnssec-keygen` (`.private` file) and `pdnsutil zone export-key`: "+
					"`Private-key-format: v1.2` (or v1.3) on the first line, then `Algorithm:` (one of %s) and the fields of "+
					"the algorithm, base64 encoded: `PrivateKey` for ECDSA and EdDSA; `Modulus`, `PublicExponent`, "+
					"`PrivateExponent`, `Prime1`, `Prime2`, `Exponent1`, `Exponent2` and `Coefficient` for RSA (1024 to 4096 "+
					"bits). At most %d KiB. Requires `privatekey_wo_version`, and `algorithm` and `bits` must not be set. "+
					"Only imported when the key is created, see `privatekey_wo_version`. Requires Terraform >= 1.11 or "+
					"OpenTofu >= 1.11. Read the key with `file()` or from an ephemeral resource; if it is passed through an "+
					"input variable, declare the variable `ephemeral = true`, as saved plan files contain the values of other "+
					"variables (also `sensitive` ones). Keep key files out of version control (e.g. in `.gitignore`).", iscAlgorithmNumbers(), maxISCPrivateKeyLength>>10),
				Optional:  true,
				Sensitive: true,
				WriteOnly: true,
				// Checked in ValidateConfig, whose errors are not tied to
				// this attribute: Terraform would show its line of the
				// configuration with them, which holds the key if it is
				// written there literally.
			},
			"privatekey_wo_version": schema.Int64Attribute{
				MarkdownDescription: "Version of `privatekey_wo`. As write-only values are not stored, changing this value is " +
					"what imports a changed `privatekey_wo`: it replaces the key, see the notes on replacement above. If " +
					"`privatekey_wo` is still the key the resource has (the same DNSKEY), e.g. after `terraform import`, a " +
					"change only updates the state.",
				Optional: true,
				PlanModifiers: []planmodifier.Int64{
					requiresReplaceUnlessSameImportedKey,
				},
				Validators: []validator.Int64{
					int64validator.AlsoRequires(path.MatchRoot("privatekey_wo")),
				},
			},
		},
	}
}

func (r *DNSSECKeyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data DNSSECKeyResourceModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// A value that is unknown during validation is checked again once it is
	// known, at the latest in Create.
	switch {
	case data.PrivateKeyWO.IsUnknown() || data.Algorithm.IsUnknown():
	case !data.PrivateKeyWO.IsNull() && !data.Algorithm.IsNull():
		resp.Diagnostics.AddAttributeError(path.Root("algorithm"), "Conflicting key arguments",
			"`algorithm` cannot be set together with `privatekey_wo`: PowerDNS takes the algorithm of an imported key "+
				"from the key, and rejects a request with both.")
	case data.PrivateKeyWO.IsNull() && data.Algorithm.IsNull():
		resp.Diagnostics.AddAttributeError(path.Root("algorithm"), "Missing key arguments",
			"Set either `algorithm`, to let PowerDNS generate the key, or `privatekey_wo` and `privatekey_wo_version`, "+
				"to import a private key.")
	}

	if !data.PrivateKeyWO.IsNull() {
		if data.PrivateKeyWOVersion.IsNull() {
			resp.Diagnostics.AddError("Missing privatekey_wo_version",
				"`privatekey_wo` requires `privatekey_wo_version`: as write-only values are not stored, changing the "+
					"version is what makes Terraform import a changed key.")
		}
		if !data.Bits.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("bits"), "Key size not allowed",
				"`bits` cannot be set together with `privatekey_wo`: the size of an imported key is that of the key.")
		}
		if !data.PrivateKeyWO.IsUnknown() {
			if _, err := parseISCPrivateKey(data.PrivateKeyWO.ValueString()); err != nil {
				addInvalidPrivateKeyError(&resp.Diagnostics, err)
			}
		}
		return
	}

	if data.Algorithm.IsNull() || data.Algorithm.IsUnknown() || data.Bits.IsUnknown() {
		return
	}

	rsa := isRSAAlgorithm(data.Algorithm.ValueString())
	switch {
	case rsa && data.Bits.IsNull():
		resp.Diagnostics.AddAttributeError(path.Root("bits"), "Missing key size",
			fmt.Sprintf("The RSA algorithm %q needs the key size: set `bits`, e.g. to 2048.", data.Algorithm.ValueString()))
	case !rsa && !data.Bits.IsNull():
		resp.Diagnostics.AddAttributeError(path.Root("bits"), "Key size not allowed",
			fmt.Sprintf("`bits` can only be set for the RSA algorithms; %q has a fixed size.", data.Algorithm.ValueString()))
	}
}

// ModifyPlan warns when an active key is about to be replaced, and when
// privatekey_wo no longer is the key in state while its version is
// unchanged. The attribute plan modifiers decide the replacement; this
// repeats their checks, as a resource's ModifyPlan does not see their result.
func (r *DNSSECKeyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}

	var state, plan DNSSECKeyResourceModel
	var privateKey types.String
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("privatekey_wo"), &privateKey)...)
	if resp.Diagnostics.HasError() {
		return
	}

	versionChanged := !plan.PrivateKeyWOVersion.Equal(state.PrivateKeyWOVersion)
	if !versionChanged && !privateKey.IsNull() && !privateKey.IsUnknown() && !isStateKey(state, privateKey) {
		if key, err := parseISCPrivateKey(privateKey.ValueString()); err == nil && key.canVerify() {
			resp.Diagnostics.AddWarning("Private key not imported",
				fmt.Sprintf("`privatekey_wo` is not the DNSSEC key %s in PowerDNS (its DNSKEY differs), but Terraform "+
					"only imports `privatekey_wo` when `privatekey_wo_version` changes. Change `privatekey_wo_version` to "+
					"replace the key with this one, or restore the previous private key.", state.ID.ValueString()))
		}
	}

	if !state.Active.ValueBool() {
		return
	}

	var changed []string
	if !plan.Zone.Equal(state.Zone) {
		changed = append(changed, "zone")
	}
	if dnssecKeyTypeReplaces(state.KeyType, plan.KeyType) {
		changed = append(changed, "key_type")
	}
	if dnssecAlgorithmReplaces(state.Algorithm, plan.Algorithm) {
		changed = append(changed, "algorithm")
	}
	if !plan.Bits.Equal(state.Bits) {
		changed = append(changed, "bits")
	}
	if versionChanged && !isStateKey(state, privateKey) {
		changed = append(changed, "privatekey_wo_version")
	}
	if len(changed) == 0 {
		return
	}

	resp.Diagnostics.AddWarning("Replacing an active DNSSEC key",
		fmt.Sprintf("The change of %s replaces the active DNSSEC key %s: the old key is deleted and a new one is created "+
			"in the same apply, without waiting for any TTL. Resolvers that cached the old DNSKEY or signatures can fail "+
			"to validate the zone, and the DS record at the parent does not match a new KSK or CSK. Unless "+
			"`lifecycle { create_before_destroy = true }` is set, the old key is deleted first, which leaves the zone "+
			"unsigned in between if it was its only active key.\n\n"+
			"Prefer a staged rollover: add the new key as a separate resource, wait for the TTLs (and update the DS at "+
			"the parent for a KSK or CSK), switch `active`, wait again and remove the old key. Set "+
			"`lifecycle { prevent_destroy = true }` on keys whose DS is at the parent to rule out an accidental replacement.",
			strings.Join(changed, ", "), state.ID.ValueString()))
}

func (r *DNSSECKeyResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}

	providerData, ok := req.ProviderData.(*PDNSProviderData)
	if !ok {
		resp.Diagnostics.AddError("Parse Error", "Failed to parse provider data")
		return
	}

	r.providerData = providerData
}

func (r *DNSSECKeyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan DNSSECKeyResourceModel
	var privateKey types.String

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	// Write-only values are only available in the config, never in the plan.
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("privatekey_wo"), &privateKey)...)
	if resp.Diagnostics.HasError() {
		return
	}

	zone := plan.Zone.ValueString()

	// Serialize with the other keys and the records of the zone (see
	// patchRecords), like setFlags and Delete: their check for the last
	// active key then sees this key, and the rectify does not run alongside
	// another write to the zone (gpgsql fails concurrent writes of a zone
	// with deadlocks).
	unlock := r.providerData.lockZone(zone)
	defer unlock()

	var created pdns_client.CryptoKey
	var ok bool
	if privateKey.IsNull() {
		created, ok = r.generateKey(ctx, &resp.Diagnostics, plan)
	} else {
		created, ok = r.importKey(ctx, &resp.Diagnostics, plan, privateKey)
	}
	if !ok {
		return
	}

	plan.setFromServer(zone, created)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)

	r.rectify(ctx, &resp.Diagnostics, zone)
}

// generateKey lets PowerDNS generate a new key of the zone, under the zone
// lock. Like importKey, it creates the key inactive and unpublished and only
// then sets active and published as planned (setPlannedFlags): if the
// request fails after PowerDNS created the key, e.g. by a timeout or a
// cancelled apply, the key it left behind neither signs the zone nor is
// published (as DNSKEY, nor as CDS with publish_cds), and
// removeUnconfirmedKey deletes it. It returns false if the key was not
// created.
func (r *DNSSECKeyResource) generateKey(ctx context.Context, diags *diag.Diagnostics, plan DNSSECKeyResourceModel) (pdns_client.CryptoKey, bool) {
	// ValidateConfig only checks this when privatekey_wo is known at plan
	// time; without an algorithm, PowerDNS would generate a KSK with its
	// default algorithm.
	if plan.Algorithm.IsNull() || plan.Algorithm.IsUnknown() {
		diags.AddError("Missing key arguments",
			"Set either `algorithm`, to let PowerDNS generate the key, or `privatekey_wo` and `privatekey_wo_version`, "+
				"to import a private key.")
		return pdns_client.CryptoKey{}, false
	}
	zone, flags := plan.Zone.ValueString(), dnssecKeyFlags(plan.KeyType.ValueString())
	bits := int(plan.Bits.ValueInt64())

	// The algorithm is always sent: PowerDNS has no default for a ZSK.
	created, ok := r.createInactiveKey(ctx, diags, zone, pdns_client.CryptoKeyCreate{
		KeyType:   plan.KeyType.ValueString(),
		Algorithm: plan.Algorithm.ValueString(),
		Bits:      bits,
	}, func(err error) error { return err }, unconfirmedKey{
		operation:   "Generating the key",
		summary:     "Incomplete key generation removed",
		description: fmt.Sprintf("with flags %d and the algorithm %s", flags, plan.Algorithm.ValueString()),
		match: func(k pdns_client.CryptoKey) (bool, bool) {
			return k.Flags == flags && sameDNSSECAlgorithm(k.Algorithm, plan.Algorithm.ValueString()) && (bits == 0 || k.Bits == bits), true
		},
	})
	if !ok {
		return pdns_client.CryptoKey{}, false
	}
	return r.setPlannedFlags(ctx, diags, plan, created)
}

// importKey imports privateKey (privatekey_wo) as a new key of the zone,
// under the zone lock. It creates the key inactive and unpublished, checks
// that PowerDNS stored the public key of privateKey, and only then sets
// active and published as planned, so that a key PowerDNS mangled is never
// used. A key that fails the check is deleted again, as is one PowerDNS
// created before the request failed (removeUnconfirmedKey). It returns
// false if the import failed; nothing is then left behind, unless a deletion
// failed too or the key is an Ed448 key, which the diagnostics report.
//
// The private key must not reach any diagnostic or log: the request is
// built inline (see pdns_client.CryptoKeyCreate) and errors are passed
// through redactPrivateKey.
func (r *DNSSECKeyResource) importKey(ctx context.Context, diags *diag.Diagnostics, plan DNSSECKeyResourceModel, privateKey types.String) (pdns_client.CryptoKey, bool) {
	zone, flags := plan.Zone.ValueString(), dnssecKeyFlags(plan.KeyType.ValueString())

	if privateKey.IsUnknown() {
		diags.AddError("Unknown private key",
			"`privatekey_wo` is still unknown when the key is created.")
		return pdns_client.CryptoKey{}, false
	}
	// ValidateConfig only checks this when privatekey_wo is known at plan
	// time. On create, the plan only has a known algorithm or bits if the
	// configuration sets them.
	if !plan.Algorithm.IsUnknown() && !plan.Algorithm.IsNull() || !plan.Bits.IsUnknown() && !plan.Bits.IsNull() {
		diags.AddError("Conflicting key arguments",
			"`algorithm` and `bits` cannot be set together with `privatekey_wo`: PowerDNS takes them from the key.")
		return pdns_client.CryptoKey{}, false
	}
	key, err := parseISCPrivateKey(privateKey.ValueString())
	if err != nil {
		addInvalidPrivateKeyError(diags, err)
		return pdns_client.CryptoKey{}, false
	}

	// PowerDNS rejects algorithm and bits together with a private key.
	created, ok := r.createInactiveKey(ctx, diags, zone, pdns_client.CryptoKeyCreate{
		KeyType:    plan.KeyType.ValueString(),
		PrivateKey: privateKey.ValueString(),
	}, func(err error) error { return redactPrivateKey(err, privateKey.ValueString()) }, unconfirmedKey{
		operation:   "The import",
		summary:     "Incomplete import removed",
		description: "with the DNSKEY of `privatekey_wo`",
		// The public key of an Ed448 key cannot be derived, so a key
		// that could be the one left behind is only reported.
		match: func(k pdns_client.CryptoKey) (bool, bool) {
			return key.checkDNSKey(flags, k.DNSKey) == nil, key.canVerify()
		},
	})
	if !ok {
		return pdns_client.CryptoKey{}, false
	}

	if err := key.checkDNSKey(flags, created.DNSKey); err != nil {
		r.deleteNewKey(ctx, diags, zone, created.ID, "Private key not imported",
			fmt.Sprintf("PowerDNS accepted `privatekey_wo`, but the DNSKEY it stored for it is not the public key of the "+
				"private key (%s); PowerDNS does not reject every malformed key. Check that `privatekey_wo` is a complete key "+
				"of the algorithm in its `Algorithm:` line.", err))
		return pdns_client.CryptoKey{}, false
	}
	return r.setPlannedFlags(ctx, diags, plan, created)
}

// createInactiveKey creates a key with request, inactive and unpublished
// whatever request says, and returns it. If the request fails in a way
// that can hide that PowerDNS created the key, the key is looked for and
// removed (removeUnconfirmedKey). redact is applied to request errors before
// they are reported. It returns false if the key was not created.
func (r *DNSSECKeyResource) createInactiveKey(ctx context.Context, diags *diag.Diagnostics, zone string, request pdns_client.CryptoKeyCreate,
	redact func(error) error, pending unconfirmedKey,
) (pdns_client.CryptoKey, bool) {
	client := r.providerData.pdnsClient

	// The keys before the request tell a key it left behind apart from the
	// others, see removeUnconfirmedKey.
	before, err := client.ListCryptoKeys(ctx, zone)
	if handleClientError(diags, err) {
		return pdns_client.CryptoKey{}, false
	}

	request.Active, request.Published = false, false
	created, err := client.CreateCryptoKey(ctx, zone, request)
	if handleClientError(diags, redact(err)) {
		if !isNotFound(err) && !errors.As(err, new(*pdns_client.PDNSUnauthorizedError)) {
			r.removeUnconfirmedKey(ctx, diags, zone, before, pending)
		}
		return pdns_client.CryptoKey{}, false
	}
	return created, true
}

// setPlannedFlags sets active and published of a key created by
// createInactiveKey as planned and returns the key as PowerDNS then lists
// it. If that fails, the key is deleted again. It returns false then.
func (r *DNSSECKeyResource) setPlannedFlags(ctx context.Context, diags *diag.Diagnostics, plan DNSSECKeyResourceModel, created pdns_client.CryptoKey) (pdns_client.CryptoKey, bool) {
	client := r.providerData.pdnsClient
	zone := plan.Zone.ValueString()

	if !plan.Active.ValueBool() && !plan.Published.ValueBool() {
		return created, true
	}
	if err := client.UpdateCryptoKey(ctx, zone, created.ID, plan.Active.ValueBool(), plan.Published.ValueBool()); err != nil {
		r.deleteNewKey(ctx, diags, zone, created.ID, "DNSSEC key not activated",
			fmt.Sprintf("The key was created, but setting `active` and `published` failed: %s", err))
		return pdns_client.CryptoKey{}, false
	}
	keys, err := client.ListCryptoKeys(ctx, zone)
	if handleClientError(diags, err) {
		r.deleteNewKey(ctx, diags, zone, created.ID, "", "")
		return pdns_client.CryptoKey{}, false
	}
	updated, ok := findCryptoKey(keys, created.ID)
	if !ok || updated.DNSKey != created.DNSKey {
		handleClientError(diags, &pdns_client.PDNSCryptoKeyNotFoundError{ZoneID: zone, KeyID: created.ID})
		return pdns_client.CryptoKey{}, false
	}
	return updated, true
}

// deleteNewKey deletes a key that Create created but cannot hand over, and
// reports why with summary and detail (none if summary is empty). The
// deletion is best effort: if it fails, the error says so, so that the key
// can be removed by hand. It also runs when the apply was cancelled.
func (r *DNSSECKeyResource) deleteNewKey(ctx context.Context, diags *diag.Diagnostics, zone string, keyID int, summary, detail string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	err := r.providerData.pdnsClient.DeleteCryptoKey(ctx, zone, keyID)
	switch {
	case err == nil || isNotFound(err):
		if summary != "" {
			diags.AddError(summary, detail+fmt.Sprintf("\n\nThe new key %d was deleted again.", keyID))
		}
	default:
		if summary == "" {
			summary = "DNSSEC key not deleted"
		}
		diags.AddError(summary, detail+fmt.Sprintf("\n\nDeleting the new key %d of zone %q again failed as well (%s); "+
			"delete it by hand, e.g. with `pdnsutil zone remove-key %s %d`.", keyID, zone, err, zone, keyID))
	}
	r.rectify(ctx, diags, zone)
}

// unconfirmedKey describes the key a failed create request may have left
// behind, for removeUnconfirmedKey.
type unconfirmedKey struct {
	// operation, summary and description word the diagnostics, e.g. "The
	// import", "Incomplete import removed" and "with the DNSKEY of
	// `privatekey_wo`".
	operation, summary, description string
	// match reports whether a new inactive and unpublished key is the one
	// the request was for, and whether that can be told at all.
	match func(k pdns_client.CryptoKey) (is, sure bool)
}

// removeUnconfirmedKey runs after a create request (POST) failed. A
// failure after PowerDNS received the request, such as a timeout, a lost
// connection, a cancelled apply or a proxy error, can hide that PowerDNS
// created the key. Such a key is inactive and unpublished (see
// createInactiveKey), and Terraform does not know it. It is found by the
// keys of the zone: a key that was not there before the request (before), is
// inactive and unpublished and matches the request (pending.match). With
// the zone lock held, that is only the key of this request, or one created
// at the same moment outside Terraform that is just as unused, so it is
// deleted. A key that may match, but cannot be told apart (an imported
// Ed448 key), is only reported.
func (r *DNSSECKeyResource) removeUnconfirmedKey(ctx context.Context, diags *diag.Diagnostics, zone string, before []pdns_client.CryptoKey, pending unconfirmedKey) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	client := r.providerData.pdnsClient

	keys, err := client.ListCryptoKeys(ctx, zone)
	if err != nil {
		diags.AddWarning("DNSSEC key possibly left behind",
			fmt.Sprintf("%s may have failed after PowerDNS created the key, and listing the keys of zone %q to "+
				"check failed (%s). If the zone has an inactive and unpublished key %s that "+
				"Terraform does not manage, delete it, e.g. with `pdnsutil zone remove-key`.", pending.operation, zone, err, pending.description))
		return
	}
	deleted := false
	for _, k := range keys {
		// By id and DNSKEY: gsqlite3 can give the new key the id of a key
		// deleted in the meantime.
		if slices.ContainsFunc(before, func(b pdns_client.CryptoKey) bool { return b.ID == k.ID && b.DNSKey == k.DNSKey }) ||
			k.Active || k.Published {
			continue
		}
		is, sure := pending.match(k)
		if !is {
			continue
		}
		if !sure {
			diags.AddWarning("DNSSEC key possibly left behind",
				fmt.Sprintf("The new key %d of zone %q is inactive and unpublished, and could be the one this request "+
					"created before it failed. The public key of an Ed448 key cannot be compared, so it was not deleted; "+
					"if it is not used, delete it, e.g. with `pdnsutil zone remove-key %s %d`.", k.ID, zone, zone, k.ID))
			continue
		}
		err := client.DeleteCryptoKey(ctx, zone, k.ID)
		switch {
		case err == nil || isNotFound(err):
			deleted = true
			diags.AddWarning(pending.summary,
				fmt.Sprintf("PowerDNS had created the key %d of zone %q %s before the request failed; it "+
					"was deleted again.", k.ID, zone, pending.description))
		default:
			diags.AddWarning("DNSSEC key left behind",
				fmt.Sprintf("PowerDNS had created the key %d of zone %q %s before the request failed, and "+
					"deleting it failed (%s); delete it by hand, e.g. with `pdnsutil zone remove-key %s %d`.",
					k.ID, zone, pending.description, err, zone, k.ID))
		}
	}
	if deleted {
		r.rectify(ctx, diags, zone)
	}
}

// addInvalidPrivateKeyError reports a privatekey_wo that parseISCPrivateKey
// rejected; its errors contain no part of the key. The error is not tied to
// the attribute, so that Terraform does not show the line of the
// configuration with it, which can hold the key.
func addInvalidPrivateKeyError(diags *diag.Diagnostics, err error) {
	diags.AddError("Invalid private key",
		fmt.Sprintf("`privatekey_wo` is not a private key PowerDNS can import: %s. Expected the ISC format of "+
			"`dnssec-keygen` and `pdnsutil zone export-key`, starting with `Private-key-format: v1.2`.", err))
}

// redactPrivateKey returns err, or a generic error if its message contains
// a line of the private key or the value of one of its fields, as an error
// response that echoes the request would. The client already withholds
// responses that look like they carry a private key; this also covers what
// it does not recognise. The typed errors of the client carry no response
// and are returned as they are.
func redactPrivateKey(err error, privateKey string) error {
	if err == nil || isNotFound(err) {
		return err
	}
	msg := err.Error()
	for line := range strings.SplitSeq(privateKey, "\n") {
		_, value, _ := strings.Cut(line, ":")
		for _, s := range []string{strings.TrimSpace(line), strings.TrimSpace(value)} {
			if len(s) >= 8 && strings.Contains(msg, s) {
				return errors.New("PowerDNS rejected the private key; its answer was withheld, as it contains a part of the key")
			}
		}
	}
	return err
}

func (r *DNSSECKeyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data DNSSECKeyResourceModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	zone, keyID := data.Zone.ValueString(), int(data.KeyID.ValueInt64())

	// The list, unlike GET /cryptokeys/{id}, does not carry the private key.
	keys, err := r.providerData.pdnsClient.ListCryptoKeys(ctx, zone)
	if isNotFound(err) {
		resp.Diagnostics.AddWarning("Zone not found",
			fmt.Sprintf("The zone %q no longer exists on the PowerDNS server, so its DNSSEC key %d was removed from state.", zone, keyID))
		resp.State.RemoveResource(ctx)
		return
	}
	if handleClientError(&resp.Diagnostics, err) {
		return
	}

	key, ok := findCryptoKey(keys, keyID)
	if !ok {
		resp.Diagnostics.AddWarning("DNSSEC key not found",
			fmt.Sprintf("The DNSSEC key %d no longer exists in zone %q and was removed from state. A new key will be created on the next apply.", keyID, zone))
		resp.State.RemoveResource(ctx)
		return
	}
	if otherKey(data, key) {
		resp.Diagnostics.AddWarning("DNSSEC key replaced",
			fmt.Sprintf("The id %d in zone %q now belongs to another DNSSEC key (its DNSKEY differs), so the key was deleted "+
				"outside of Terraform and PowerDNS reused its id. It was removed from state; a new key will be created on "+
				"the next apply, and the other key is left alone.", keyID, zone))
		resp.State.RemoveResource(ctx)
		return
	}

	data.setFromServer(zone, key)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *DNSSECKeyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state DNSSECKeyResourceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Everything but active and published replaces the key; key_type and
	// algorithm only reach here when spelled differently for the same key.
	zone, keyID := state.Zone.ValueString(), int(state.KeyID.ValueInt64())
	if !plan.Active.Equal(state.Active) || !plan.Published.Equal(state.Published) {
		if !r.setFlags(ctx, &resp.Diagnostics, state, plan.Active.ValueBool(), plan.Published.ValueBool()) {
			return
		}
	}

	keys, err := r.providerData.pdnsClient.ListCryptoKeys(ctx, zone)
	if handleClientError(&resp.Diagnostics, err) {
		return
	}
	key, ok := findCryptoKey(keys, keyID)
	if !ok {
		handleClientError(&resp.Diagnostics, &pdns_client.PDNSCryptoKeyNotFoundError{ZoneID: zone, KeyID: keyID})
		return
	}
	// Without a refresh (-refresh=false) the id can belong to another key
	// by now; taking over its attributes would contradict the plan.
	if otherKey(state, key) {
		addReplacedKeyError(&resp.Diagnostics, zone, keyID)
		return
	}

	plan.setFromServer(zone, key)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// setFlags changes active and published of the key in state and rectifies
// the zone. It returns false if that failed.
func (r *DNSSECKeyResource) setFlags(ctx context.Context, diags *diag.Diagnostics, state DNSSECKeyResourceModel, active, published bool) bool {
	client := r.providerData.pdnsClient
	zone, keyID := state.Zone.ValueString(), int(state.KeyID.ValueInt64())

	// Serialize with the other keys of the zone, so that the check for the
	// last active key sees their changes.
	unlock := r.providerData.lockZone(zone)
	defer unlock()

	keys, err := client.ListCryptoKeys(ctx, zone)
	if handleClientError(diags, err) {
		return false
	}
	key, ok := findCryptoKey(keys, keyID)
	if !ok {
		handleClientError(diags, &pdns_client.PDNSCryptoKeyNotFoundError{ZoneID: zone, KeyID: keyID})
		return false
	}
	if otherKey(state, key) {
		addReplacedKeyError(diags, zone, keyID)
		return false
	}

	if err := client.UpdateCryptoKey(ctx, zone, keyID, active, published); handleClientError(diags, err) {
		return false
	}
	if key.Active && !active && !otherActiveKey(keys, keyID) {
		diags.AddWarning("Zone no longer signed",
			fmt.Sprintf("DNSSEC key %d was the only active key of zone %q; with it deactivated, PowerDNS no longer signs the zone.", keyID, zone))
	}

	r.rectify(ctx, diags, zone)
	return true
}

func (r *DNSSECKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data DNSSECKeyResourceModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	client := r.providerData.pdnsClient
	zone, keyID := data.Zone.ValueString(), int(data.KeyID.ValueInt64())

	unlock := r.providerData.lockZone(zone)
	defer unlock()

	keys, err := client.ListCryptoKeys(ctx, zone)
	if isNotFound(err) {
		return
	}
	if handleClientError(&resp.Diagnostics, err) {
		return
	}
	key, ok := findCryptoKey(keys, keyID)
	if !ok {
		return
	}
	if otherKey(data, key) {
		resp.Diagnostics.AddWarning("DNSSEC key not deleted",
			fmt.Sprintf("The id %d in zone %q belongs to another DNSSEC key than the one in state (its DNSKEY differs), "+
				"so the key in state is already gone. The other key was not deleted.", keyID, zone))
		return
	}

	err = client.DeleteCryptoKey(ctx, zone, keyID)
	if isNotFound(err) {
		return
	}
	if handleClientError(&resp.Diagnostics, err) {
		return
	}
	if key.Active && !otherActiveKey(keys, keyID) {
		resp.Diagnostics.AddWarning("Zone no longer signed",
			fmt.Sprintf("DNSSEC key %d was the only active key of zone %q; with it deleted, PowerDNS no longer signs the zone.", keyID, zone))
	}

	r.rectify(ctx, &resp.Diagnostics, zone)
}

// ImportState imports a key by an id of the form <zone>/<key_id>. The key id
// is split off at the last "/", as a zone name can contain "/" (RFC 2317
// classless reverse zones such as 0/26.2.0.192.in-addr.arpa.). Like the
// other imports, zone gets a trailing dot if it lacks one.
func (r *DNSSECKeyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	zone, keyID, err := parseDNSSECKeyID(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("Expected an import ID in the form `<zone>/<key_id>` (e.g. `example.com./3`), got %q: %s.", req.ID, err))
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), dnssecKeyID(zone, keyID))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("zone"), zone)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("key_id"), int64(keyID))...)
}

func parseDNSSECKeyID(id string) (string, int, error) {
	zone, rawKeyID, ok := strings.CutLast(id, "/")
	if !ok {
		return "", 0, errors.New(`missing "/"`)
	}
	if zone == "" {
		return "", 0, errors.New("the zone is empty")
	}
	// Digits only: Atoi alone would accept a sign.
	if strings.ContainsFunc(rawKeyID, func(r rune) bool { return r < '0' || r > '9' }) {
		return "", 0, fmt.Errorf("the key id %q is not a non-negative integer", rawKeyID)
	}
	keyID, err := strconv.Atoi(rawKeyID)
	if err != nil {
		return "", 0, fmt.Errorf("the key id %q is not a non-negative integer", rawKeyID)
	}
	if !strings.HasSuffix(zone, ".") {
		zone += "."
	}
	return zone, keyID, nil
}

// rectify rectifies the zone after a key change, which PowerDNS does not do
// by itself. A failure is a warning: the key change is done, and an error
// would taint a newly created key, whose replacement would be worse.
func (r *DNSSECKeyResource) rectify(ctx context.Context, diags *diag.Diagnostics, zone string) {
	err := r.providerData.pdnsClient.RectifyZone(ctx, zone)
	if _, presigned := errors.AsType[*pdns_client.PDNSZonePresignedError](err); err == nil || presigned || isNotFound(err) {
		return
	}
	diags.AddWarning("Zone not rectified",
		fmt.Sprintf("The DNSSEC key of zone %q was changed, but rectifying the zone failed: %s. Until it is rectified "+
			"(e.g. with `pdnsutil zone rectify %s`), its NSEC/NSEC3 records can be wrong.", zone, err, zone))
}

func findCryptoKey(keys []pdns_client.CryptoKey, keyID int) (pdns_client.CryptoKey, bool) {
	i := slices.IndexFunc(keys, func(k pdns_client.CryptoKey) bool { return k.ID == keyID })
	if i < 0 {
		return pdns_client.CryptoKey{}, false
	}
	return keys[i], true
}

// otherKey reports whether the key on the server is another key than the
// one in state, which happens when the key was deleted and a backend that
// reuses ids (gsqlite3) gave its id to a new key. The DNSKEY identifies a
// key; it is unknown right after an import.
func otherKey(state DNSSECKeyResourceModel, key pdns_client.CryptoKey) bool {
	return state.DNSKey.ValueString() != "" && state.DNSKey.ValueString() != key.DNSKey
}

// addReplacedKeyError reports that the id of the key in state belongs to
// another key, which an update leaves alone.
func addReplacedKeyError(diags *diag.Diagnostics, zone string, keyID int) {
	diags.AddError("DNSSEC key replaced",
		fmt.Sprintf("The id %d in zone %q belongs to another DNSSEC key than the one in state (its DNSKEY differs); "+
			"it is not changed. Refresh the state to remove the deleted key.", keyID, zone))
}

// otherActiveKey reports whether the zone has an active key besides keyID.
func otherActiveKey(keys []pdns_client.CryptoKey, keyID int) bool {
	return slices.ContainsFunc(keys, func(k pdns_client.CryptoKey) bool { return k.Active && k.ID != keyID })
}
