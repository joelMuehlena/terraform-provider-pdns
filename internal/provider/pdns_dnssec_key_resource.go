package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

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
}

// dnssecKeyID is the id of the resource, <zone>/<key_id>.
func dnssecKeyID(zone string, keyID int) string {
	return zone + "/" + strconv.Itoa(keyID)
}

// setFromServer copies a key as PowerDNS returns it into the model. The
// user's spelling of algorithm and the choice between ksk and csk (which
// PowerDNS stores alike) are kept.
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

func dnssecKeyTypeReplaces(state, plan types.String) bool {
	return plan.IsUnknown() || dnssecKeyFlags(state.ValueString()) != dnssecKeyFlags(plan.ValueString())
}

func dnssecAlgorithmReplaces(state, plan types.String) bool {
	return plan.IsUnknown() || !sameDNSSECAlgorithm(state.ValueString(), plan.ValueString())
}

func (r *DNSSECKeyResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a DNSSEC key (cryptokey) of a zone. PowerDNS generates the key pair; the private key never " +
			"leaves PowerDNS through this resource and is not stored in state.\n\n" +
			"A zone is signed as soon as one of its keys is `active`. PowerDNS does not rectify a zone after key changes, " +
			"so the provider rectifies it after every create, update and delete (except for pre-signed zones).\n\n" +
			"**With `pdns_zone`:** leave `dnssec` of the zone unset and add `lifecycle { ignore_changes = [dnssec] }` to it. " +
			"PowerDNS reports a zone with an active key as `dnssec = true`; without `ignore_changes`, the next apply of the " +
			"zone sets `dnssec = false`, and PowerDNS then **deletes all keys of the zone**, including those managed by this " +
			"resource. Do not set `dnssec = true` either: PowerDNS then adds a default key of its own to a zone without an " +
			"active key.\n\n" +
			"Set `zone` from the zone resource (`zone = pdns_zone.example.name`), so that Terraform changes the zone " +
			"before its keys: a change of the zone's `kind` also sends `dnssec` as refreshed before the " +
			"apply, and `dnssec = false` sent after a key was activated in parallel deletes all keys.\n\n" +
			"**Replacement and deletion:** changing `zone`, `algorithm`, `bits` or between `zsk` and `ksk`/`csk` replaces " +
			"the key, and Terraform by default deletes the old key before it creates the new one, without waiting for any " +
			"TTL. If the old key is the zone's only active key, the zone is unsigned in between; if it is a KSK or CSK, " +
			"the DS record at the parent no longer matches the new key and validating resolvers fail to resolve the zone. " +
			"The provider warns at plan time when an active key would be replaced. Roll keys in stages instead (add the " +
			"new key, wait, switch `active`, wait, remove the old key), set `lifecycle { create_before_destroy = true }` " +
			"so that a replacement adds the new key first, and `lifecycle { prevent_destroy = true }` on keys whose DS " +
			"is at the parent.",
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
					"spelling of the same algorithm (e.g. `ecdsa256` and `ecdsap256sha256`) changes in place.",
					strings.Join(dnssecAlgorithmNames(), "`, `")),
				Required: true,
				PlanModifiers: []planmodifier.String{
					requiresReplaceUnlessAlgorithmAlias,
				},
				Validators: []validator.String{
					stringvalidator.OneOfCaseInsensitive(dnssecAlgorithmNames()...),
				},
			},
			"bits": schema.Int64Attribute{
				MarkdownDescription: "Size of the key in bits. Required for the RSA algorithms (1024 to 4096; use at least 2048, " +
					"or rather an ECDSA or EdDSA algorithm) and not allowed for the others, whose size is fixed: PowerDNS reports it here. Changing it " +
					"replaces the key.",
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
					"(`PUBLISH-CDS` zone metadata), otherwise empty.",
				ElementType: types.StringType,
				Computed:    true,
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

// ModifyPlan warns when an active key is about to be replaced. The
// attribute plan modifiers decide the replacement; this repeats their
// checks, as a resource's ModifyPlan does not see their result.
func (r *DNSSECKeyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}

	var state, plan DNSSECKeyResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !state.Active.ValueBool() {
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

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	zone := plan.Zone.ValueString()

	// Serialize with the other keys and the records of the zone, like
	// setFlags and Delete: their check for the last active key then sees
	// this key, and the rectify does not run alongside another write to the
	// zone (gpgsql fails concurrent writes of a zone with deadlocks).
	unlock := r.providerData.lockZone(zone)
	defer unlock()

	// The algorithm is always sent: PowerDNS has no default for a ZSK.
	created, err := r.providerData.pdnsClient.CreateCryptoKey(ctx, zone, pdns_client.CryptoKeyCreate{
		KeyType:   plan.KeyType.ValueString(),
		Active:    plan.Active.ValueBool(),
		Published: plan.Published.ValueBool(),
		Algorithm: plan.Algorithm.ValueString(),
		Bits:      int(plan.Bits.ValueInt64()),
	})
	if handleClientError(&resp.Diagnostics, err) {
		return
	}

	plan.setFromServer(zone, created)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)

	r.rectify(ctx, &resp.Diagnostics, zone)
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
