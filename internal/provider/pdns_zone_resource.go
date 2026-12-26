package provider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/boolvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/samber/lo"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

var (
	_ resource.Resource                = &ZoneResource{}
	_ resource.ResourceWithImportState = &ZoneResource{}
	_ resource.ResourceWithConfigure   = &ZoneResource{}

	_ resource.ResourceWithValidateConfig = &ZoneResource{}
	_ resource.ResourceWithModifyPlan     = &ZoneResource{}
)

func NewZoneResource() resource.Resource {
	return &ZoneResource{}
}

type ZoneResource struct {
	providerData *PDNSProviderData
}

type ZoneResourceModel struct {
	Nameservers types.List   `tfsdk:"nameservers"`
	Masters     types.List   `tfsdk:"masters"`
	Name        types.String `tfsdk:"name"`
	Serial      types.String `tfsdk:"serial"`
	Kind        types.String `tfsdk:"kind"`
	SOA         types.Object `tfsdk:"soa"`
	DNSSec      types.Bool   `tfsdk:"dnssec"`
	Nsec3Param  types.String `tfsdk:"nsec3param"`
	Nsec3Narrow types.Bool   `tfsdk:"nsec3narrow"`
	APIRectify  types.Bool   `tfsdk:"api_rectify"`
	// PublishCDS and PublishCDNSKEY are the PUBLISH-CDS and PUBLISH-CDNSKEY
	// metadata, null while not managed (see readCDSSettings).
	PublishCDS     types.Set    `tfsdk:"publish_cds"`
	PublishCDNSKEY types.String `tfsdk:"publish_cdnskey"`
	// TTL is the TTL of the SOA, NS and glue rrsets.
	TTL types.Int64 `tfsdk:"ttl"`
	// LockDNSUpdate keeps the dnsupdate lock placeholder in the zone.
	LockDNSUpdate types.Bool `tfsdk:"lock_dnsupdate"`
}

// Nameserver is a nameserver of the zone. Its glue addresses are either the
// single Address or the Addresses (at most one of them is set, see
// glueAddresses).
type Nameserver struct {
	Address   *string  `tfsdk:"address"`
	Addresses []string `tfsdk:"addresses"`
	Hostname  string   `tfsdk:"hostname"`
}

type SOA struct {
	RName        string `tfsdk:"rname"`
	Refresh      int64  `tfsdk:"refresh"`
	Retry        int64  `tfsdk:"retry"`
	Expire       int64  `tfsdk:"expire"`
	TTL          int64  `tfsdk:"ttl"`
	CreateRecord bool   `tfsdk:"create_record"`
}

type SOAModel struct {
	RName        types.String `tfsdk:"rname"`
	Refresh      types.Int64  `tfsdk:"refresh"`
	Retry        types.Int64  `tfsdk:"retry"`
	Expire       types.Int64  `tfsdk:"expire"`
	TTL          types.Int64  `tfsdk:"ttl"`
	CreateRecord types.Bool   `tfsdk:"create_record"`
}

func SOAToSOAModel(s SOA) SOAModel {
	return SOAModel{
		RName:        types.StringValue(s.RName),
		Refresh:      types.Int64Value(s.Refresh),
		Retry:        types.Int64Value(s.Retry),
		Expire:       types.Int64Value(s.Expire),
		TTL:          types.Int64Value(s.TTL),
		CreateRecord: types.BoolValue(s.CreateRecord),
	}
}

func (m SOAModel) AttributeTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"rname":         types.StringType,
		"refresh":       types.Int64Type,
		"retry":         types.Int64Type,
		"expire":        types.Int64Type,
		"ttl":           types.Int64Type,
		"create_record": types.BoolType,
	}
}

func (r *ZoneResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_zone"
}

// ipAddressValidator validates the address of a nameserver: an IPv4 or IPv6
// address in a form PowerDNS accepts as A or AAAA content. It rejects
// hostnames (also ones made of hex digits only, like "cafe"), IPv6 zones
// ("fe80::1%eth0") and IPv4-mapped IPv6 addresses ("::ffff:192.0.2.1"),
// which would be written as A record.
type ipAddressValidator struct{}

func (v ipAddressValidator) Description(context.Context) string {
	return "must be an IPv4 or IPv6 address"
}

func (v ipAddressValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v ipAddressValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	address := req.ConfigValue.ValueString()

	var problem string
	switch addr, err := netip.ParseAddr(address); {
	case err != nil:
		problem = "it is not an IPv4 or IPv6 address"
	case addr.Zone() != "":
		problem = "IPv6 zones are not supported"
	case addr.Is4In6():
		problem = fmt.Sprintf("it is an IPv4-mapped IPv6 address, use the IPv4 address %s", addr.Unmap())
	default:
		return
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Invalid IP address",
		fmt.Sprintf("%q is not a valid nameserver address: %s.", address, problem))
}

// addressDeprecation is the deprecation message of the nameserver address.
const addressDeprecation = "Use addresses instead. address will be removed in a future major version."

// distinctIPAddressesValidator rejects addresses that list one IP address
// twice in different spellings ("2001:db8::1" and "2001:DB8:0::1"): the set
// keeps both, but they are one record of the glue rrset.
type distinctIPAddressesValidator struct{}

func (v distinctIPAddressesValidator) Description(context.Context) string {
	return "must not list an IP address more than once"
}

func (v distinctIPAddressesValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v distinctIPAddressesValidator) ValidateSet(_ context.Context, req validator.SetRequest, resp *validator.SetResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	seen := map[netip.Addr]string{}
	for _, element := range req.ConfigValue.Elements() {
		address, ok := element.(types.String)
		if !ok || address.IsNull() || address.IsUnknown() {
			continue
		}
		addr, err := netip.ParseAddr(address.ValueString())
		if err != nil {
			continue // reported by ipAddressValidator
		}
		if other, dup := seen[addr]; dup {
			resp.Diagnostics.AddAttributeError(req.Path, "Duplicate IP address",
				fmt.Sprintf("%q and %q are the same IP address. List each address only once.", other, address.ValueString()))
			continue
		}
		seen[addr] = address.ValueString()
	}
}

func (r *ZoneResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a PowerDNS DNS zone, including its SOA and nameserver (NS) records.\n\n" +
			"**Dynamic updates:** unless the server runs with `dnsupdate-require-tsig=yes` (PowerDNS 5.0+), a zone without dnsupdate keys " +
			"accepts unsigned updates from `allow-dnsupdate-from`. Set that option, or `lock_dnsupdate = true` on older servers.\n\n" +
			"**DNSSEC:** sign the zone either with `dnssec = true` (PowerDNS's default keys) or with `pdns_dnssec_key` resources, " +
			"not both. `dnssec`, `nsec3param`, `nsec3narrow` and `api_rectify` are only changed while they are set; unset, they " +
			"report the zone's state. **`dnssec = false` deletes all keys of the zone.** Before DNSSEC key support, `dnssec` " +
			"defaulted to `false`; configurations without it now leave the zone's DNSSEC state alone. Earlier examples set " +
			"`dnssec = false`: remove it from zones signed with `pdns_dnssec_key` or outside Terraform (the apply fails " +
			"while it would delete keys the provider did not add, see `dnssec`). See the [DNSSEC guide](../guides/dnssec.md).\n\n" +
			"**CDS/CDNSKEY:** `publish_cds` and `publish_cdnskey` publish the records a parent that scans for them uses to " +
			"update the zone's DS records (e.g. in a KSK rollover, see the DNSSEC guide). They are only changed and reported while set; removing " +
			"them from the configuration removes the metadata.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				MarkdownDescription: "The Name of the zone to be created. Must end with a dot",
				Required:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(regexp.MustCompile(`\.$`), "Name must end with a dot"),
				},
			},
			"serial": schema.StringAttribute{
				MarkdownDescription: "The serial of the zone",
				Optional:            false,
				Required:            false,
				Computed:            true,
			},
			"dnssec": schema.BoolAttribute{
				MarkdownDescription: "Whether the zone is DNSSEC signed. PowerDNS reports a zone as signed while it has at least one " +
					"active key (or is pre-signed). When not set, the provider does not change the zone's DNSSEC state and only reports it: " +
					"set it to manage the zone's keys through PowerDNS's defaults, leave it unset when the keys are managed with " +
					"`pdns_dnssec_key` or outside Terraform. See the [DNSSEC guide](../guides/dnssec.md).\n\n" +
					"`true`: on a zone without an active key, PowerDNS adds its default keys (`default-ksk-algorithm`, " +
					"`default-zsk-algorithm`; by default one active ECDSA P-256 key, reported as CSK), also when the zone has " +
					"inactive keys. On a zone that has an active key, nothing changes.\n\n" +
					"`false`: PowerDNS **deletes all keys of the zone, irreversibly** (their private keys are lost, also those of " +
					"keys managed by `pdns_dnssec_key`) and switches it to NSEC. The provider warns at plan time when this deletes keys. " +
					"If the parent has a DS record for the zone, remove it and wait for its TTL first, or validating resolvers fail " +
					"to resolve the zone. The apply fails instead (before it changes the zone; the plan warns) if the zone is signed but the " +
					"provider did not apply `dnssec = true` to it (its keys come from `pdns_dnssec_key`, `pdnsutil`, or from before " +
					"an import or a provider upgrade): " +
					"remove `dnssec` then, or, to unsign the zone deliberately, apply `dnssec = true` once (an update that changes " +
					"nothing but the serial in the plan) and then `false`.\n\n" +
					"Removing `dnssec` from the configuration leaves the zone as it is. Provider versions before DNSSEC key " +
					"support defaulted it to `false`, which deleted the keys of a zone signed outside Terraform on the next apply.",
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"nsec3param": schema.StringAttribute{
				MarkdownDescription: "The NSEC3 parameters of the zone, `\"<algorithm> <flags> <iterations> <salt>\"`, or `\"\"` for NSEC. " +
					"The algorithm must be `1` (SHA-1), the flags `0` or `1` (opt-out), the salt hex digits or `-` for none. " +
					"Use `\"1 0 0 -\"`: RFC 9276 recommends no additional iterations and no salt, they add work but no protection " +
					"against zone walking, validating resolvers may treat zones with many iterations as insecure, and PowerDNS " +
					"refuses more than its `max-nsec3-iterations` (default 100). The provider warns about iterations or a salt.\n\n" +
					"NSEC3 needs a signed zone: PowerDNS refuses `nsec3param` for a zone without an active key. Set it together " +
					"with `dnssec = true` (also when creating the zone), or, with keys managed by `pdns_dnssec_key`, add it once a " +
					"key of the zone is active (in a later apply: the keys are created after the zone). PowerDNS reports `\"\"` " +
					"for unsigned zones, and `dnssec = false` (and `dnssec = true` on an unsigned zone without `nsec3param`) " +
					"switches the zone to NSEC.\n\n" +
					"Do not switch between NSEC and NSEC3 on zones signed with the algorithms 5, 6 or 7 (RSASHA1, " +
					"DSA-NSEC3-SHA1, RSASHA1-NSEC3-SHA1): resolvers fail to validate the zone during the switch.\n\n" +
					"When not set, the provider does not change it and only reports it.",
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.String{
					nsec3ParamValidator{},
				},
			},
			"nsec3narrow": schema.BoolAttribute{
				MarkdownDescription: "Serve NSEC3 in narrow mode (white lies, computed on the fly, no NSEC3 records in the backend). " +
					"Only with `nsec3param`, and `true` only with NSEC3 (a non-empty `nsec3param`); it defaults to `false` when " +
					"`nsec3param` is set.",
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.Bool{
					boolvalidator.AlsoRequires(path.MatchRoot("nsec3param")),
				},
			},
			"api_rectify": schema.BoolAttribute{
				MarkdownDescription: "Whether PowerDNS rectifies the zone (the ordername and auth fields DNSSEC needs) after every " +
					"change through the API, the zone's `API-RECTIFY` metadata. When not set, the provider does not change it and " +
					"only reports it: `null` when the metadata is not set, in which case the server setting `default-api-rectify` " +
					"applies, which is `yes` by default. Removing it from the configuration leaves the metadata as it is.\n\n" +
					"Keep it `true` (or unset, with the default `default-api-rectify`) on signed zones: with `false`, changes of " +
					"`pdns_record` and other API writes no longer rectify the zone, its NSEC/NSEC3 records go stale and validating " +
					"resolvers can get bogus answers for the zone, until it is rectified (`pdnsutil zone rectify`). The provider " +
					"warns at plan time when `api_rectify = false` is set for a signed zone.",
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Bool{
					keepStateForUnknown{},
				},
			},
			"publish_cds": schema.SetAttribute{
				MarkdownDescription: "Publish CDS records (RFC 7344) at the zone apex, the zone's `PUBLISH-CDS` metadata: the DS " +
					"digest types to publish them with, `\"2\"` (SHA-256, recommended), `\"4\"` (SHA-384) or `\"1\"` (SHA-1, " +
					"deprecated, the provider warns). A parent that scans for CDS records (RFC 7344, RFC 8078) then updates the " +
					"zone's DS records from them, for example during a KSK rollover. PowerDNS publishes a CDS record per digest " +
					"type for each **published** KSK and CSK of the zone (also inactive ones, see `pdns_dnssec_key`); their " +
					"`cds` attribute lists them (PowerDNS 5.x lists only the SHA-256 and SHA-384 ones), after the next refresh.\n\n" +
					"`[\"0\"]` publishes the CDS record `0 0 0 00` instead, which asks the parent to delete the DS records " +
					"(RFC 8078), before unsigning the zone. It cannot be combined with digest types. `[]` publishes no CDS " +
					"records, also if the server sets `default-publish-cds`.\n\n" +
					"When not set, the provider does not change the metadata and does not report it. Removing it from the " +
					"configuration removes the metadata, the server's `default-publish-cds` (none by default) then applies. " +
					"After an import it is null: the first apply that sets it writes the metadata again.\n\n" +
					"PowerDNS also accepts the metadata for a zone that is not signed. CDS records of a zone that is not signed " +
					"are not signed either, and parents ignore them. DNS answers of the server can be cached for up to its " +
					"`cache-ttl` (20 seconds by default) after a change.",
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.Set{
					setvalidator.ValueStringsAre(stringvalidator.OneOf(cdsDigestTypes...)),
					cdsDeleteAloneValidator{},
				},
			},
			"publish_cdnskey": schema.StringAttribute{
				MarkdownDescription: "Publish CDNSKEY records (RFC 7344) at the zone apex, the zone's `PUBLISH-CDNSKEY` metadata. " +
					"`\"1\"`: a CDNSKEY record for each **published** KSK and CSK of the zone (also inactive ones). " +
					"`\"0\"`: the CDNSKEY record `0 3 0 AA==`, which asks the parent to delete the DS records (RFC 8078). " +
					"`\"\"`: no CDNSKEY records, also if the server sets `default-publish-cdnskey`. A string like the " +
					"metadata rather than a bool, as both a value that publishes the keys and one that deletes the DS records " +
					"are needed. Publish the same as `publish_cds` (both `\"0\"` or neither): the provider warns otherwise.\n\n" +
					"When not set, the provider does not change the metadata and does not report it. Removing it from the " +
					"configuration removes the metadata, the server's `default-publish-cdnskey` (none by default) then " +
					"applies. The notes of `publish_cds` on imports, unsigned zones and caching apply as well.",
				Optional: true,
				Validators: []validator.String{
					stringvalidator.OneOf("1", "0", ""),
				},
			},
			"nameservers": schema.ListNestedAttribute{
				MarkdownDescription: "The nameservers of the Zone. Each nameserver can only be listed once (hostnames are compared fully qualified and case-insensitively). " +
					"Nameservers inside the zone can have glue records, set with `addresses`: one or several addresses, e.g. an IPv4 and an IPv6 address (dual-stack glue).",
				Required: true,
				Validators: []validator.List{
					listvalidator.SizeAtLeast(1),
				},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"hostname": schema.StringAttribute{
							Required:    true,
							Description: "The hostname of the nameservers. Will be suffixed with the zone name if not ending with an explicit '.'. Use the fully qualified name (e.g. \"example.com.\") for the zone apex; \"@\" and empty names are rejected.",
							Validators: []validator.String{
								dnsNameValidator{},
							},
						},
						"address": schema.StringAttribute{
							Optional:           true,
							DeprecationMessage: addressDeprecation,
							Description: "**Deprecated:** use `addresses` instead (`addresses = [\"192.0.2.1\"]`); `address` will be removed in a future major version. " +
								"Switching from `address` to `addresses` with the same address keeps the glue record. " +
								"The IP Address of the nameserver. The provider manages it as the A (IPv4) or AAAA (IPv6) glue record at the hostname, holding exactly this address, so it can only be set for nameservers inside the zone. If that record is changed, extended or removed outside of Terraform, the next plan shows the difference and the apply restores it. A record of the other family at the hostname is not managed.",
							Validators: []validator.String{
								ipAddressValidator{},
							},
						},
						"addresses": schema.SetAttribute{
							Optional:    true,
							ElementType: types.StringType,
							Description: "The IP addresses of the nameserver (glue), e.g. an IPv4 and an IPv6 address for dual-stack glue; conflicts with the deprecated `address`. " +
								"The provider manages them as the A record (all IPv4 addresses) and the AAAA record (all IPv6 addresses) at the hostname, " +
								"holding exactly these addresses: a record of a family without addresses is deleted. They can only be set for " +
								"nameservers inside the zone, and records changed, extended or removed outside of Terraform show as difference in the next plan " +
								"and are restored by the apply. Each address can only be listed once (also in another spelling of an IPv6 address). " +
								"Switching between `address` and `addresses` with the same address keeps the glue record. " +
								"On import, the glue records of a nameserver inside the zone are always imported as `addresses`, also a single one.",
							Validators: []validator.Set{
								setvalidator.SizeAtLeast(1),
								setvalidator.ValueStringsAre(ipAddressValidator{}),
								distinctIPAddressesValidator{},
								setvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("address")),
							},
						},
					},
				},
			},
			"ttl": schema.Int64Attribute{
				MarkdownDescription: "The TTL (in seconds) of the records the provider writes for the zone: the SOA record, the NS records " +
					"at the zone apex and the A/AAAA (glue) records of the nameservers with `addresses` (or the deprecated `address`). Changes are applied in place. " +
					"It is read back from the SOA record (from the NS records with `soa.create_record = false`). Not to be confused with " +
					"`soa.ttl`, the negative caching TTL. Defaults to `" + strconv.Itoa(defaultZoneTTL) + "`.",
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(defaultZoneTTL),
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
				},
			},
			"kind": schema.StringAttribute{
				MarkdownDescription: "The zone kind. One of `Native`, `Master`, `Slave`, `Producer` or `Consumer`. Defaults to `Native`.",
				Optional:            true,
				Default:             stringdefault.StaticString("Native"),
				Computed:            true,
				Validators: []validator.String{
					stringvalidator.OneOf("Native", "Master", "Slave", "Producer", "Consumer"),
				},
			},
			"lock_dnsupdate": schema.BoolAttribute{
				MarkdownDescription: "Refuse unsigned RFC2136 dynamic updates for this zone, for servers without `dnsupdate-require-tsig`. " +
					"By default PowerDNS only requires a signature while the zone's `TSIG-ALLOW-DNSUPDATE` metadata lists a key; while it is " +
					"empty (a new zone, or after the last dnsupdate key was removed), unsigned updates from addresses permitted by " +
					"`allow-dnsupdate-from` are accepted. With `true`, the provider keeps the placeholder `" + dnsupdateLockKey + "` in that list, " +
					"so only updates signed by keys attached with `pdns_zone_tsig_key` (`dnsupdate = true`) are accepted, and none while no key " +
					"is attached. New zones are then created as `Slave` (which does not apply updates), locked and only then switched to their " +
					"`kind`, so they never accept unlocked updates. Setting it to `false` removes the placeholder.\n\n" +
					"On PowerDNS 5.0 and later, prefer the server setting `dnsupdate-require-tsig=yes`: it refuses every update that is not " +
					"signed by a key listed for the zone, for all zones and from the moment they exist, so this lock is not needed. " +
					"Use the lock on 4.9 (which does not have the setting) or where the server configuration cannot be changed. " +
					"The setting applies to every zone of the server; for per-zone control, also on 5.0+, leave `dnsupdate-require-tsig` " +
					"off and set `lock_dnsupdate = true` only on the zones that must refuse unsigned updates. " +
					"The placeholder is not a real key: never create a TSIG key named `pdns-provider-dnsupdate-locked` outside the provider " +
					"(with `pdnsutil` or the API), as it would be allowed to perform dynamic updates of every zone with `lock_dnsupdate = true`. " +
					"Defaults to `false`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
			},
			"masters": schema.ListAttribute{
				MarkdownDescription: "The primaries the zone is transferred from, as IP addresses with an optional port " +
					"(`192.0.2.1`, `2001:db8::1`, `192.0.2.1:5300` or `[2001:db8::1]:5300`). Only valid for `kind = \"Slave\"` " +
					"or `\"Consumer\"`; such zones are created with their primaries directly, also with `lock_dnsupdate = true` " +
					"(the temporary `Slave` of a locked create is only used for the other kinds and has no primaries). " +
					"Changes are applied in place.",
				Optional:    true,
				ElementType: types.StringType,
			},
			"soa": schema.SingleNestedAttribute{
				MarkdownDescription: "The Start Of Authority (SOA) record parameters for the zone.",
				Required:            true,
				Attributes: map[string]schema.Attribute{
					"create_record": schema.BoolAttribute{
						Description: "If set to false the provider will not create the SOA record",
						Default:     booldefault.StaticBool(true),
						Optional:    true,
						Computed:    true,
					},
					"rname": schema.StringAttribute{
						Required:    true,
						Description: "The RName of the SOA record. Represents the administrator's email address. It will be suffixed with the zone name unless ending with an explicit '.'. Write the address as DNS name: \"hostmaster@example.com\" is \"hostmaster.example.com.\" (dots in the part before the \"@\" are escaped, e.g. \"john\\\\.doe.example.com.\"). \"@\" and empty names are rejected.",
						Validators: []validator.String{
							dnsNameValidator{},
							rnameValidator{},
						},
					},
					"refresh": schema.Int64Attribute{
						Description: "The length of time (in seconds) secondary servers should wait before asking primary servers for the SOA record to see if it has been updated.",
						Optional:    true,
						Default:     int64default.StaticInt64(defaultSOARefresh),
						Computed:    true,
					},
					"retry": schema.Int64Attribute{
						Description: "The length of time a server should wait for asking an unresponsive primary nameserver for an update again.",
						Optional:    true,
						Default:     int64default.StaticInt64(defaultSOARetry),
						Computed:    true,
					},
					"expire": schema.Int64Attribute{
						Description: "If a secondary server does not get a response from the primary server for this amount of time, it should stop responding to queries for the zone.",
						Optional:    true,
						Default:     int64default.StaticInt64(defaultSOAExpire),
						Computed:    true,
					},
					"ttl": schema.Int64Attribute{
						Description: "The MINIMUM field of the SOA record: the TTL (in seconds) resolvers cache negative answers (NXDOMAIN, NODATA) of the zone for (RFC 2308). It is not the TTL of the records; see the zone's `ttl` for that.",
						Optional:    true,
						Default:     int64default.StaticInt64(defaultSOATTL),
						Computed:    true,
					},
				},
			},
		},
	}
}

func (r *ZoneResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data ZoneResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(validateMasters(data)...)
	resp.Diagnostics.Append(validateNameserverAddresses(data)...)
	resp.Diagnostics.Append(validateUniqueNameservers(data)...)
	resp.Diagnostics.Append(validateDNSSECSettings(data)...)
	resp.Diagnostics.Append(validateCDSSettings(data)...)
}

// validateDNSSECSettings rejects NSEC3 settings PowerDNS refuses or ignores:
// NSEC3 on a zone that is to be unsigned (422 "zone is not DNSSEC secured",
// after the keys are deleted), and narrow mode without NSEC3, which
// PowerDNS ignores.
func validateDNSSECSettings(data ZoneResourceModel) diag.Diagnostics {
	var diags diag.Diagnostics
	param := data.Nsec3Param
	nsec3 := !param.IsNull() && !param.IsUnknown() && param.ValueString() != ""
	if nsec3 && !data.DNSSec.IsUnknown() && !data.DNSSec.IsNull() && !data.DNSSec.ValueBool() {
		diags.AddAttributeError(path.Root("nsec3param"), "NSEC3 on an unsigned zone",
			"nsec3param can only be set on a signed zone, not with dnssec = false. Remove nsec3param or set it to \"\" (NSEC).")
	}
	if !param.IsNull() && !param.IsUnknown() && param.ValueString() == "" && data.Nsec3Narrow.ValueBool() {
		diags.AddAttributeError(path.Root("nsec3narrow"), "Narrow mode without NSEC3",
			"nsec3narrow = true only applies to NSEC3, but nsec3param is \"\" (NSEC). Set nsec3param, or remove nsec3narrow.")
	}
	return diags
}

// validateUniqueNameservers rejects nameservers listed more than once, in
// any spelling of their hostname ("ns1", "ns1.example.com.", "NS1"): the NS
// rrset cannot hold a record twice (PowerDNS fails the apply with 422
// "Duplicate record"), and its glue records would be written twice. Several
// glue addresses of one nameserver are listed in its addresses instead.
func validateUniqueNameservers(data ZoneResourceModel) diag.Diagnostics {
	var diags diag.Diagnostics
	if data.Name.IsNull() || data.Name.IsUnknown() {
		return diags
	}
	zone := data.Name.ValueString()

	first := map[string]int{}
	for i, element := range data.Nameservers.Elements() {
		nameserver, ok := element.(types.Object)
		if !ok || nameserver.IsNull() || nameserver.IsUnknown() {
			continue
		}
		hostname, _ := nameserver.Attributes()["hostname"].(types.String)
		if hostname.IsNull() || hostname.IsUnknown() {
			continue
		}
		key := nameserverKey(hostname.ValueString(), zone)
		j, seen := first[key]
		if !seen {
			first[key] = i
			continue
		}
		diags.AddAttributeError(path.Root("nameservers").AtListIndex(i).AtName("hostname"), "Duplicate nameserver",
			fmt.Sprintf("The nameserver %s is listed more than once (at index %d and %d). Each nameserver can only be listed once; "+
				"for a nameserver with several glue addresses, e.g. an IPv4 and an IPv6 address (dual-stack glue), list them in its addresses.",
				fqdn(hostname.ValueString(), zone), j, i))
	}
	return diags
}

// validateNameserverAddresses rejects addresses (address or addresses) of
// nameservers outside the zone: their glue A/AAAA records would be out of
// zone, which PowerDNS refuses.
func validateNameserverAddresses(data ZoneResourceModel) diag.Diagnostics {
	var diags diag.Diagnostics
	if data.Name.IsNull() || data.Name.IsUnknown() {
		return diags
	}
	zone := data.Name.ValueString()

	for i, element := range data.Nameservers.Elements() {
		nameserver, ok := element.(types.Object)
		if !ok || nameserver.IsNull() || nameserver.IsUnknown() {
			continue
		}
		hostname, _ := nameserver.Attributes()["hostname"].(types.String)
		if hostname.IsNull() || hostname.IsUnknown() {
			continue
		}
		host := fqdn(hostname.ValueString(), zone)
		if inZone(host, zone) {
			continue
		}
		address, _ := nameserver.Attributes()["address"].(types.String)
		addresses, _ := nameserver.Attributes()["addresses"].(types.Set)
		for _, attribute := range []struct {
			name string
			set  bool
		}{
			{"address", !address.IsNull() && !address.IsUnknown()},
			{"addresses", !addresses.IsNull() && !addresses.IsUnknown()},
		} {
			if !attribute.set {
				continue
			}
			name := attribute.name
			diags.AddAttributeError(path.Root("nameservers").AtListIndex(i).AtName(name), "Nameserver address outside the zone",
				fmt.Sprintf("The nameserver %s is not inside the zone %s, so the zone cannot hold its A/AAAA (glue) records and PowerDNS "+
					"rejects them as out of zone. Remove %s and manage the records in the zone that contains %s.", host, zone, name, host))
		}
	}
	return diags
}

// inZone reports whether the fully qualified name is the zone apex or below it.
func inZone(name, zone string) bool {
	name, zone = strings.ToLower(name), strings.ToLower(zone)
	return name == zone || strings.HasSuffix(name, "."+zone)
}

// validateMasters checks that masters is only set for secondary zones and
// only lists IP addresses with an optional port.
func validateMasters(data ZoneResourceModel) diag.Diagnostics {
	var diags diag.Diagnostics
	if data.Masters.IsNull() || data.Masters.IsUnknown() {
		return diags
	}

	kind := data.Kind.ValueString()
	if data.Kind.IsNull() {
		kind = "Native"
	}
	if !data.Kind.IsUnknown() && !isSecondaryKind(kind) {
		diags.AddAttributeError(path.Root("masters"), "masters requires a secondary zone",
			fmt.Sprintf("masters lists the primaries a zone is transferred from and can only be set for zones of kind Slave or Consumer, not %s.", kind))
	}

	for i, element := range data.Masters.Elements() {
		primary, ok := element.(types.String)
		if !ok || primary.IsNull() || primary.IsUnknown() {
			continue
		}
		if _, ok := canonicalPrimary(primary.ValueString()); !ok {
			diags.AddAttributeError(path.Root("masters").AtListIndex(i), "Invalid primary",
				fmt.Sprintf("%q is not an IP address with an optional port, such as 192.0.2.1, 2001:db8::1, 192.0.2.1:5300 or [2001:db8::1]:5300.", primary.ValueString()))
		}
	}
	return diags
}

// ModifyPlan plans what PowerDNS does to the NSEC3 settings when DNSSEC is
// switched (both directions reset the zone to NSEC unless nsec3param is
// configured, and nsec3narrow follows a configured nsec3param), refuses
// NSEC3 parameters for a new zone that is not signed (and warns about them
// for an existing one, which Update refuses), and warns when dnssec deletes
// or adds keys.
func (r *ZoneResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	applied, diags := appliedDNSSEC(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	r.modifyPlan(ctx, req, resp, applied)
}

// modifyPlan is ModifyPlan with the private state already read: applied
// reports whether the provider applied dnssec = true last (appliedDNSSEC).
func (r *ZoneResource) modifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse, applied bool) {
	var config ZoneResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if known(config.Nsec3Param) && config.Nsec3Narrow.IsNull() {
		// Sent without nsec3narrow, PowerDNS sets it to false.
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("nsec3narrow"), false)...)
	}
	nsec3 := known(config.Nsec3Param) && config.Nsec3Param.ValueString() != ""

	if req.State.Raw.IsNull() {
		warnUnrectifiedSigned(config, types.BoolNull(), &resp.Diagnostics)
		// A new zone has no keys, so NSEC3 needs dnssec = true.
		if nsec3 && !config.DNSSec.IsUnknown() && !config.DNSSec.ValueBool() {
			resp.Diagnostics.AddAttributeError(path.Root("nsec3param"), "NSEC3 on an unsigned zone", nsec3NeedsSignedZone)
		}
		return
	}

	var state ZoneResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if !planSignedElsewhere(ctx, state, config, applied, resp) {
		return
	}
	warnUnrectifiedSigned(config, state.DNSSec, &resp.Diagnostics)

	switching := known(config.DNSSec) && known(state.DNSSec) && config.DNSSec.ValueBool() != state.DNSSec.ValueBool()
	if switching && config.Nsec3Param.IsNull() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("nsec3param"), "")...)
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("nsec3narrow"), false)...)
	}

	// Only a warning, like dnssec = false in planSignedElsewhere, so that the
	// plan of the refresh before a destroy does not fail; Update refuses it.
	if nsec3OnUnsignedZone(state, config) {
		resp.Diagnostics.AddAttributeWarning(path.Root("nsec3param"), "NSEC3 on an unsigned zone",
			fmt.Sprintf("Applying this plan fails before it changes the zone. %s", nsec3OnUnsignedZoneDetail(state)))
	}

	if switching {
		r.warnDNSSECSwitch(ctx, state.Name.ValueString(), config.DNSSec.ValueBool(), &resp.Diagnostics)
	}

	if config.DNSSec.IsUnknown() && known(state.DNSSec) {
		planUnknownDNSSEC(ctx, state, config, resp)
	}
}

// planSignedElsewhere plans dnssec for a signed zone the provider did not
// apply dnssec = true to (see appliedDNSSEC): dnssec = false is refused by
// Update (checkUpdateAtApply), and dnssec = true, which changes nothing on
// the server, plans an update that records it (setAppliedDNSSEC), so that a
// later dnssec = false unsigns the zone as asked. The serial is computed, so
// that update shows as a change of it. It returns false if the apply will
// refuse dnssec = false.
//
// The plan only warns about dnssec = false: Terraform also plans the
// configuration in the refresh before a destroy, where an error would refuse
// the destroy, and ModifyPlan cannot tell that plan apart.
func planSignedElsewhere(ctx context.Context, state, config ZoneResourceModel, applied bool, resp *resource.ModifyPlanResponse) bool {
	if unsignsElsewhere(state, config, applied) {
		resp.Diagnostics.AddAttributeWarning(path.Root("dnssec"), dnssecSignedElsewhereSummary,
			fmt.Sprintf("Applying this plan fails before it changes the zone. "+dnssecSignedElsewhere, state.Name.ValueString()))
		return false
	}
	if !applied && known(config.DNSSec) && config.DNSSec.ValueBool() && known(state.DNSSec) && state.DNSSec.ValueBool() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("serial"), types.StringUnknown())...)
	}
	return true
}

// checkUpdateAtApply refuses an update that the plan only warns about (see
// planSignedElsewhere): dnssec = false for a signed zone the provider did
// not apply dnssec = true to (unsignsElsewhere), with the private state the
// plan left, and NSEC3 for a zone that stays unsigned (nsec3OnUnsignedZone).
// It runs before the update writes anything.
func checkUpdateAtApply(ctx context.Context, private privateData, state, config ZoneResourceModel) diag.Diagnostics {
	applied, diags := appliedDNSSEC(ctx, private)
	if unsignsElsewhere(state, config, applied) {
		diags.AddAttributeError(path.Root("dnssec"), dnssecSignedElsewhereSummary,
			fmt.Sprintf(dnssecSignedElsewhere, state.Name.ValueString()))
	}
	if nsec3OnUnsignedZone(state, config) {
		diags.AddAttributeError(path.Root("nsec3param"), "NSEC3 on an unsigned zone", nsec3OnUnsignedZoneDetail(state))
	}
	return diags
}

// unsignsElsewhere reports whether config sets dnssec = false for a signed
// zone the provider did not apply dnssec = true to.
func unsignsElsewhere(state, config ZoneResourceModel, applied bool) bool {
	return !applied && known(config.DNSSec) && !config.DNSSec.ValueBool() && known(state.DNSSec) && state.DNSSec.ValueBool()
}

// warnUnrectifiedSigned warns about api_rectify = false for a zone that is
// or will be signed: PowerDNS then does not rectify the zone after API
// writes such as pdns_record changes, so its NSEC/NSEC3 records and
// ordernames go stale and validating resolvers get bogus denials of
// existence. stateDNSSEC is the refreshed dnssec of an existing zone, true
// while any key is active (also keys of pdns_dnssec_key), null for a new
// zone. It needs no request.
func warnUnrectifiedSigned(config ZoneResourceModel, stateDNSSEC types.Bool, diags *diag.Diagnostics) {
	if !known(config.APIRectify) || config.APIRectify.ValueBool() {
		return
	}
	// A configured dnssec decides; unset, the zone stays as it is.
	signed := stateDNSSEC
	if known(config.DNSSec) {
		signed = config.DNSSec
	}
	if !known(signed) || !signed.ValueBool() {
		return
	}
	diags.AddAttributeWarning(path.Root("api_rectify"), "Signed zone without API rectify",
		fmt.Sprintf("With api_rectify = false, PowerDNS does not rectify the signed zone %s after changes through the API, "+
			"e.g. of pdns_record resources. Its NSEC or NSEC3 records then no longer match the records of the zone, and "+
			"validating resolvers can get bogus answers until the zone is rectified (pdnsutil zone rectify). Set "+
			"api_rectify = true, or remove it if the server's default-api-rectify is yes (the default), unless the zone "+
			"is rectified after every change.", config.Name.ValueString()))
}

// privateDNSSECKey is the key of the resource's private state that holds
// the dnssec value the provider last applied (see setAppliedDNSSEC).
const privateDNSSECKey = "dnssec_applied"

// dnssecSignedElsewhereSummary is the summary of the diagnostics about
// dnssec = false for a zone the provider did not sign.
const dnssecSignedElsewhereSummary = "dnssec = false would delete keys it did not add"

// dnssecSignedElsewhere explains why Update refuses dnssec = false for a
// zone that the provider did not sign, with the zone name as argument.
const dnssecSignedElsewhere = "The zone %s is signed, but dnssec = true was not applied to it by this provider: its active DNSSEC keys " +
	"were added in another way, e.g. by pdns_dnssec_key resources, pdnsutil, or before the zone was imported or the provider " +
	"was upgraded (or the zone is pre-signed). With dnssec = false, PowerDNS would delete all of them irreversibly. Keys managed by pdns_dnssec_key would " +
	"then be created again on the next apply, with new key material that no longer matches the DS record at the parent, " +
	"so validating resolvers would fail to resolve the zone, and the same would happen on every following apply.\n\n" +
	"Remove dnssec from the configuration (the provider then leaves the zone's DNSSEC state alone; this is what zones " +
	"signed with pdns_dnssec_key need), or set it to true. To unsign the zone deliberately, set dnssec = true and apply, " +
	"then set dnssec = false."

// privateData is the private state of a resource, as the framework passes it
// to the CRUD methods and ModifyPlan.
type privateData interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

// appliedDNSSEC reports whether the last apply that set dnssec set it to true
// (see setAppliedDNSSEC). It is false for zones without the record: imported
// ones and those last applied by provider versions without it.
//
// The zone itself cannot tell: PowerDNS reports a zone as signed as soon as
// any key is active, and Read refreshes dnssec from that. Without the record,
// a configuration with the former default dnssec = false and keys of
// pdns_dnssec_key would delete the keys on every second apply, and
// pdns_dnssec_key would create new ones in the next.
func appliedDNSSEC(ctx context.Context, private privateData) (bool, diag.Diagnostics) {
	value, diags := private.GetKey(ctx, privateDNSSECKey)
	return string(value) == "true", diags
}

// setAppliedDNSSEC records the dnssec of the configuration after an apply.
// An apply without dnssec keeps the record: dnssec = true, removed and set
// to false again is a deliberate unsign, not a leftover default.
func setAppliedDNSSEC(ctx context.Context, private privateData, config types.Bool) diag.Diagnostics {
	if !known(config) {
		return nil
	}
	return private.SetKey(ctx, privateDNSSECKey, []byte(strconv.FormatBool(config.ValueBool())))
}

// planUnknownDNSSEC plans a dnssec that is only known at apply: it may
// switch DNSSEC, which resets NSEC3 unless nsec3param is configured, and
// delete the keys.
func planUnknownDNSSEC(ctx context.Context, state, config ZoneResourceModel, resp *resource.ModifyPlanResponse) {
	if config.Nsec3Param.IsNull() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("nsec3param"), types.StringUnknown())...)
		if config.Nsec3Narrow.IsNull() {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("nsec3narrow"), types.BoolUnknown())...)
		}
	}
	if state.DNSSec.ValueBool() {
		resp.Diagnostics.AddAttributeWarning(path.Root("dnssec"), "dnssec is only known at apply",
			fmt.Sprintf("dnssec of the signed zone %s is only known at apply. If it is false then, PowerDNS deletes all DNSSEC "+
				"keys of the zone irreversibly, including keys managed by pdns_dnssec_key resources, without a further "+
				"warning. Use a value known at plan time, or remove dnssec to leave the zone's DNSSEC state alone.",
				state.Name.ValueString()))
	}
}

// nsec3OnUnsignedZoneDetail explains why Update refuses nsec3param for the
// unsigned zone of state (nsec3OnUnsignedZone).
func nsec3OnUnsignedZoneDetail(state ZoneResourceModel) string {
	return fmt.Sprintf("The zone %s is not signed (dnssec = false). %s", state.Name.ValueString(), nsec3NeedsSignedZone)
}

// nsec3OnUnsignedZone reports whether an update sends NSEC3 parameters to a
// zone that stays unsigned, which PowerDNS refuses (see nsec3Error). A zone
// that is signed by keys activated in the same apply is not signed yet
// either: Terraform changes the zone before the keys of pdns_dnssec_key.
func nsec3OnUnsignedZone(state, config ZoneResourceModel) bool {
	staysUnsigned := known(state.DNSSec) && !state.DNSSec.ValueBool() && !config.DNSSec.IsUnknown() && !config.DNSSec.ValueBool()
	return staysUnsigned && known(config.Nsec3Param) && config.Nsec3Param.ValueString() != "" &&
		!sameNSEC3Param(config.Nsec3Param.ValueString(), state.Nsec3Param.ValueString())
}

// keepStateForUnknown is UseStateForUnknown that also keeps a null state:
// api_rectify is null while the zone has no API-RECTIFY metadata, and an
// update that does not configure it leaves it so.
type keepStateForUnknown struct{}

func (m keepStateForUnknown) Description(context.Context) string {
	return "Once set, the value of this attribute in state, also null, does not change unless it is configured."
}

func (m keepStateForUnknown) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (m keepStateForUnknown) PlanModifyBool(_ context.Context, req planmodifier.BoolRequest, resp *planmodifier.BoolResponse) {
	if req.State.Raw.IsNull() || !req.PlanValue.IsUnknown() || req.ConfigValue.IsUnknown() {
		return
	}
	resp.PlanValue = req.StateValue
}

// known reports whether a value is neither null nor unknown.
func known(v attr.Value) bool { return !v.IsNull() && !v.IsUnknown() }

// warnDNSSECSwitch warns about the keys PowerDNS deletes (enable false) or
// adds (enable true) when the zone's dnssec is switched. It lists the
// zone's keys for the details; if that fails, the warning is still given.
func (r *ZoneResource) warnDNSSECSwitch(ctx context.Context, zone string, enable bool, diags *diag.Diagnostics) {
	var keys []pdns_client.CryptoKey
	var listErr error
	if r.providerData == nil {
		listErr = errors.New("the provider is not configured yet")
	} else {
		keys, listErr = r.providerData.pdnsClient.ListCryptoKeys(ctx, zone)
	}
	active := lo.CountBy(keys, func(k pdns_client.CryptoKey) bool { return k.Active })

	if !enable {
		which := "all DNSSEC keys"
		if listErr == nil {
			which = fmt.Sprintf("all DNSSEC keys (%d, of which %d active)", len(keys), active)
		}
		diags.AddAttributeWarning(path.Root("dnssec"), "dnssec = false deletes all DNSSEC keys",
			fmt.Sprintf("With dnssec = false, PowerDNS deletes %s of the zone %s irreversibly, including keys managed by pdns_dnssec_key "+
				"resources, and serves the zone unsigned. Their private keys are lost. If the parent zone has a DS record for "+
				"one of the keys, validating resolvers fail to resolve the zone until the DS record is removed and its TTL has "+
				"passed, so remove the DS record first.\n\n"+
				"To keep the keys, remove dnssec from the configuration: the provider then leaves the zone's DNSSEC state alone.",
				which, zone))
		return
	}
	if listErr == nil && len(keys) > 0 && active == 0 {
		diags.AddAttributeWarning(path.Root("dnssec"), "dnssec = true adds a key",
			fmt.Sprintf("The zone %s has %d DNSSEC keys, but none is active. With dnssec = true, PowerDNS adds its default keys "+
				"(by default an active ECDSA P-256 key) in addition to them. To sign the zone with the existing keys, activate "+
				"one (pdns_dnssec_key: active = true) and remove dnssec from the configuration.", zone, len(keys)))
	}
}

func (r *ZoneResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	// Prevent panic if the provider has not been configured.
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

func (r *ZoneResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data ZoneResourceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	zone, err := r.providerData.pdnsClient.GetZone(ctx, data.Name.ValueString(), false, "")

	var unauthorizedError *pdns_client.PDNSUnauthorizedError
	var notFoundError *pdns_client.PDNSZoneNotFoundError
	if err != nil && errors.As(err, &unauthorizedError) {
		resp.Diagnostics.AddError("Authorization Error", "Not authorized to access pdns api")
		return
	} else if err != nil && !errors.As(err, &notFoundError) {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Unable to do http request to pdns API, got error: %s", err.Error()))
		return
	}

	if zone.Name != "" {
		resp.Diagnostics.AddError("Zone already exists", "It seems that the zone does already exist. Maybe try importing instead")
		return
	}

	newZone, _, diags := createZoneFromData(ctx, data)
	if diags.HasError() {
		resp.Diagnostics = append(resp.Diagnostics, diags...)
		return
	}
	// PowerDNS creates the zone before it refuses the NSEC3 parameters, and
	// the zone is then left behind. ModifyPlan reports this already when
	// dnssec is known at plan time.
	if newZone.Nsec3Param != "" && !newZone.Dnssec {
		resp.Diagnostics.AddAttributeError(path.Root("nsec3param"), "NSEC3 on an unsigned zone", nsec3NeedsSignedZone)
		return
	}

	created, err := r.createZone(ctx, newZone, data.LockDNSUpdate.ValueBool(), cdsMetadataChanges(data, ZoneResourceModel{
		PublishCDS: types.SetNull(types.StringType), PublishCDNSKEY: types.StringNull(),
	}))
	if handleClientError(&resp.Diagnostics, err) {
		return
	}
	if err := r.setUnknownZoneSettings(ctx, &data, created); err != nil {
		// The zone exists now and is kept in state: as an error, the zone
		// would either be left outside the state (the next apply fails with
		// "Zone already exists") or, saved, be tainted and replaced, with
		// new keys for dnssec = true. Only api_rectify, read from the
		// metadata, can be missing; the next refresh reads it.
		data.APIRectify = types.BoolNull()
		resp.Diagnostics.AddWarning("Zone settings not read",
			fmt.Sprintf("The zone %s was created, but reading its settings afterwards failed: %s. api_rectify is "+
				"read again on the next refresh.", data.Name.ValueString(), err))
	}

	var configDNSSEC types.Bool
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("dnssec"), &configDNSSEC)...)
	resp.Diagnostics.Append(setAppliedDNSSEC(ctx, resp.Private, configDNSSEC)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// isSecondaryKind reports whether zones of this kind are transferred from a
// primary. PowerDNS does not apply dynamic updates to them locally.
func isSecondaryKind(kind string) bool {
	return kind == "Slave" || kind == "Consumer"
}

// createZone creates the zone and then applies what the create request cannot
// carry (the dnsupdate lock, the kind and masters of a locked create, and the
// metadata, i.e. publish_cds and publish_cdnskey). If
// a step after the create request fails, the zone is deleted again: it is not
// in the state, so it would make the next apply fail with "Zone already
// exists". This holds for every create path. It returns the new zone as the
// server reports it (without rrsets), for its serial and DNSSEC settings.
//
// Zones of a secondary kind, and all zones without lock, are created with
// their kind directly. Other zones with lock are created by createLocked.
func (r *ZoneResource) createZone(ctx context.Context, zone pdns_client.PDNSZone, lock bool, metadata []pdns_client.Metadata) (pdns_client.PDNSZone, error) {
	viaSlave := lock && !isSecondaryKind(zone.Kind)
	request := zone
	if viaSlave {
		request.Kind, request.Masters = "Slave", nil
	}

	if _, err := r.providerData.pdnsClient.CreateZone(ctx, request); err != nil {
		return pdns_client.PDNSZone{}, err
	}

	var err error
	switch {
	case viaSlave:
		err = r.createLocked(ctx, zone)
	case lock:
		err = r.providerData.setDNSUpdateLock(ctx, zone.Name, true)
	}
	if err == nil {
		// Like the DNSSEC settings, CDS publishing works the same for the
		// temporary Slave of a locked create, so the order does not matter.
		err = r.providerData.writeCDSMetadata(ctx, zone.Name, metadata)
	}
	var created pdns_client.PDNSZone
	if err == nil {
		created, err = r.providerData.pdnsClient.GetZone(ctx, zone.Name, false, "")
	}
	if err != nil {
		if delErr := r.providerData.pdnsClient.DeleteZone(ctx, zone.Name); delErr != nil {
			return pdns_client.PDNSZone{}, fmt.Errorf("%w (removing the partially created zone also failed: %v)", err, delErr)
		}
		return pdns_client.PDNSZone{}, err
	}
	return created, nil
}

// setUnknownZoneSettings sets the computed attributes that are unknown in
// the plan from the zone as the server reports it after a write: the serial
// is computed by PowerDNS (it sets its own when the SOA record is not given,
// create_record = false, and changes it on writes, SOA-EDIT-API), and the
// DNSSEC settings that are not configured are whatever the zone has.
// Known values stay as planned, as Terraform requires.
func (r *ZoneResource) setUnknownZoneSettings(ctx context.Context, data *ZoneResourceModel, zone pdns_client.PDNSZone) error {
	data.Serial = types.StringValue(strconv.FormatInt(zone.Serial, 10))
	if data.DNSSec.IsUnknown() {
		data.DNSSec = types.BoolValue(zone.Dnssec)
	}
	if data.Nsec3Param.IsUnknown() {
		data.Nsec3Param = types.StringValue(zone.Nsec3Param)
	}
	if data.Nsec3Narrow.IsUnknown() {
		data.Nsec3Narrow = types.BoolValue(zone.Nsec3Narrow)
	}
	if data.APIRectify.IsUnknown() {
		value, err := r.apiRectifyValue(ctx, zone)
		if err != nil {
			return err
		}
		data.APIRectify = value
	}
	return nil
}

// apiRectifyValue returns the api_rectify attribute for the zone: its
// API-RECTIFY metadata. The zone reports false both for "0" and for no
// metadata, in which case PowerDNS applies default-api-rectify (yes by
// default) instead; the metadata list tells them apart. No metadata is
// null, so that a configured false differs from the state and is sent.
func (r *ZoneResource) apiRectifyValue(ctx context.Context, zone pdns_client.PDNSZone) (types.Bool, error) {
	if zone.APIRectify != nil && *zone.APIRectify {
		return types.BoolValue(true), nil
	}
	metadata, err := r.providerData.pdnsClient.ListZoneMetadata(ctx, zone.Name)
	if err != nil {
		return types.BoolNull(), err
	}
	for _, md := range metadata {
		if strings.EqualFold(md.Kind, "API-RECTIFY") {
			return types.BoolValue(slices.Equal(md.Metadata, []string{"1"})), nil
		}
	}
	return types.BoolNull(), nil
}

// createLocked finishes the create of a zone that never accepts unlocked
// dynamic updates. PowerDNS has no way to set metadata in the create request,
// so createZone creates the zone as a Slave without primaries (updates are
// forwarded to its primaries, of which there are none, and fail); it is then
// locked, and only then switched to its real kind. Records, TTLs and the
// serial are the same as when creating the zone with its kind directly.
// The DNSSEC settings (dnssec, nsec3param, nsec3narrow, api_rectify) are in
// the create request already: PowerDNS signs a Slave zone just like any
// other, and enabling DNSSEC only with the kind switch fails for zones
// without a SOA record (create_record = false) because rectifying them
// fails. The switch only sends the kind, so it never changes the keys.
// The temporary Slave has no primaries, so it neither transfers the zone nor
// forwards updates; any configured masters are only set after the switch.
// (masters are only valid for Slave and Consumer zones, which are created
// directly, so this only matters if the kind was unknown when the
// configuration was validated.)
func (r *ZoneResource) createLocked(ctx context.Context, zone pdns_client.PDNSZone) error {
	client := r.providerData.pdnsClient

	if err := r.providerData.setDNSUpdateLock(ctx, zone.Name, true); err != nil {
		return err
	}
	if err := client.UpdateZoneSettings(ctx, zone.Name, pdns_client.ZoneSettings{Kind: zone.Kind}); err != nil {
		return err
	}
	if len(zone.Masters) > 0 {
		return client.UpdateZoneMasters(ctx, zone.Name, zone.Masters)
	}
	return nil
}

func createZoneFromData(ctx context.Context, data ZoneResourceModel) (pdns_client.PDNSZone, string, diag.Diagnostics) {
	name := data.Name.ValueString()
	zoneDiags := make([]diag.Diagnostic, 0)

	nameservers := make([]Nameserver, 0, len(data.Nameservers.Elements()))
	diags := data.Nameservers.ElementsAs(ctx, &nameservers, false)
	if diags.HasError() {
		zoneDiags = append(zoneDiags, diags...)
		return pdns_client.PDNSZone{}, "", zoneDiags
	}

	var soa SOA
	diags = data.SOA.As(ctx, &soa, basetypes.ObjectAsOptions{})
	if diags.HasError() {
		zoneDiags = append(zoneDiags, diags...)
		return pdns_client.PDNSZone{}, "", zoneDiags
	}
	soa.RName = fqdn(soa.RName, name)
	ttl := data.TTL.ValueInt64()

	nameservers = lo.Map(nameservers, func(item Nameserver, index int) Nameserver {
		item.Hostname = fqdn(item.Hostname, name)
		return item
	})

	soaModel := SOAToSOAModel(soa)
	objectValue, diags := types.ObjectValueFrom(ctx, soaModel.AttributeTypes(), soaModel)
	if diags.HasError() {
		zoneDiags = append(zoneDiags, diag.NewErrorDiagnostic("Parser error", "Failed to parse soa back to data model"))
		return pdns_client.PDNSZone{}, "", zoneDiags
	}
	data.SOA = objectValue

	records := make([]pdns_client.Rrset, 0)

	serial := time.Now().Format("20060102") + "01"
	if soa.CreateRecord {
		records = append(records, soaRrset(soa, nameservers[0].Hostname, name, serial, ttl))
	}
	// The NS rrset is sent as an rrset rather than as the zone's nameservers,
	// for which PowerDNS uses its default-ttl.
	records = append(records, nsRrset(nameservers, name, ttl))

	for index, nameserver := range nameservers {
		glue, invalid := glueRecords(nameserver.glueAddresses())
		if len(invalid) > 0 {
			zoneDiags = append(zoneDiags, diag.NewAttributeErrorDiagnostic(glueAddressPath(path.Root("nameservers").AtListIndex(index), nameserver, invalid[0]),
				"Parse Error", fmt.Sprintf("%q is not a valid IPv4 or IPv6 address", invalid[0])))
			return pdns_client.PDNSZone{}, "", zoneDiags
		}
		for _, recordType := range glueTypes {
			if contents := glue[recordType]; len(contents) > 0 {
				records = append(records, glueRrset(nameserver.Hostname, recordType, contents, ttl))
			}
		}
	}

	// Unset DNSSEC settings are unknown in the plan and not sent. dnssec =
	// false needs no request either: a new zone has no keys.
	newZone := pdns_client.PDNSZone{
		Name:   name,
		Kind:   data.Kind.ValueString(),
		Dnssec: data.DNSSec.ValueBool(),
		Rrsets: records,
	}
	if param := data.Nsec3Param.ValueString(); param != "" {
		newZone.Nsec3Param = param
		newZone.Nsec3Narrow = data.Nsec3Narrow.ValueBool()
	}
	if !data.APIRectify.IsNull() && !data.APIRectify.IsUnknown() {
		newZone.APIRectify = new(data.APIRectify.ValueBool())
	}
	if diags := data.Masters.ElementsAs(ctx, &newZone.Masters, false); diags.HasError() {
		return pdns_client.PDNSZone{}, "", append(zoneDiags, diags...)
	}

	return newZone, lo.Ternary(soa.CreateRecord, serial, ""), nil
}

func (r *ZoneResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data ZoneResourceModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	zone, err := r.providerData.pdnsClient.GetZone(ctx, data.Name.ValueString(), true, "")
	if isNotFound(err) {
		resp.Diagnostics.AddWarning(
			"Zone not found",
			fmt.Sprintf("The zone %q no longer exists on the PowerDNS server and was removed from state. It will be re-created on the next apply.", data.Name.ValueString()),
		)
		resp.State.RemoveResource(ctx)
		return
	}
	if handleClientError(&resp.Diagnostics, err) {
		return
	}

	data.DNSSec = types.BoolValue(zone.Dnssec)
	// PowerDNS reports "" and false for unsigned zones, whatever their
	// metadata holds.
	data.Nsec3Param = nsec3ParamValue(zone.Nsec3Param, data.Nsec3Param)
	data.Nsec3Narrow = types.BoolValue(zone.Nsec3Narrow)
	apiRectify, err := r.apiRectifyValue(ctx, zone)
	if handleClientError(&resp.Diagnostics, err) {
		return
	}
	data.APIRectify = apiRectify
	if handleClientError(&resp.Diagnostics, r.providerData.readCDSSettings(ctx, &data)) {
		return
	}
	data.Kind = types.StringValue(zone.Kind)
	data.Name = zoneNameValue(zone.Name, data.Name)
	data.Serial = types.StringValue(fmt.Sprintf("%d", zone.Serial))
	data.Masters = mastersValue(zone.Masters, data.Masters)

	soa, diags := readSOA(ctx, zone, data.SOA)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	data.SOA = soa
	data.TTL = readZoneTTL(zone, soa, data.TTL)

	nameservers, diags := readZoneNameservers(ctx, zone, data.Nameservers)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	data.Nameservers = nameservers

	locked, err := r.providerData.hasDNSUpdateLock(ctx, zone.Name)
	if handleClientError(&resp.Diagnostics, err) {
		return
	}
	data.LockDNSUpdate = types.BoolValue(locked)
	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *ZoneResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, config ZoneResourceModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	// Refused here, before anything is written, not in the plan (see
	// planSignedElsewhere); this also covers a dnssec only known at apply.
	// PowerDNS would refuse NSEC3 for an unsigned zone too, but only after
	// the records were written.
	resp.Diagnostics.Append(checkUpdateAtApply(ctx, req.Private, state, config)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var newSoaData SOA
	resp.Diagnostics.Append(plan.SOA.As(ctx, &newSoaData, basetypes.ObjectAsOptions{})...)
	if resp.Diagnostics.HasError() {
		return
	}
	// With create_record = false the SOA record is not managed by the provider.
	soaChanged := newSoaData.CreateRecord && !state.SOA.Equal(plan.SOA)
	// A changed ttl rewrites the SOA, NS and glue rrsets.
	ttlChanged := !state.TTL.Equal(plan.TTL)
	ttl := plan.TTL.ValueInt64()

	if !state.Nameservers.Equal(plan.Nameservers) || soaChanged || ttlChanged {
		records := make([]pdns_client.Rrset, 0)

		serial, err := IncreaseSOASerial(state.Serial.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Client error", fmt.Sprintf("Failed to increase SOA serial: %s", err.Error()))
			return
		}

		currentNameservers := make([]Nameserver, 0, len(state.Nameservers.Elements()))
		diags := state.Nameservers.ElementsAs(ctx, &currentNameservers, false)
		if diags.HasError() {
			resp.Diagnostics = append(resp.Diagnostics, diags...)
			return
		}
		newNameservers := make([]Nameserver, 0, len(plan.Nameservers.Elements()))
		diags = plan.Nameservers.ElementsAs(ctx, &newNameservers, false)
		if diags.HasError() {
			resp.Diagnostics = append(resp.Diagnostics, diags...)
			return
		}

		nsRecords, diags := nameserverRecordChanges(ctx, newNameservers, currentNameservers, plan.Name.ValueString(), ttl, ttlChanged)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		records = append(records, nsRecords...)

		ns := nsRrset(newNameservers, plan.Name.ValueString(), ttl)
		ns.Changetype = "REPLACE"
		records = append(records, ns)

		// The SOA record names the first nameserver as primary, so it is
		// rewritten when that hostname changes, not for its glue.
		primaryChanged := len(currentNameservers) == 0 ||
			fqdn(currentNameservers[0].Hostname, plan.Name.ValueString()) != fqdn(newNameservers[0].Hostname, plan.Name.ValueString())
		if newSoaData.CreateRecord && (soaChanged || ttlChanged || primaryChanged) {
			soaRecord := soaRrset(newSoaData, fqdn(newNameservers[0].Hostname, plan.Name.ValueString()), plan.Name.ValueString(), serial, ttl)
			soaRecord.Changetype = "REPLACE"
			records = append(records, soaRecord)
		}

		tflog.Debug(ctx, "Updating records", map[string]any{
			"records": records,
		})

		err = r.providerData.patchRecords(ctx, plan.Name.ValueString(), records)
		if handleClientError(&resp.Diagnostics, err) {
			return
		}
	}

	if handleClientError(&resp.Diagnostics, r.updateSettings(ctx, plan, state, config)) {
		return
	}

	// The serial is computed and therefore unknown in the plan, as are the
	// DNSSEC settings of state written before they existed.
	zone, err := r.providerData.pdnsClient.GetZone(ctx, plan.Name.ValueString(), false, "")
	if handleClientError(&resp.Diagnostics, err) {
		return
	}
	if handleClientError(&resp.Diagnostics, r.setUnknownZoneSettings(ctx, &plan, zone)) {
		return
	}

	resp.Diagnostics.Append(setAppliedDNSSEC(ctx, resp.Private, config.DNSSec)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// updateSettings applies changes of the zone settings: masters, kind, the
// DNSSEC settings (see zoneSettingsChanges), CDS publishing (see
// cdsMetadataChanges) and the dnsupdate lock. A lock
// that is added is set before, and a lock that is removed after the other
// changes, so a zone that switches from a secondary kind to one applying
// updates never does so unlocked.
func (r *ZoneResource) updateSettings(ctx context.Context, plan, state, config ZoneResourceModel) error {
	client := r.providerData.pdnsClient
	name := plan.Name.ValueString()
	lockChanged := !state.LockDNSUpdate.Equal(plan.LockDNSUpdate)
	lock := plan.LockDNSUpdate.ValueBool()

	if lockChanged && lock {
		if err := r.providerData.setDNSUpdateLock(ctx, name, true); err != nil {
			return err
		}
	}

	// The primaries are set before the kind switch, so a zone that becomes a
	// Slave transfers from the right servers; a zone that stops being one is
	// briefly a Slave without primaries, which neither transfers nor applies
	// updates.
	if !state.Masters.Equal(plan.Masters) {
		var masters []string
		if diags := plan.Masters.ElementsAs(ctx, &masters, false); diags.HasError() {
			return fmt.Errorf("failed to read masters: %v", diags)
		}
		if err := client.UpdateZoneMasters(ctx, name, masters); err != nil {
			return err
		}
	}

	if settings := zoneSettingsChanges(plan, state, config); !settings.IsZero() {
		// Serialized with the keys and records of the zone: dnssec adds or
		// deletes keys, and PowerDNS rectifies the zone after DNSSEC changes.
		unlock := r.providerData.lockZone(name)
		err := client.UpdateZoneSettings(ctx, name, settings)
		unlock()
		if err != nil {
			return nsec3Error(err, settings)
		}
	}

	if err := r.providerData.writeCDSMetadata(ctx, name, cdsMetadataChanges(plan, state)); err != nil {
		return err
	}

	if lockChanged && !lock {
		return r.providerData.setDNSUpdateLock(ctx, name, false)
	}
	return nil
}

// zoneSettingsChanges returns the zone settings an update sends: the kind
// if it changed, and each DNSSEC setting only if it is configured and
// differs from the state. An unset setting is never sent, so a refreshed
// (or stale) dnssec is never written back: dnssec = false deletes all keys,
// dnssec = true adds default keys to a zone without an active key.
//
// nsec3param is also sent, if configured, with dnssec = true (which resets
// a zone that was unsigned to NSEC otherwise) and when only nsec3narrow
// changed (PowerDNS only reads nsec3narrow along with nsec3param).
func zoneSettingsChanges(plan, state, config ZoneResourceModel) pdns_client.ZoneSettings {
	var settings pdns_client.ZoneSettings
	if !state.Kind.Equal(plan.Kind) {
		settings.Kind = plan.Kind.ValueString()
	}
	if known(config.DNSSec) && !plan.DNSSec.Equal(state.DNSSec) {
		settings.Dnssec = new(plan.DNSSec.ValueBool())
	}
	enabling := settings.Dnssec != nil && *settings.Dnssec
	if known(config.Nsec3Param) && (enabling || !plan.Nsec3Narrow.Equal(state.Nsec3Narrow) ||
		state.Nsec3Param.IsNull() || !sameNSEC3Param(plan.Nsec3Param.ValueString(), state.Nsec3Param.ValueString())) {
		settings.Nsec3Param = new(plan.Nsec3Param.ValueString())
		if *settings.Nsec3Param != "" {
			settings.Nsec3Narrow = new(plan.Nsec3Narrow.ValueBool())
		}
	}
	if known(config.APIRectify) && !plan.APIRectify.Equal(state.APIRectify) {
		settings.APIRectify = new(plan.APIRectify.ValueBool())
	}
	return settings
}

// nsec3NeedsSignedZone explains why PowerDNS refuses NSEC3 parameters for a
// zone, see nsec3Error.
const nsec3NeedsSignedZone = "PowerDNS only accepts nsec3param for a signed zone, a zone with at least one active DNSSEC key. " +
	"Set dnssec = true in the same configuration, so that PowerDNS adds its default keys and then applies nsec3param, " +
	"or, with keys managed by pdns_dnssec_key, add nsec3param in a later apply, once a key of the zone is active " +
	"(Terraform creates the keys after the zone)."

// nsec3Error adds nsec3NeedsSignedZone to PowerDNS's error when it refused
// the NSEC3 parameters because the zone is not signed.
func nsec3Error(err error, settings pdns_client.ZoneSettings) error {
	if settings.Nsec3Param != nil && *settings.Nsec3Param != "" && strings.Contains(err.Error(), "is not DNSSEC secured") {
		return fmt.Errorf("%w\n\n%s", err, nsec3NeedsSignedZone)
	}
	return err
}

func (r *ZoneResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data ZoneResourceModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.providerData.pdnsClient.DeleteZone(ctx, data.Name.ValueString())
	if isNotFound(err) {
		return
	}
	handleClientError(&resp.Diagnostics, err)
}

// zoneNameValue returns the name attribute for a zone the server calls
// server, given the current one (the configured name, or the import ID on
// import). PowerDNS returns zone names lowercased; while current names the
// same zone, its spelling is kept, so a name with uppercase letters does not
// show a diff and force a replacement on every plan.
func zoneNameValue(server string, current types.String) types.String {
	if !current.IsNull() && !current.IsUnknown() && strings.HasSuffix(current.ValueString(), ".") && sameDNSName(server, current.ValueString()) {
		return current
	}
	return types.StringValue(server)
}

// ImportState imports a zone by its name. Read then builds soa and
// nameservers from the zone's records (see readSOA and importNameservers).
func (r *ZoneResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("name"), req, resp)
}

// soaRrset builds the SOA rrset of a zone with the given TTL. primaryNS
// must already be fully qualified. soa.TTL is the MINIMUM field of the record
// (the negative caching TTL), not the TTL of the rrset.
func soaRrset(soa SOA, primaryNS, zoneName, serial string, ttl int64) pdns_client.Rrset {
	return pdns_client.Rrset{
		Type: "SOA",
		Name: zoneName,
		TTL:  ttl,
		Records: []pdns_client.Record{
			{
				Content: fmt.Sprintf(
					"%s %s %s %d %d %d %d",
					primaryNS,
					fqdn(soa.RName, zoneName),
					serial,
					soa.Refresh,
					soa.Retry,
					soa.Expire,
					soa.TTL,
				),
			},
		},
	}
}

// nsRrset builds the NS rrset at the apex of a zone with the given TTL.
func nsRrset(nameservers []Nameserver, zoneName string, ttl int64) pdns_client.Rrset {
	return pdns_client.Rrset{
		Type: "NS",
		Name: zoneName,
		TTL:  ttl,
		Records: lo.Map(nameservers, func(item Nameserver, _ int) pdns_client.Record {
			return pdns_client.Record{Content: fqdn(item.Hostname, zoneName)}
		}),
	}
}

// defaultZoneTTL is the default of the zone's ttl attribute, the TTL of its
// SOA, NS and glue rrsets.
const defaultZoneTTL = 3600

// readZoneTTL returns the ttl attribute for the zone, given the soa
// attribute as read and the current ttl (null on import and in state written
// by provider versions without it). The provider writes the SOA, NS and glue
// rrsets with the same TTL, so it is read from the SOA rrset, which zones
// whose rrsets have differing TTLs (e.g. imported ones) have exactly once.
// With create_record = false the SOA record is not managed by the provider
// and the NS rrset is used instead. Without either rrset, current is kept
// (the default if it is null).
func readZoneTTL(zone pdns_client.PDNSZone, soa types.Object, current types.Int64) types.Int64 {
	recordType := "SOA"
	if createRecord, ok := soa.Attributes()["create_record"].(types.Bool); ok && !createRecord.ValueBool() {
		recordType = "NS"
	}
	if rrset, found := lo.Find(zone.Rrsets, func(rr pdns_client.Rrset) bool {
		return rr.Type == recordType && sameDNSName(rr.Name, zone.Name)
	}); found {
		return types.Int64Value(rrset.TTL)
	}
	if current.IsNull() || current.IsUnknown() {
		return types.Int64Value(defaultZoneTTL)
	}
	return current
}

// pdnsDefaultSOAMName is the primary nameserver of the SOA record PowerDNS
// creates for a zone created without one (soa.create_record = false).
const pdnsDefaultSOAMName = "a.misconfigured.dns.server.invalid."

// Defaults of the soa attributes, also used for imported zones whose SOA
// record is not managed by the provider.
const (
	defaultSOARefresh = 86400
	defaultSOARetry   = 7200
	defaultSOAExpire  = 4000000
	defaultSOATTL     = 11200
)

// readSOA returns the soa attribute for the zone's SOA record, given the
// current one. With create_record = false the SOA record is not managed by
// the provider; PowerDNS creates a default one that must not be read back
// into the configured soa values.
//
// On import current is null and the attribute is built from the record
// alone: create_record is true unless the record is PowerDNS's default one.
// For such a zone only rname is taken from the record and the other values
// are the attribute defaults, as with create_record = false they are not
// written to the server.
func readSOA(ctx context.Context, zone pdns_client.PDNSZone, current types.Object) (types.Object, diag.Diagnostics) {
	soaRecord, isFound := lo.Find(zone.Rrsets, func(item pdns_client.Rrset) bool {
		return item.Type == "SOA" && sameDNSName(item.Name, zone.Name) && len(item.Records) > 0
	})
	if !isFound {
		return current, nil
	}
	content := soaRecord.Records[0].Content

	var configured SOA
	if current.IsNull() || current.IsUnknown() {
		configured.CreateRecord = !strings.HasPrefix(content, pdnsDefaultSOAMName+" ")
	} else {
		if diags := current.As(ctx, &configured, basetypes.ObjectAsOptions{}); diags.HasError() {
			return current, diags
		}
		if !configured.CreateRecord {
			return current, nil
		}
	}

	soa, err := soaModelFromRecord(content, zone.Name, configured.RName, configured.CreateRecord)
	if err != nil {
		var diags diag.Diagnostics
		diags.AddError("Parsing Error", fmt.Sprintf("Failed to read SOA record: %s", err))
		return current, diags
	}
	if !configured.CreateRecord {
		soa.Refresh = types.Int64Value(defaultSOARefresh)
		soa.Retry = types.Int64Value(defaultSOARetry)
		soa.Expire = types.Int64Value(defaultSOAExpire)
		soa.TTL = types.Int64Value(defaultSOATTL)
	}
	return types.ObjectValueFrom(ctx, soa.AttributeTypes(), soa)
}

// soaModelFromRecord parses the content of a SOA record
// ("mname rname serial refresh retry expire ttl") into a SOAModel. The rname
// keeps the configured spelling while it names the same address (see
// readName).
func soaModelFromRecord(content, zoneName, configuredRName string, createRecord bool) (SOAModel, error) {
	fields := strings.Split(content, " ")
	if len(fields) < 7 {
		return SOAModel{}, fmt.Errorf("SOA record %q has %d fields, expected 7", content, len(fields))
	}

	numbers := make([]int64, 0, 4)
	for _, field := range fields[3:7] {
		n, err := strconv.ParseInt(field, 10, 64)
		if err != nil {
			return SOAModel{}, fmt.Errorf("failed to parse SOA number: %w", err)
		}
		numbers = append(numbers, n)
	}

	return SOAModel{
		RName:        types.StringValue(readName(fields[1], configuredRName, zoneName)),
		Refresh:      types.Int64Value(numbers[0]),
		Retry:        types.Int64Value(numbers[1]),
		Expire:       types.Int64Value(numbers[2]),
		TTL:          types.Int64Value(numbers[3]),
		CreateRecord: types.BoolValue(createRecord),
	}, nil
}

// relativeName returns name relative to zone when it lies below the zone
// ("ns1" for "ns1.example.com."), the spelling the provider accepts for names
// in the zone. The zone apex and names outside the zone are returned fully
// qualified with a trailing dot, since the provider has no relative spelling
// for the apex. Trailing dots are optional on both arguments, names compare
// like DNS (ASCII case-insensitive), and only whole labels are removed, so
// names that merely contain the zone name elsewhere are kept intact.
func relativeName(name, zone string) string {
	n := strings.TrimSuffix(name, ".")
	z := strings.TrimSuffix(zone, ".")
	if len(n) > len(z)+1 && n[len(n)-len(z)-1] == '.' && asciiEqualFold(n[len(n)-len(z):], z) {
		return n[:len(n)-len(z)-1]
	}
	return n + "."
}

// readName returns the name to store for a server value that was configured
// as configured. While both name the same domain, the configured spelling is
// kept, so "hostmaster" and "hostmaster.example.com." do not cause a diff;
// otherwise the server value (relative to the zone if inside it) shows the
// drift.
func readName(server, configured, zone string) string {
	if configured != "" && sameDNSName(server, fqdn(configured, zone)) {
		return configured
	}
	return relativeName(server, zone)
}

var nameserverAttrTypes = map[string]attr.Type{
	"address":   types.StringType,
	"addresses": types.SetType{ElemType: types.StringType},
	"hostname":  types.StringType,
}

// stringSetValue returns the strings as set, null for none.
func stringSetValue(values []string) types.Set {
	if len(values) == 0 {
		return types.SetNull(types.StringType)
	}
	return types.SetValueMust(types.StringType, lo.Map(values, func(v string, _ int) attr.Value { return types.StringValue(v) }))
}

// readNameservers maps the configured nameservers to their current state.
// Hostnames keep their configured spelling, and glue addresses the attribute
// they are configured in. For a nameserver with an address, the address is
// read from the A or AAAA rrset at its hostname (see readAddress); for one
// with addresses, they are read from both rrsets (see readAddresses). So a
// glue record changed or removed out of band shows as a diff instead of
// failing the refresh. Nameservers without address and addresses keep them
// unset, even if such records exist: they are not managed by the provider.
func readNameservers(zone pdns_client.PDNSZone, current []Nameserver) (types.List, diag.Diagnostics) {
	listType := types.ObjectType{AttrTypes: nameserverAttrTypes}
	elements := make([]attr.Value, 0, len(current))

	for _, item := range current {
		hostname := fqdn(item.Hostname, zone.Name)
		address := item.Address
		if address != nil {
			address = readAddress(zone, hostname, *address)
		}
		addresses := types.SetNull(types.StringType)
		if item.Addresses != nil {
			addresses = stringSetValue(readAddresses(zone, hostname, item.Addresses))
		}

		objValue, diags := types.ObjectValue(nameserverAttrTypes, map[string]attr.Value{
			"address":   types.StringPointerValue(address),
			"addresses": addresses,
			"hostname":  types.StringValue(item.Hostname),
		})
		if diags.HasError() {
			return types.ListNull(listType), diags
		}
		elements = append(elements, objValue)
	}

	return types.ListValue(listType, elements)
}

// readZoneNameservers returns the nameservers attribute for the zone, given
// the current one, which is null on import.
func readZoneNameservers(ctx context.Context, zone pdns_client.PDNSZone, current types.List) (types.List, diag.Diagnostics) {
	if current.IsNull() || current.IsUnknown() {
		return types.ListValueFrom(ctx, types.ObjectType{AttrTypes: nameserverAttrTypes}, importNameservers(zone))
	}

	nameservers := make([]Nameserver, 0, len(current.Elements()))
	if diags := current.ElementsAs(ctx, &nameservers, false); diags.HasError() {
		return current, diags
	}
	return readNameservers(zone, nameservers)
}

// importNameservers builds the nameservers of an imported zone from its NS
// rrset. The provider writes the first nameserver as primary (mname) of the
// SOA record, so that one comes first; the others follow in the order the
// server returns them (PowerDNS sorts them). Hostnames inside the zone are
// relative to it, like the provider accepts them; their glue is read from the
// A and AAAA records at that name as addresses (never the deprecated
// address, also for a single record), IPv4 before IPv6 and each sorted by IP.
// Nameservers outside the zone get no addresses.
func importNameservers(zone pdns_client.PDNSZone) []Nameserver {
	nsRrset, _ := lo.Find(zone.Rrsets, func(rr pdns_client.Rrset) bool {
		return rr.Type == "NS" && sameDNSName(rr.Name, zone.Name)
	})
	// The backend decides the order of returned records (gsqlite3 sorts them,
	// gpgsql does not), so sort by name for a deterministic import.
	records := slices.Clone(nsRrset.Records)
	slices.SortStableFunc(records, func(a, b pdns_client.Record) int {
		return strings.Compare(strings.ToLower(a.Content), strings.ToLower(b.Content))
	})

	soaRrset, _ := lo.Find(zone.Rrsets, func(rr pdns_client.Rrset) bool {
		return rr.Type == "SOA" && sameDNSName(rr.Name, zone.Name)
	})
	if fields := strings.Fields(lo.FirstOrEmpty(soaRrset.Records).Content); len(fields) > 0 {
		if i := slices.IndexFunc(records, func(r pdns_client.Record) bool { return sameDNSName(r.Content, fields[0]) }); i > 0 {
			primary := records[i]
			records = slices.Insert(slices.Delete(records, i, i+1), 0, primary)
		}
	}

	return lo.Map(records, func(record pdns_client.Record, _ int) Nameserver {
		ns := Nameserver{Hostname: relativeName(record.Content, zone.Name)}
		if ns.Hostname == record.Content {
			return ns
		}
		glue, _ := glueRecords(append(addressRecords(zone, record.Content, "A"), addressRecords(zone, record.Content, "AAAA")...))
		if addresses := append(glue["A"], glue["AAAA"]...); len(addresses) > 0 {
			ns.Addresses = addresses
		}
		return ns
	})
}

// addressRecords returns the contents of the rrset of the given type (A or
// AAAA) at name.
func addressRecords(zone pdns_client.PDNSZone, name, recordType string) []string {
	rrset, _ := lo.Find(zone.Rrsets, func(rr pdns_client.Rrset) bool {
		return rr.Type == recordType && sameDNSName(rr.Name, name)
	})
	return lo.Map(rrset.Records, func(r pdns_client.Record, _ int) string { return r.Content })
}

// readAddress returns the current address of a nameserver whose address is
// configured as configured. The provider writes the rrset of the address's
// type (A or AAAA) with exactly that one record, so:
//   - if that rrset holds only the configured address (compared as IP, so
//     different spellings of an IPv6 address match), configured is returned;
//   - if it holds other or additional records, the first record that differs
//     is returned, so the apply replaces the rrset with the configured address;
//   - if there is none, the first record of the other type is returned, if any;
//   - with no A or AAAA record at all, nil is returned (the glue record is
//     missing and is re-created on apply).
func readAddress(zone pdns_client.PDNSZone, hostname, configured string) *string {
	recordType, ok := addressRecordType(configured)
	if !ok {
		return &configured
	}
	sameIP := func(address string) bool { return net.ParseIP(address).Equal(net.ParseIP(configured)) }

	if records := addressRecords(zone, hostname, recordType); len(records) > 0 {
		if differing, found := lo.Find(records, func(r string) bool { return !sameIP(r) }); found {
			return &differing
		}
		return &configured
	}

	otherType := lo.Ternary(recordType == "A", "AAAA", "A")
	if records := addressRecords(zone, hostname, otherType); len(records) > 0 {
		return &records[0]
	}
	return nil
}

// readAddresses returns the current addresses of a nameserver whose
// addresses are configured as configured. The provider writes the A and AAAA
// rrsets at the hostname with exactly the configured addresses of their
// family, so all records of both rrsets are returned: configured itself if
// they hold the same addresses (compared as IP), otherwise the records, each
// in its configured spelling if it is configured, so the apply restores the
// configured addresses. With no A or AAAA record at all, nil is returned
// (the glue records are missing and are re-created on apply).
func readAddresses(zone pdns_client.PDNSZone, hostname string, configured []string) []string {
	records := append(addressRecords(zone, hostname, "A"), addressRecords(zone, hostname, "AAAA")...)
	if len(records) == 0 {
		return nil
	}
	if sameGlue(records, configured) {
		return configured
	}
	return lo.Uniq(lo.Map(records, func(record string, _ int) string {
		if spelling, found := lo.Find(configured, func(c string) bool { return canonicalIP(c) == canonicalIP(record) }); found {
			return spelling
		}
		return record
	}))
}

// addressRecordType returns "A" or "AAAA" for an IP address, or false if the
// address is not a valid IP.
func addressRecordType(address string) (string, bool) {
	ip := net.ParseIP(address)
	if ip == nil {
		return "", false
	}
	if ip.To4() != nil {
		return "A", true
	}
	return "AAAA", true
}

// canonicalPrimary returns a primary ("ip" or "ip:port") in the form PowerDNS
// stores it: the IP in its canonical form, the port only if it is not 53.
func canonicalPrimary(primary string) (string, bool) {
	host, port, err := net.SplitHostPort(primary)
	if err != nil {
		host, port = primary, "53"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", false
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", false
	}
	if port == "53" {
		return ip.String(), true
	}
	return net.JoinHostPort(ip.String(), port), true
}

// mastersValue returns the primaries of a zone on the server as the masters
// attribute. It keeps the prior value if it lists the same primaries in
// another spelling (PowerDNS drops port 53 and lowercases IPv6 addresses),
// and a null prior value if the zone has no primaries.
func mastersValue(masters []string, prior types.List) types.List {
	if len(masters) == 0 && (prior.IsNull() || len(prior.Elements()) == 0) {
		return prior
	}

	priorElements := prior.Elements()
	same := len(priorElements) == len(masters)
	elements := make([]attr.Value, 0, len(masters))
	for i, primary := range masters {
		elements = append(elements, types.StringValue(primary))
		if !same {
			continue
		}
		p, ok := priorElements[i].(types.String)
		canonical, valid := canonicalPrimary(p.ValueString())
		server, _ := canonicalPrimary(primary)
		same = ok && valid && canonical == server
	}
	if same {
		return prior
	}
	return types.ListValueMust(types.StringType, elements)
}

// nameserverRecordChanges builds the A/AAAA (glue) rrset changes from the
// current to the planned nameservers. The glue of a nameserver is one A rrset
// with its IPv4 and one AAAA rrset with its IPv6 addresses (from address or
// addresses), and changes are made per rrset: of an added or changed
// nameserver, an rrset whose addresses changed is written with the given
// TTL, and one without addresses that existed before is deleted, while an
// unchanged rrset is left alone (e.g. the A rrset when an IPv6 address is
// added). The glue of removed nameservers is deleted. With rewriteAll (the
// TTL changed) every glue rrset of the planned nameservers is written.
// Errors of planned nameservers point at their index in the configuration.
func nameserverRecordChanges(ctx context.Context, planned, current []Nameserver, zoneName string, ttl int64, rewriteAll bool) ([]pdns_client.Rrset, diag.Diagnostics) {
	var diags diag.Diagnostics
	addedOrChanged, deleted := Diff(planned, current, zoneName)
	changed := lo.SliceToMap(addedOrChanged, func(ns Nameserver) (string, bool) { return nameserverKey(ns.Hostname, zoneName), true })
	previous := lo.KeyBy(current, func(ns Nameserver) string { return nameserverKey(ns.Hostname, zoneName) })
	records := make([]pdns_client.Rrset, 0, len(planned)+len(deleted))

	for i, nameserver := range planned {
		key := nameserverKey(nameserver.Hostname, zoneName)
		if !rewriteAll && !changed[key] {
			continue
		}
		attrPath := path.Root("nameservers").AtListIndex(i)
		glue, invalid := glueRecords(nameserver.glueAddresses())
		if len(invalid) > 0 {
			diags.AddAttributeError(glueAddressPath(attrPath, nameserver, invalid[0]), "Parse Error", fmt.Sprintf("%q is not a valid IPv4 or IPv6 address", invalid[0]))
			return nil, diags
		}
		if len(glue) == 0 {
			tflog.Info(ctx, "Skipping nameserver A or AAAA record, because neither address nor addresses is set.", map[string]any{"path": attrPath.String()})
		}
		// Invalid addresses in the state have no rrset to delete.
		previousGlue, _ := glueRecords(previous[key].glueAddresses())

		for _, recordType := range glueTypes {
			contents, before := glue[recordType], previousGlue[recordType]
			switch {
			case len(contents) > 0 && (rewriteAll || !sameGlue(contents, before)):
				rrset := glueRrset(fqdn(nameserver.Hostname, zoneName), recordType, contents, ttl)
				rrset.Changetype = "REPLACE"
				records = append(records, rrset)
			case len(contents) == 0 && len(before) > 0:
				// The glue of this family is no longer needed.
				records = append(records, pdns_client.Rrset{Type: recordType, Changetype: "DELETE", Name: fqdn(nameserver.Hostname, zoneName)})
			}
		}
	}

	for _, nameserver := range deleted {
		glue, invalid := glueRecords(nameserver.glueAddresses())
		if len(invalid) > 0 {
			// A removed nameserver is no longer in the configuration, so the
			// error has no attribute path.
			diags.AddError("Parse Error", fmt.Sprintf("The removed nameserver %s has the invalid address %q in the state, so its glue record cannot be deleted.",
				fqdn(nameserver.Hostname, zoneName), invalid[0]))
			return nil, diags
		}
		for _, recordType := range glueTypes {
			if len(glue[recordType]) > 0 {
				records = append(records, pdns_client.Rrset{Type: recordType, Changetype: "DELETE", Name: fqdn(nameserver.Hostname, zoneName)})
			}
		}
	}

	return withoutReplacedDeletes(records), diags
}

// glueRrset builds the glue rrset of the given type at the fully qualified
// hostname of a nameserver, with the given contents and TTL.
func glueRrset(hostname, recordType string, contents []string, ttl int64) pdns_client.Rrset {
	return pdns_client.Rrset{
		Type:    recordType,
		Name:    hostname,
		TTL:     ttl,
		Records: lo.Map(contents, func(c string, _ int) pdns_client.Record { return pdns_client.Record{Content: c} }),
	}
}

// glueAddressPath returns the path of the glue address of the nameserver at
// nameserverPath: its address, or the element of its addresses.
func glueAddressPath(nameserverPath path.Path, nameserver Nameserver, address string) path.Path {
	if nameserver.Address != nil {
		return nameserverPath.AtName("address")
	}
	return nameserverPath.AtName("addresses").AtSetValue(types.StringValue(address))
}

// withoutReplacedDeletes drops the DELETE changes of rrsets that are also
// replaced in the same changes (names compared like DNS), so a PATCH never
// deletes a glue record it writes, e.g. for a nameserver whose hostname is
// respelled while another spelling of it is removed.
func withoutReplacedDeletes(records []pdns_client.Rrset) []pdns_client.Rrset {
	key := func(rr pdns_client.Rrset) string { return asciiLowerString(rr.Name) + " " + strings.ToUpper(rr.Type) }
	replaced := map[string]bool{}
	for _, rr := range records {
		if rr.Changetype == "REPLACE" {
			replaced[key(rr)] = true
		}
	}
	return slices.DeleteFunc(records, func(rr pdns_client.Rrset) bool {
		return rr.Changetype == "DELETE" && replaced[key(rr)]
	})
}
