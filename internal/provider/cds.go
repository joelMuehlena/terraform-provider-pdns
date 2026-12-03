package provider

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"gitlab.com/joelMuehlena/homelab/code/terraform/provider/terraform-provider-pdns/internal/pdns_client"
)

// The zone metadata kinds that make PowerDNS publish CDS and CDNSKEY records
// (RFC 7344, RFC 8078) for the published KSKs and CSKs of a zone. The API
// stores them as given, without any check; PowerDNS only parses them when it
// answers a CDS or CDNSKEY query (and, PUBLISH-CDS, when it lists the zone's
// cryptokeys), and only the first value of each kind counts.
const (
	metadataPublishCDS     = "PUBLISH-CDS"
	metadataPublishCDNSKEY = "PUBLISH-CDNSKEY"
)

// cdsDigestTypes are the publish_cds values: the DS digest types PowerDNS
// can compute (1 SHA-1, 2 SHA-256, 4 SHA-384; 3, GOST, is not built into
// PowerDNS 4.9 to 5.1 and fails every CDS query with SERVFAIL, as does any
// other number), and 0 for the delete CDS record "0 0 0 00". A value that is
// not a number also makes the cryptokeys list of the zone fail (HTTP 500
// "stoull"), and with it pdns_dnssec_key. Verified on 4.9.20, 5.0.10 and
// 5.1.7.
var cdsDigestTypes = []string{"0", "1", "2", "4"}

// cdsDeleteAloneValidator rejects "0" (delete) together with digest types:
// PowerDNS then only publishes the delete record, while the cds attribute of
// the keys still lists the digests.
type cdsDeleteAloneValidator struct{}

func (v cdsDeleteAloneValidator) Description(context.Context) string {
	return `"0" (delete) cannot be combined with digest types`
}

func (v cdsDeleteAloneValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v cdsDeleteAloneValidator) ValidateSet(_ context.Context, req validator.SetRequest, resp *validator.SetResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	values := knownStrings(req.ConfigValue)
	if slices.Contains(values, "0") && len(req.ConfigValue.Elements()) > 1 {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid publish_cds",
			`"0" publishes the CDS record that asks the parent to delete the zone's DS records, and PowerDNS then `+
				`publishes nothing else: it cannot be combined with digest types. Use ["0"] alone, or only digest types.`)
	}
}

// knownStrings returns the known string elements of a set.
func knownStrings(set types.Set) []string {
	var out []string
	for _, e := range set.Elements() {
		if s, ok := e.(types.String); ok && !s.IsNull() && !s.IsUnknown() {
			out = append(out, s.ValueString())
		}
	}
	return out
}

// validateCDSSettings warns about CDS settings that PowerDNS accepts but
// that a parent should not act on: SHA-1 digests (RFC 8624 forbids them for
// delegations; PowerDNS 5.x does not list them in the cds attribute of the
// keys either), and CDS and CDNSKEY records that disagree on whether the
// parent should delete its DS records (RFC 8078 leaves the parent's
// behaviour undefined).
func validateCDSSettings(data ZoneResourceModel) diag.Diagnostics {
	var diags diag.Diagnostics
	if !known(data.PublishCDS) {
		return diags
	}
	digests := knownStrings(data.PublishCDS)
	if slices.Contains(digests, "1") {
		diags.AddAttributeWarning(path.Root("publish_cds"), "SHA-1 CDS digest",
			`Digest type 1 (SHA-1) must not be used for DS records any more (RFC 8624), and parents may ignore it. Use "2" (SHA-256).`)
	}
	if known(data.PublishCDNSKEY) && len(digests) > 0 && len(digests) == len(data.PublishCDS.Elements()) {
		cdsDelete := slices.Contains(digests, "0")
		cdnskeyDelete := data.PublishCDNSKEY.ValueString() == "0"
		if data.PublishCDNSKEY.ValueString() != "" && cdsDelete != cdnskeyDelete {
			diags.AddAttributeWarning(path.Root("publish_cdnskey"), "CDS and CDNSKEY disagree",
				`One of publish_cds and publish_cdnskey asks the parent to delete the zone's DS records ("0"), the other `+
					`publishes the keys. Parents may ignore inconsistent records (RFC 8078): use "0" for both or for none.`)
		}
	}
	return diags
}

// publishCDSMetadata returns the PUBLISH-CDS metadata for a publish_cds:
// one value with the digest types separated by commas, as pdnsutil writes
// it (PowerDNS ignores further values). An empty set is the value "", which
// publishes no CDS records, also if the server sets default-publish-cds.
func publishCDSMetadata(set types.Set) []string {
	digests := knownStrings(set)
	slices.SortFunc(digests, func(a, b string) int {
		x, _ := strconv.Atoi(a)
		y, _ := strconv.Atoi(b)
		return x - y
	})
	return []string{strings.Join(digests, ",")}
}

// cdsMetadataChanges returns the CDS metadata an apply writes: each kind
// whose attribute differs from the state, with no values (which removes the
// kind) when it is no longer configured. A new zone has a null state.
func cdsMetadataChanges(plan, state ZoneResourceModel) []pdns_client.Metadata {
	var changes []pdns_client.Metadata
	if !plan.PublishCDS.Equal(state.PublishCDS) {
		change := pdns_client.Metadata{Kind: metadataPublishCDS}
		if !plan.PublishCDS.IsNull() {
			change.Metadata = publishCDSMetadata(plan.PublishCDS)
		}
		changes = append(changes, change)
	}
	if !plan.PublishCDNSKEY.Equal(state.PublishCDNSKEY) {
		change := pdns_client.Metadata{Kind: metadataPublishCDNSKEY}
		if !plan.PublishCDNSKEY.IsNull() {
			change.Metadata = []string{plan.PublishCDNSKEY.ValueString()}
		}
		changes = append(changes, change)
	}
	return changes
}

// writeCDSMetadata writes the changes of cdsMetadataChanges. Each kind is
// replaced on its own, so other metadata of the zone (e.g. the TSIG keys of
// pdns_zone_tsig_key) is not touched; the zone lock serializes the writes
// with the provider's other metadata writers of the zone.
func (d *PDNSProviderData) writeCDSMetadata(ctx context.Context, zone string, changes []pdns_client.Metadata) error {
	if len(changes) == 0 {
		return nil
	}
	unlock := d.lockZone(zone)
	defer unlock()
	for _, change := range changes {
		if err := d.pdnsClient.SetZoneMetadata(ctx, zone, change.Kind, change.Metadata); err != nil {
			return fmt.Errorf("setting %s of zone %s: %w", change.Kind, zone, err)
		}
	}
	return nil
}

// readCDSSettings refreshes publish_cds and publish_cdnskey. They are only
// read while they are managed (not null in state): unset, the provider
// leaves the metadata alone and does not report it. Metadata that is not
// set reads as null, so that the next apply writes it again.
func (d *PDNSProviderData) readCDSSettings(ctx context.Context, data *ZoneResourceModel) error {
	if data.PublishCDS.IsNull() && data.PublishCDNSKEY.IsNull() {
		return nil
	}
	metadata, err := d.pdnsClient.ListZoneMetadata(ctx, data.Name.ValueString())
	if err != nil {
		return err
	}
	if !data.PublishCDS.IsNull() {
		data.PublishCDS = publishCDSValue(metadata)
	}
	if !data.PublishCDNSKEY.IsNull() {
		data.PublishCDNSKEY = publishCDNSKEYValue(metadata)
	}
	return nil
}

// firstMetadataValue returns the value of a metadata kind that PowerDNS
// uses, its first one, and whether the kind is set. Kinds are compared
// exactly, as PowerDNS looks them up: a "publish-cds" written to the
// database by other means is not PUBLISH-CDS, and PowerDNS ignores it.
func firstMetadataValue(metadata []pdns_client.Metadata, kind string) (string, bool) {
	for _, md := range metadata {
		if md.Kind == kind && len(md.Metadata) > 0 {
			return md.Metadata[0], true
		}
	}
	return "", false
}

// publishCDSValue returns publish_cds for the zone's metadata: the digest
// types split as PowerDNS splits them (at commas and spaces) without
// duplicates, an empty set
// for "", null if PUBLISH-CDS is not set.
func publishCDSValue(metadata []pdns_client.Metadata) types.Set {
	value, ok := firstMetadataValue(metadata, metadataPublishCDS)
	if !ok {
		return types.SetNull(types.StringType)
	}
	elements := []attr.Value{}
	for _, digest := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' }) {
		if e := types.StringValue(digest); !slices.ContainsFunc(elements, e.Equal) {
			elements = append(elements, e)
		}
	}
	return types.SetValueMust(types.StringType, elements)
}

// publishCDNSKEYValue returns publish_cdnskey for the zone's metadata, null
// if PUBLISH-CDNSKEY is not set.
func publishCDNSKEYValue(metadata []pdns_client.Metadata) types.String {
	value, ok := firstMetadataValue(metadata, metadataPublishCDNSKEY)
	if !ok {
		return types.StringNull()
	}
	return types.StringValue(value)
}
