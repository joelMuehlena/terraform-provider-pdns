# KSK rollover through CDS (RFC 7344): ksk3 is published but does not sign,
# and the zone publishes CDS and CDNSKEY records for ksk2 and ksk3. Wait
# until the parent has DS records for both, then at least the TTL of the old
# DS record at the parent.
publish_cds = ["2"]
keys = {
  ksk2 = { type = "ksk", active = true }
  ksk3 = { type = "ksk", active = false }
  zsk2 = { type = "zsk", active = true }
}
