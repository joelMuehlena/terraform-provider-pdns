# KSK double-signature rollover, phase "new DNSKEY": ksk2 is published and
# signs the DNSKEY RRset next to ksk1. Wait at least the DNSKEY TTL, then
# replace the DS of ksk1 at the parent with the DS of ksk2 (output ds), and
# wait at least the TTL of the old DS record at the parent.
keys = {
  ksk1 = { type = "ksk", active = true }
  ksk2 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
