# ZSK pre-publish rollover, phase "new DNSKEY": zsk2 is published, but does
# not sign yet. Then wait at least the DNSKEY TTL (the SOA MINIMUM).
keys = {
  ksk1 = { type = "ksk", active = true }
  zsk1 = { type = "zsk", active = true }
  zsk2 = { type = "zsk", active = false }
}
