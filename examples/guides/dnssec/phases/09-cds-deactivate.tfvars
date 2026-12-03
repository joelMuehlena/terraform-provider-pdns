# ksk2 no longer signs. Wait at least the DNSKEY TTL.
publish_cds = ["2"]
keys = {
  ksk2 = { type = "ksk", active = false }
  ksk3 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
