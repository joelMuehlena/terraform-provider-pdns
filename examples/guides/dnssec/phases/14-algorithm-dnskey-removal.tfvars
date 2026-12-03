# Phase "DNSKEY removal": the old keys are no longer published, but still
# sign. Wait at least the DNSKEY TTL.
publish_cds = []
keys = {
  ksk3     = { type = "ksk", active = true, published = false }
  zsk2     = { type = "zsk", active = true, published = false }
  ksk-ed01 = { type = "ksk", algorithm = "ed25519", active = true }
  zsk-ed01 = { type = "zsk", algorithm = "ed25519", active = true }
}
