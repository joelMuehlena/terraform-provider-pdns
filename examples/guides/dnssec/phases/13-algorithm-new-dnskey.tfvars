# Phase "new DNSKEY": the new keys are published. Wait at least the DNSKEY
# TTL, then replace the DS of ksk3 at the parent with the DS of ksk-ed01
# (output ds), and wait at least the TTL of the old DS record at the parent.
publish_cds = []
keys = {
  ksk3     = { type = "ksk", active = true }
  zsk2     = { type = "zsk", active = true }
  ksk-ed01 = { type = "ksk", algorithm = "ed25519", active = true }
  zsk-ed01 = { type = "zsk", algorithm = "ed25519", active = true }
}
