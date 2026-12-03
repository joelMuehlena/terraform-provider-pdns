# Conservative algorithm rollover (ECDSA P-256 to Ed25519), phase "new
# RRSIGs": a KSK and a ZSK of the new algorithm sign the zone, but are not
# published yet. Wait at least the largest TTL of the zone, including the
# SOA TTL and the SOA MINIMUM.
publish_cds = []
keys = {
  ksk3     = { type = "ksk", active = true }
  zsk2     = { type = "zsk", active = true }
  ksk-ed01 = { type = "ksk", algorithm = "ed25519", active = true, published = false }
  zsk-ed01 = { type = "zsk", algorithm = "ed25519", active = true, published = false }
}
