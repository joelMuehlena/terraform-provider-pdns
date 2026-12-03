# Phase "RRSIGs removal": the old keys are deleted. The rollover is complete
# once the old signatures have expired from caches (the largest TTL of the
# zone).
publish_cds = []
keys = {
  ksk-ed01 = { type = "ksk", algorithm = "ed25519", active = true }
  zsk-ed01 = { type = "zsk", algorithm = "ed25519", active = true }
}
