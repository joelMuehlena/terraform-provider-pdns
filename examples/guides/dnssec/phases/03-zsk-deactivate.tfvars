# Phase "new RRSIGs", second apply: zsk1 no longer signs, but stays
# published. Then wait at least the largest TTL of the zone, including the
# SOA TTL and the SOA MINIMUM.
keys = {
  ksk1 = { type = "ksk", active = true }
  zsk1 = { type = "zsk", active = false }
  zsk2 = { type = "zsk", active = true }
}
