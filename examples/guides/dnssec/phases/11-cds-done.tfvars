# The zone no longer publishes CDS and CDNSKEY records. Keep publish_cds
# instead if the parent should follow the next rollover too.
publish_cds = []
keys = {
  ksk3 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
