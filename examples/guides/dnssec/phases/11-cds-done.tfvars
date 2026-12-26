# The zone no longer publishes CDS and CDNSKEY records. Keep publish_cds
# instead if the parent should follow the next rollover too. ([] rather than
# removing publish_cds, which would remove the metadata and leave it to the
# server's default-publish-cds; the following phases keep [].)
publish_cds = []
keys = {
  ksk3 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
