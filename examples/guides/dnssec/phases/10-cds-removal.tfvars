# ksk2 is deleted, so the CDS and CDNSKEY records only show ksk3. Wait until
# the parent has removed the DS record of ksk2.
publish_cds = ["2"]
keys = {
  ksk3 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
