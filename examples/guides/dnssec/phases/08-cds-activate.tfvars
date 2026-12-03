# ksk3 signs the DNSKEY RRset too. No wait before the next apply.
publish_cds = ["2"]
keys = {
  ksk2 = { type = "ksk", active = true }
  ksk3 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
