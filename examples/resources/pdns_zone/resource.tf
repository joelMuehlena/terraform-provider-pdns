resource "pdns_zone" "example_com" {
  name = "example.com."

  nameservers = [
    {
      # Dual-stack glue: an A and an AAAA record at ns1.example.com.
      hostname  = "ns1",
      addresses = ["10.10.10.1", "2001:db8::1"]
    },
    {
      hostname  = "ns2",
      addresses = ["10.10.10.2"]
    },
    {
      # Outside the zone, so without glue records.
      hostname = "ns.example.net."
    }
  ]

  soa = {
    rname = "hostmaster"

    refresh = 10800
    retry   = 3600
    expire  = 604800
    ttl     = 3600
  }

}

# A zone signed with PowerDNS's default key (one active ECDSA P-256 key) and
# NSEC3 as RFC 9276 recommends: no additional iterations, no salt.
resource "pdns_zone" "signed_example_com" {
  name = "signed.example.com."

  dnssec     = true
  nsec3param = "1 0 0 -"

  nameservers = [
    { hostname = "ns1.example.net." },
    { hostname = "ns2.example.net." },
  ]

  soa = {
    rname = "hostmaster"
  }
}

# A zone signed with a pdns_dnssec_key that publishes CDS and CDNSKEY records
# for it, so that a parent that scans for them (RFC 7344, RFC 8078) takes over
# the DS record, e.g. during a KSK rollover. ["0"] and "0" would ask the
# parent to delete the DS records instead.
resource "pdns_zone" "cds_example_com" {
  name = "cds.example.com."

  publish_cds     = ["2"]
  publish_cdnskey = "1"

  nameservers = [
    { hostname = "ns1.example.net." },
    { hostname = "ns2.example.net." },
  ]

  soa = {
    rname = "hostmaster"
  }
}

resource "pdns_dnssec_key" "cds_example_com" {
  zone      = pdns_zone.cds_example_com.name
  key_type  = "csk"
  algorithm = "ecdsa256"
  active    = true
}
