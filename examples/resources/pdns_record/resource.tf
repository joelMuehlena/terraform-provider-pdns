resource "pdns_zone" "example_com" {
  name = "example.com."

  dnssec = false

  nameservers = [
    {
      hostname  = "ns1",
      addresses = ["10.10.10.1"]
    },
    {
      hostname  = "ns2",
      addresses = ["10.10.10.2"]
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

resource "pdns_record" "test_aaaa" {
  zone = pdns_zone.example_com.name

  name = "test"

  type = "AAAA"
  records = [
    "2345:425:2ca1::567:5673:23b5",
  ]
}

resource "pdns_record" "test2_a" {
  zone = pdns_zone.example_com.name

  name = "test2"

  type = "A"
  records = [
    "10.10.10.4",
  ]
}

# "@" (or "") addresses the zone apex, here example.com. itself.
resource "pdns_record" "apex_alias" {
  zone = pdns_zone.example_com.name

  name = "@"

  type = "ALIAS"
  records = [
    "test.example.com.",
  ]
}
