resource "pdns_zone" "example_com" {
  name = "example.com."

  nameservers = [
    { hostname = "ns1.example.net." },
    { hostname = "ns2.example.net." },
  ]

  soa = {
    rname = "hostmaster"
  }

  # Leave dnssec unset: the keys below sign the zone, and dnssec = false would
  # delete them all. NSEC3 (nsec3param = "1 0 0 -") can be added in a later
  # apply, once a key is active.
}

# A KSK and a ZSK, as PowerDNS reports a split key set when both are active.
resource "pdns_dnssec_key" "ksk" {
  zone      = pdns_zone.example_com.name
  key_type  = "ksk"
  algorithm = "ecdsa256"
  active    = true

  # Its DS is at the parent: never replace it by accident, roll it in stages
  # (see the DNSSEC guide).
  lifecycle {
    prevent_destroy = true
  }
}

resource "pdns_dnssec_key" "zsk" {
  zone      = pdns_zone.example_com.name
  key_type  = "zsk"
  algorithm = "ecdsa256"
  active    = true

  # A replacement adds the new key before it deletes the old one.
  lifecycle {
    create_before_destroy = true
  }
}

# Or a single combined signing key.
resource "pdns_dnssec_key" "csk" {
  zone      = "example.org."
  key_type  = "csk"
  algorithm = "ed25519"
  active    = true
}

# RSA keys need a size.
resource "pdns_dnssec_key" "rsa" {
  zone      = "example.net."
  key_type  = "csk"
  algorithm = "rsasha256"
  bits      = 2048
  active    = true
}

# An existing private key, e.g. from `dnssec-keygen -a ECDSAP256SHA256` (the
# .private file) or `pdnsutil zone export-key`. privatekey_wo is write-only
# (Terraform/OpenTofu >= 1.11): it is never stored in state or plan. Take it
# from a file or an ephemeral source, not from a literal in the configuration.
# Keep the .private file out of version control (e.g. in .gitignore): it is
# the private key.
# Pass it through a variable only if that is `ephemeral = true`: saved plan
# files contain the values of other variables, also sensitive ones.
resource "pdns_dnssec_key" "imported" {
  zone                  = "example.org."
  key_type              = "ksk"
  privatekey_wo         = file("${path.module}/Kexample.org.+013+12345.private")
  privatekey_wo_version = 1
  active                = true

  # A new privatekey_wo is only imported when privatekey_wo_version changes,
  # which replaces the key. Roll keys in stages with a second resource; this
  # at least makes a version bump add the new key before it deletes the old.
  lifecycle {
    create_before_destroy = true
  }
}

# The SHA-256 DS record of the KSK, for the parent zone.
output "example_com_ds" {
  value = one([for ds in pdns_dnssec_key.ksk.ds : ds if split(" ", ds)[2] == "2"])
}
