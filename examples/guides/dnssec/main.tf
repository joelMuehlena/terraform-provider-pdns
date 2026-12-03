# A zone signed with pdns_dnssec_key resources whose keys are rolled in
# stages: each phase of a rollover is one apply with another -var-file from
# phases/ (see the DNSSEC guide). Terraform cannot wait for TTLs; wait
# between the applies as the guide says.
#
#   export TF_VAR_pdns_api_key=...   # the API key, never in a file
#   terraform apply -var-file=phases/00-initial.tfvars
#   terraform apply -var-file=phases/01-zsk-new-dnskey.tfvars
#   ...
#
# The API endpoint defaults to the local acceptance test server of this
# repository (test/acc/run.sh with KEEP=1, whose API key is acc-test-key).

terraform {
  required_providers {
    pdns = {
      source = "joelmuehlena/pdns"
    }
  }
}

# Plain HTTP only for a local test server: elsewhere use https://, or the
# API key and the zone's changes cross the network in clear text.
variable "pdns_endpoint" {
  type    = string
  default = "http://127.0.0.1:8081"
}

# No default: pass it in the environment (TF_VAR_pdns_api_key), so that it
# is in no file of the configuration.
variable "pdns_api_key" {
  type      = string
  sensitive = true
}

provider "pdns" {
  endpoint = var.pdns_endpoint
  api_key  = var.pdns_api_key
}

variable "zone" {
  type    = string
  default = "rollover.example."
}

# The keys of the zone by a name of your choice that never changes for a
# key: a new key is a new entry, never an edited one (a changed type,
# algorithm or bits replaces the key, and with it the DS at the parent).
variable "keys" {
  type = map(object({
    type      = string # ksk, zsk or csk
    algorithm = optional(string, "ecdsa256")
    bits      = optional(number) # RSA only
    active    = bool
    published = optional(bool, true)
  }))
}

# CDS digest types for a parent that scans for CDS records, e.g. ["2"]
# (CDNSKEY records are published along with them), or ["0"] to ask the
# parent to delete the DS records; [] publishes none. Unset (null), the
# provider leaves the zone's PUBLISH-CDS and PUBLISH-CDNSKEY metadata alone,
# but going from a value to null removes the metadata.
variable "publish_cds" {
  type    = set(string)
  default = null
}

resource "pdns_zone" "this" {
  name = var.zone

  nameservers = [
    { hostname = "ns1.example.net." },
    { hostname = "ns2.example.net." },
  ]

  # TTL of the SOA, NS and glue records.
  ttl = 3600

  soa = {
    rname = "hostmaster"
    # The SOA MINIMUM field: the negative caching TTL, and the TTL
    # PowerDNS serves the DNSKEY, CDS and CDNSKEY records with.
    ttl = 3600
  }

  # Leave dnssec unset: the keys below sign the zone, and dnssec = false
  # would delete them all.

  publish_cds = var.publish_cds
  publish_cdnskey = (
    var.publish_cds == null ? null :
    length(var.publish_cds) == 0 ? "" :
    contains(var.publish_cds, "0") ? "0" : "1"
  )
}

resource "pdns_dnssec_key" "this" {
  for_each = var.keys

  # From the zone resource, so that the zone exists before its keys and is
  # destroyed after them.
  zone      = pdns_zone.this.name
  key_type  = each.value.type
  algorithm = each.value.algorithm
  bits      = each.value.bits
  active    = each.value.active
  published = each.value.published

  # Should a change ever replace a key, the new key is created before the
  # old one is deleted, so the zone is never left without an active key.
  # This does not make a replacement a safe rollover: there is no wait in
  # between, and a replaced KSK no longer matches the DS at the parent.
  lifecycle {
    create_before_destroy = true
  }
}

# The DNSKEY records PowerDNS publishes (published = true).
output "dnskeys" {
  value = { for name, key in pdns_dnssec_key.this : name => key.dnskey if key.published }
}

# The SHA-256 DS records of the published KSKs and CSKs, for the parent.
# Selected by the configured type, not by a non-empty ds: PowerDNS also
# returns a DS for a ZSK while its algorithm has no active KSK and ZSK pair
# (it then reports the ZSK as a CSK, see server_key_type). The digest is
# selected by its type (the third field), not by its position: PowerDNS 5.x
# returns SHA-256 and SHA-384, 4.9 more.
output "ds" {
  value = {
    for name, key in pdns_dnssec_key.this : name => one([for ds in key.ds : ds if split(" ", ds)[2] == "2"])
    if var.keys[name].type != "zsk" && key.published
  }
}
