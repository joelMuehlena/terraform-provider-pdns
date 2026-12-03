---
page_title: "DNSSEC: signing zones and rolling keys"
subcategory: ""
description: |-
  Sign zones with PowerDNS's default keys or with pdns_dnssec_key, publish the DS record and CDS/CDNSKEY records for the parent, and roll keys in stages: ZSK pre-publish, KSK double-signature, KSK via CDS, algorithm rollover, CSK and emergency rollovers.
---

# DNSSEC: signing zones and rolling keys

PowerDNS signs zones on the fly ("live signing"): the keys are stored in its
database, and every answer is signed when it is sent. The provider manages the
keys through the PowerDNS API, with [`pdns_dnssec_key`](../resources/dnssec_key.md)
or with `dnssec` of [`pdns_zone`](../resources/zone.md).

This guide follows the PowerDNS guides for
[ZSK rollovers](https://doc.powerdns.com/authoritative/guides/zskroll.html),
[KSK rollovers](https://doc.powerdns.com/authoritative/guides/kskroll.html),
[KSK rollovers with CDS/CDNSKEY](https://doc.powerdns.com/authoritative/guides/kskrollcdnskey.html)
and [algorithm rollovers](https://doc.powerdns.com/authoritative/guides/algoroll.html),
which are based on [RFC 6781](https://www.rfc-editor.org/rfc/rfc6781) section 4.
Read them, and that section, before rolling keys in production. It applies to
PowerDNS 4.9, 5.0 and 5.1; differences are noted.

## Signing a zone

A zone is signed while it has at least one **active** key (`dnssec` of the
zone then reads `true`). There are two ways to get there; use one per zone.

**PowerDNS's default keys:** set `dnssec = true` on the zone. PowerDNS adds its
default keys, as configured by `default-ksk-algorithm` and
`default-zsk-algorithm`: by default a single active ECDSA P-256 (algorithm 13)
key that signs everything (a CSK). NSEC3 can be set in the same apply. The
keys are not visible to Terraform, so they cannot be rolled with it; roll them
with `pdnsutil` or switch to explicit keys (import the keys with
`terraform import pdns_dnssec_key.<name> <zone>/<key_id>` and remove `dnssec`
from the zone).

```terraform
resource "pdns_zone" "example" {
  name       = "example.com."
  dnssec     = true
  nsec3param = "1 0 0 -"
  # ...
}
```

**Explicit keys:** one `pdns_dnssec_key` per key, and `dnssec` of the zone
**not set**:

```terraform
resource "pdns_zone" "example" {
  name = "example.com."
  # no dnssec
  # ...
}

resource "pdns_dnssec_key" "ksk" {
  zone      = pdns_zone.example.name
  key_type  = "ksk"
  algorithm = "ecdsa256"
  active    = true
}

resource "pdns_dnssec_key" "zsk" {
  zone      = pdns_zone.example.name
  key_type  = "zsk"
  algorithm = "ecdsa256"
  active    = true
}
```

Use `zone = pdns_zone.example.name` (not the name as a string): Terraform then
creates the zone before its keys and destroys the keys before the zone.

**Do not mix them.** `dnssec = false` makes PowerDNS **delete all keys of the
zone**, irreversibly, also those of `pdns_dnssec_key` (the plan shows a
warning). `dnssec = true` on a zone whose keys are all inactive adds a default
key next to them. To unsign a zone with explicit keys, first remove its DS
record at the parent and wait for the DS TTL, then remove the keys from the
configuration.

The provider refuses `dnssec = false` for a zone that is signed although it
never applied `dnssec = true` to it: a `dnssec = false` left over from earlier
examples next to `pdns_dnssec_key` would otherwise delete the keys on every
second apply, and the keys created again in the next one would no longer match
the DS record at the parent. The apply fails with "dnssec = false would delete
keys it did not add" before it changes the zone (the plan shows it as a
warning), also after an import or a provider upgrade. Destroying the zone is
not affected. Remove
`dnssec` from such a zone. To unsign it deliberately, set `dnssec = true` and
apply (the plan updates the zone without changing it), then set
`dnssec = false`.

A KSK and a ZSK, or a single CSK? A CSK (`key_type = "csk"`) is simpler: one
key, one DS record, and with ECDSA or Ed25519 the responses stay small. A
KSK/ZSK split lets you roll the ZSK without involving the parent. Both work
with the rollovers below.

## Generated and imported keys

With `algorithm` set, PowerDNS generates the key pair. Use `ecdsa256` (or
`ed25519`); RSA algorithms need `bits` (at least 2048). The private key stays
in PowerDNS: the provider never reads it, and it is not in the state.

To bring an existing key (e.g. from `dnssec-keygen` or `pdnsutil zone
export-key` on another server), set the write-only `privatekey_wo` (Terraform
or OpenTofu >= 1.11) and `privatekey_wo_version` instead of `algorithm`:

```terraform
resource "pdns_dnssec_key" "imported" {
  zone                  = pdns_zone.example.name
  key_type              = "ksk"
  privatekey_wo         = file("${path.module}/Kexample.com.+013+12345.private")
  privatekey_wo_version = 1
  active                = true
}
```

Keep `.private` files out of version control (e.g. in `.gitignore`) and
readable only by those who run Terraform: they hold the private key. Read the
key with `file()` or from an ephemeral resource, or pass it through a
variable declared `ephemeral = true`. Never through a plain (even `sensitive`)
variable: saved plan files contain the values of such variables. Write-only
values are not stored, so a changed `privatekey_wo` is only imported when
`privatekey_wo_version` changes, and that **replaces** the key. To roll an
imported key, add the new key as a new resource (or a new `for_each` entry)
instead, as below.

## NSEC or NSEC3

PowerDNS uses NSEC unless `nsec3param` is set. For NSEC3 use
`nsec3param = "1 0 0 -"` (no additional iterations, no salt, as RFC 9276
recommends). PowerDNS only accepts it on a signed zone: with explicit keys, add
it in an apply after the first one that activated a key. Do not switch between
NSEC and NSEC3 on zones signed with algorithms 5, 6 or 7.

## The DS record for the parent

The parent zone needs a DS record of the zone's KSK (or CSK). The `ds`
attribute of a KSK or CSK lists its DS records as
`<key tag> <algorithm> <digest type> <digest>`. Select the one you need by its
**digest type**, the third field, not by its position in the list: PowerDNS 5.x
returns SHA-256 (2) and SHA-384 (4), 4.9 more. Most parents want SHA-256:

```terraform
output "ds" {
  value = one([for ds in pdns_dnssec_key.ksk.ds : ds if split(" ", ds)[2] == "2"])
}
```

`ds` is only filled while PowerDNS reports the key as a KSK or CSK (see
`server_key_type`), and a ZSK is reported as a CSK, with DS records, while its
algorithm has no active KSK and ZSK pair, e.g. right after the first apply,
until the next refresh. Pick DS records by the `key_type` you configured, not
by a non-empty `ds`.

## CDS and CDNSKEY

If the parent scans for CDS/CDNSKEY records (RFC 7344, RFC 8078), it can update
the DS records itself. Set on the zone:

```terraform
resource "pdns_zone" "example" {
  # ...
  publish_cds     = ["2"]
  publish_cdnskey = "1"
}
```

PowerDNS then publishes a CDS (and CDNSKEY) record for **every published key
it reports as KSK or CSK**, also inactive ones. That is what the CDS rollover
below relies on, but it also means: in a zone signed by a CSK alone, a new,
published ZSK is reported as a CSK too and gets a CDS record. `["0"]` and `"0"`
ask the parent to delete the DS records; remove the attributes to stop
publishing.

## Rolling keys

Every rollover below is a sequence of applies, the **phases**, with waits in
between. Terraform cannot wait for TTLs, and a single apply that replaces a key
does everything at once: that breaks validation for resolvers that cached the
old keys or signatures. So:

- **Never change a key into another key.** A new key is a new resource (or a new
  `for_each` entry); changing `algorithm`, `bits`, `zone`, `privatekey_wo_version`
  or between `zsk` and `ksk`/`csk` replaces a key in one apply. The plan warns
  ("Replacing an active DNSSEC key").
- Change `active` and `published` in place, one phase at a time.
- **Remove the old key last**, in its own apply, after the waits.
- Within one apply, the order in which Terraform changes several keys is not
  defined. Activate a new key in one apply and deactivate the old one in the
  next (no wait needed in between), so the zone never depends on the order.

### What to wait for

- **DNSKEY TTL:** PowerDNS serves the DNSKEY (and CDS, CDNSKEY and NSEC3PARAM)
  records with the SOA **MINIMUM** field as TTL: `soa.ttl` of `pdns_zone`
  (11200 seconds by default). Not the zone's `ttl`.
- **Largest TTL of the zone:** the largest TTL of any record, including the SOA
  TTL (`ttl` of `pdns_zone`) and the SOA MINIMUM (`soa.ttl`), which is the
  negative caching TTL (NSEC/NSEC3 records).
- **DS TTL at the parent:** `dig DS example.com @<parent nameserver>`, e.g. one
  of `c.gtld-servers.net` for `.com`.
- **Caches of PowerDNS itself:** answers are cached for `cache-ttl` (20
  seconds by default), and key changes do not purge them. Other PowerDNS
  servers sharing the database also cache the keys for `dnssec-key-cache-ttl`
  (30 seconds) and the zone metadata (`PUBLISH-CDS`, `PUBLISH-CDNSKEY`) for
  `zone-metadata-cache-ttl` (60 seconds). Small next to the TTLs above, but
  wait a minute before checking (or purge with `pdns_control purge
  example.com$`).
- **Secondaries:** with AXFR replication, the secondaries must pick up every
  phase before you wait. PowerDNS 5.0 and later increase the SOA serial on key
  changes through the API, as the zone's `SOA-EDIT-API` says (`DEFAULT` for
  zones created through the API); 4.9 does not, so increase it there
  (`pdnsutil increase-serial example.com`, or any record change). Changes of
  `publish_cds` and `publish_cdnskey` (zone metadata) do not increase it on
  any version. Zones replicated through the database do not need this.

### What to check between phases

Ask every authoritative server of the zone, and look at the DNSKEY RRset, which
keys sign it and which keys sign the zone's data:

```shell
dig +dnssec +multi DNSKEY example.com @ns1.example.net   # key tags in the comments
dig +dnssec SOA example.com @ns1.example.net             # RRSIG: the key tag follows the two timestamps
dig DS example.com @<parent nameserver>                  # the DS records and their TTL
delv example.com SOA                                     # "fully validated" through the chain of trust
```

`pdnsutil zone show example.com` (`show-zone` before 5.0) lists the keys with
their ids, tags and DS records, `pdnsutil zone check example.com`
(`check-zone`) checks the zone. External checkers such as [DNSViz](https://dnsviz.net/) show the whole
chain of trust. `terraform plan` must show no changes after each apply.

### The example configuration

[`examples/guides/dnssec`](https://github.com/joelmuehlena/terraform-provider-pdns/tree/main/examples/guides/dnssec)
keeps the keys in a map. Each phase is a `-var-file` from its `phases/`
directory; it runs through all rollovers below against a PowerDNS server, e.g.
the acceptance test server of the repository (`KEEP=1 test/acc/run.sh`, API
key `acc-test-key`; its default endpoint, plain HTTP on `127.0.0.1`, is only
for such a local test server). Pass the API key in the environment, not in a
file:

```shell
export TF_VAR_pdns_api_key=... # e.g. read from your secret store
terraform apply -var-file=phases/00-initial.tfvars
terraform apply -var-file=phases/01-zsk-new-dnskey.tfvars
# wait, check, and so on
```

```terraform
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
```

The names of the map are yours, but a name stands for one key for its whole
life: adding an entry creates a key, editing `active`/`published` changes it in
place, removing the entry deletes it. `create_before_destroy` keeps an
unintended replacement from leaving the zone without an active key; it does not
make it a rollover. `prevent_destroy` would also guard against a replacement,
but it blocks the removal of the old key in the last phase as well, so it
fits single keys (e.g. a CSK) better than a map.

### ZSK pre-publish rollover

RFC 6781 section 4.1.1.1, the PowerDNS ZSK rollover guide. The new ZSK has the
same algorithm as the old one.

**1. New DNSKEY:** add the new ZSK, inactive (and published).

```terraform
# ZSK pre-publish rollover, phase "new DNSKEY": zsk2 is published, but does
# not sign yet. Then wait at least the DNSKEY TTL (the SOA MINIMUM).
keys = {
  ksk1 = { type = "ksk", active = true }
  zsk1 = { type = "zsk", active = true }
  zsk2 = { type = "zsk", active = false }
}
```

Check that the DNSKEY RRset has both ZSKs. Wait at least the **DNSKEY TTL**.

**2. New RRSIGs:** activate the new ZSK, and in the next apply deactivate the
old one, which stays published.

```terraform
# Phase "new RRSIGs", first apply: zsk2 signs too. No wait before the next
# apply.
keys = {
  ksk1 = { type = "ksk", active = true }
  zsk1 = { type = "zsk", active = true }
  zsk2 = { type = "zsk", active = true }
}
```

```terraform
# Phase "new RRSIGs", second apply: zsk1 no longer signs, but stays
# published. Then wait at least the largest TTL of the zone, including the
# SOA TTL and the SOA MINIMUM.
keys = {
  ksk1 = { type = "ksk", active = true }
  zsk1 = { type = "zsk", active = false }
  zsk2 = { type = "zsk", active = true }
}
```

Check that the zone's records are only signed by the new ZSK. Wait at least
the **largest TTL of the zone**.

**3. DNSKEY removal:** remove the old ZSK.

```terraform
# Phase "DNSKEY removal": zsk1 is deleted. The rollover is complete one more
# DNSKEY TTL later.
keys = {
  ksk1 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
```

The rollover is complete one more DNSKEY TTL later.

### KSK double-signature rollover

RFC 6781 section 4.1.2, the PowerDNS KSK rollover guide. The DS record at the
parent is changed by hand.

**1. New DNSKEY:** add the new KSK, active and published. Both KSKs sign the
DNSKEY RRset.

```terraform
# KSK double-signature rollover, phase "new DNSKEY": ksk2 is published and
# signs the DNSKEY RRset next to ksk1. Wait at least the DNSKEY TTL, then
# replace the DS of ksk1 at the parent with the DS of ksk2 (output ds), and
# wait at least the TTL of the old DS record at the parent.
keys = {
  ksk1 = { type = "ksk", active = true }
  ksk2 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
```

Check that the DNSKEY RRset has both KSKs and is signed by both. Wait at
least the **DNSKEY TTL**.

**2. DS change:** at the parent, replace the DS record of the old KSK with the
one of the new KSK (`ds` output). Check that the parent serves it. Wait at
least the **TTL of the old DS record**.

**3. DNSKEY removal:** remove the old KSK.

```terraform
# Phase "DNSKEY removal": ksk1 is deleted. The rollover is complete one more
# DNSKEY TTL later.
keys = {
  ksk2 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
```

The rollover is complete one more DNSKEY TTL later.

### KSK rollover with CDS/CDNSKEY

RFC 7344 appendix B, the PowerDNS "KSK rollover using CDS and CDNSKEY" guide,
for a parent that scans for CDS/CDNSKEY records.

**1.** Add the new KSK, **inactive** (and published), and publish CDS/CDNSKEY
records. They now list the old and the new KSK.

```terraform
# KSK rollover through CDS (RFC 7344): ksk3 is published but does not sign,
# and the zone publishes CDS and CDNSKEY records for ksk2 and ksk3. Wait
# until the parent has DS records for both, then at least the TTL of the old
# DS record at the parent.
publish_cds = ["2"]
keys = {
  ksk2 = { type = "ksk", active = true }
  ksk3 = { type = "ksk", active = false }
  zsk2 = { type = "zsk", active = true }
}
```

Wait until the parent has DS records for **both** KSKs (`dig DS`), then
wait at least the **TTL of the old DS record**: once the old KSK stops
signing, a resolver that still has only its DS record cached cannot validate
the zone (RFC 7344 appendix B; the PowerDNS guide does not mention this wait).

**2.** Activate the new KSK, and in the next apply deactivate the old one.

```terraform
# ksk3 signs the DNSKEY RRset too. No wait before the next apply.
publish_cds = ["2"]
keys = {
  ksk2 = { type = "ksk", active = true }
  ksk3 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
```

```terraform
# ksk2 no longer signs. Wait at least the DNSKEY TTL.
publish_cds = ["2"]
keys = {
  ksk2 = { type = "ksk", active = false }
  ksk3 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
```

Wait at least the **DNSKEY TTL**.

**3.** Remove the old KSK. The CDS/CDNSKEY records now only list the new one.

```terraform
# ksk2 is deleted, so the CDS and CDNSKEY records only show ksk3. Wait until
# the parent has removed the DS record of ksk2.
publish_cds = ["2"]
keys = {
  ksk3 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
```

Wait until the parent has removed the DS record of the old KSK.

**4.** Optionally stop publishing CDS/CDNSKEY records (`publish_cds = []`), or keep
them for the next rollover.

```terraform
# The zone no longer publishes CDS and CDNSKEY records. Keep publish_cds
# instead if the parent should follow the next rollover too. ([] rather than
# removing publish_cds, which would remove the metadata and leave it to the
# server's default-publish-cds; the following phases keep [].)
publish_cds = []
keys = {
  ksk3 = { type = "ksk", active = true }
  zsk2 = { type = "zsk", active = true }
}
```

### Algorithm rollover

RFC 6781 section 4.1.4 ("conservative" approach), the PowerDNS algorithm
rollover guide: the new keys sign the zone before they are published, and the
old keys keep signing after they are unpublished. During the rollover,
responses carry signatures of both algorithms and are larger; make sure they
get through (also over TCP). Before you start, make sure the parent accepts DS
records of the new algorithm; resolvers that do not support it treat the zone
as insecure once the DS points to it. With a CSK, there is only one key per
algorithm.

**1. New RRSIGs:** add a KSK and a ZSK of the new algorithm, active but **not
published**.

```terraform
# Conservative algorithm rollover (ECDSA P-256 to Ed25519), phase "new
# RRSIGs": a KSK and a ZSK of the new algorithm sign the zone, but are not
# published yet. Wait at least the largest TTL of the zone, including the
# SOA TTL and the SOA MINIMUM.
publish_cds = []
keys = {
  ksk3     = { type = "ksk", active = true }
  zsk2     = { type = "zsk", active = true }
  ksk-ed01 = { type = "ksk", algorithm = "ed25519", active = true, published = false }
  zsk-ed01 = { type = "zsk", algorithm = "ed25519", active = true, published = false }
}
```

Check that the zone's records are signed with both algorithms. Wait at least
the **largest TTL of the zone**.

**2. New DNSKEY:** publish the new keys.

```terraform
# Phase "new DNSKEY": the new keys are published. Wait at least the DNSKEY
# TTL, then replace the DS of ksk3 at the parent with the DS of ksk-ed01
# (output ds), and wait at least the TTL of the old DS record at the parent.
publish_cds = []
keys = {
  ksk3     = { type = "ksk", active = true }
  zsk2     = { type = "zsk", active = true }
  ksk-ed01 = { type = "ksk", algorithm = "ed25519", active = true }
  zsk-ed01 = { type = "zsk", algorithm = "ed25519", active = true }
}
```

Wait at least the **DNSKEY TTL**.

**3. New DS:** at the parent, replace the DS record of the old KSK with the one
of the new KSK. Wait at least the **TTL of the old DS record**.

**4. DNSKEY removal:** unpublish the old keys; they keep signing.

```terraform
# Phase "DNSKEY removal": the old keys are no longer published, but still
# sign. Wait at least the DNSKEY TTL.
publish_cds = []
keys = {
  ksk3     = { type = "ksk", active = true, published = false }
  zsk2     = { type = "zsk", active = true, published = false }
  ksk-ed01 = { type = "ksk", algorithm = "ed25519", active = true }
  zsk-ed01 = { type = "zsk", algorithm = "ed25519", active = true }
}
```

Wait at least the **DNSKEY TTL**.

**5. RRSIGs removal:** remove the old keys.

```terraform
# Phase "RRSIGs removal": the old keys are deleted. The rollover is complete
# once the old signatures have expired from caches (the largest TTL of the
# zone).
publish_cds = []
keys = {
  ksk-ed01 = { type = "ksk", algorithm = "ed25519", active = true }
  zsk-ed01 = { type = "zsk", algorithm = "ed25519", active = true }
}
```

The old signatures expire from caches within the largest TTL of the zone.

### CSK

A CSK signs everything and has the DS record, so roll it like a KSK: with
double signatures (add the new CSK active, wait the DNSKEY TTL, change the DS,
wait the TTL of the old DS record, remove the old CSK) or with CDS records (add
the new CSK inactive, wait until the parent has both DS records, then the TTL of
the old DS record and at least the DNSKEY TTL; activate the new CSK and
deactivate the old one, wait, remove the old CSK). The new CSK also signs the
zone's records: before it is the only one that signs them, its DNSKEY must be
in the caches (the DNSKEY TTL), and before you remove the old CSK, wait at
least the largest TTL of the zone after the new one started signing, not only
the DNSKEY TTL. Do not pre-publish a ZSK in a zone signed by a CSK alone while the zone
publishes CDS records: PowerDNS reports the inactive ZSK as a CSK and publishes
a CDS record for it.

### Emergency: replacing a compromised key

There is no shortcut that keeps the zone valid for every resolver: resolvers
cache the old DNSKEY RRset and signatures until their TTLs expire. RFC 6781
section 4.2 discusses the trade-off.

A compromised key can be used to forge signatures for as long as resolvers
trust it: while its DNSKEY is in the zone's DNSKEY RRset or in caches, and for
a KSK or CSK also while its DS record is at the parent or in caches.
**Deactivating it does not help**: what ends the trust is removing the key and
its DS record. Deactivating it before the new key is in the caches only makes
the zone bogus for resolvers that cached the DNSKEY RRset without the new key.
With Terraform:

- **ZSK:** add a new ZSK, active and published, next to the compromised one,
  which keeps signing. Remove the compromised ZSK once the new one is in all
  caches, after the DNSKEY TTL. Removing it earlier makes the zone bogus for
  resolvers that cached the DNSKEY RRset without the new ZSK; records cached
  with only the old signatures (from before the new ZSK signed) can fail to
  validate until the largest TTL of the zone.
- **KSK or CSK:** add a new KSK (or CSK), active and published, next to the
  compromised one, which keeps signing, and add its DS record at the parent
  next to the old one. After the DNSKEY TTL, remove the old DS record at the
  parent; after the TTL of the old DS record, remove the compromised key.
  Removing the old DS record earlier makes the zone bogus for resolvers that
  cached the DNSKEY RRset without the new key. If the key must not be trusted
  any longer at all, remove all DS records at the parent instead: the zone is
  insecure (not bogus) until you add the new DS record.
- Never "replace" the compromised key by changing its resource: with the
  default destroy-before-create, the zone has no active key in between.
- Anyone with the PowerDNS API key can read every private key
  (`GET /cryptokeys/{id}`), and the keys are in the backend database. If the
  key leaked from there, change the API key and secure the database first.

## Pitfalls

- **Replacing an active key** (a change of `algorithm`, `bits`, `zone`,
  `privatekey_wo_version` or between `zsk` and `ksk`/`csk`): Terraform deletes
  the old key before it creates the new one, unless `create_before_destroy` is
  set; if it was the zone's only active key, the zone is unsigned in between.
  Either way there is no wait, and a new KSK or CSK does not match the DS record
  at the parent. Roll keys with new resources as above; set
  `lifecycle { prevent_destroy = true }` on single keys whose DS is at the
  parent.
- **Deleting or deactivating the only active key** unsigns the zone. The
  provider does not prevent it; the apply warns ("Zone no longer signed").
  If the parent has a DS record, validating resolvers fail to resolve the
  zone.
- **`zone` as a string** instead of `pdns_zone.example.name`: Terraform may
  create keys before their zone exists, or destroy the zone (and with it its
  keys) before the key resources.
- **`key_type` and `server_key_type`:** PowerDNS stores only the DNSKEY flags
  (257 for KSK and CSK, 256 for ZSK) and reports the type from the zone's
  active keys: `ksk` and `zsk` only while an algorithm has both an active KSK
  and an active ZSK, otherwise `csk`, e.g. a single KSK. `key_type` is what you
  configure, `server_key_type` what PowerDNS reports, and it changes when other
  keys change. `ds` and `cds` follow it, after the next refresh.
- **A key deleted outside Terraform** is created again by the next apply: a
  new key, with another DS record. For a KSK or CSK, check the DS record at the
  parent before you apply. PowerDNS with gsqlite3 can give a new key the id of
  a deleted one; the provider compares the DNSKEY and does not mistake the new
  key for the old one ("DNSSEC key replaced").
- **`privatekey_wo_version`** imports a new key only by replacing the old one;
  see above.
- **`api_rectify = false` on a signed zone:** PowerDNS then does not rectify
  the zone after changes through the API, e.g. of `pdns_record`, so its
  NSEC/NSEC3 records go stale and validating resolvers can get bogus answers
  until the zone is rectified (`pdnsutil zone rectify example.com`). Leave
  `api_rectify` unset (the server's `default-api-rectify` is `yes` by default)
  or set it to `true`; the plan warns ("Signed zone without API rectify").
  `pdns_dnssec_key` rectifies the zone itself after key changes.

## Troubleshooting

- **"dnssec = false would delete keys it did not add":** the zone is signed
  by keys the provider did not add with `dnssec = true`; see
  [Signing a zone](#signing-a-zone).
- **`terraform plan` warnings:** "Replacing an active DNSSEC key" (see above),
  "dnssec = false deletes all DNSSEC keys", "dnssec = true adds a key" and
  "dnssec is only known at apply" (`pdns_zone.dnssec` together with keys),
  "Private key not imported" (`privatekey_wo` changed without
  `privatekey_wo_version`), "NSEC3 iterations or salt", "Signed zone without
  API rectify", "SHA-1 CDS digest" and "CDS and CDNSKEY disagree". Read them
  before you apply.
- **Refreshing `pdns_dnssec_key` fails with HTTP 500 (`stoull`):** the zone's
  `PUBLISH-CDS` metadata holds a value that is not a list of numbers, written
  outside Terraform (the API accepts anything); PowerDNS then fails to list the
  zone's keys. Fix the metadata (`pdnsutil zone set-publish-cds example.com 2`
  or `pdnsutil zone unset-publish-cds example.com`; `set-publish-cds` and
  `unset-publish-cds` before 5.0), or set `publish_cds` on the zone and apply only the
  zone first (`terraform apply -target=pdns_zone.example`), which writes a
  valid value; then apply the rest. Unknown digest types (e.g. `3`) make
  PowerDNS answer CDS queries with SERVFAIL; the provider only accepts valid
  ones.
- **"Zone already exists" after a failed apply:** if creating a zone fails
  after PowerDNS created it, the provider deletes it again; if that fails too
  (or the apply was interrupted), the zone is left without being in the state.
  Import it (`terraform import pdns_zone.example example.com.`) or delete it.
- **DNS answers do not change after an apply:** wait for `cache-ttl` (20
  seconds) or purge the packet cache, see above.
- **"Zone not rectified":** rectifying the zone after a key change failed; run
  `pdnsutil zone rectify example.com` (`rectify-zone` before 5.0).
