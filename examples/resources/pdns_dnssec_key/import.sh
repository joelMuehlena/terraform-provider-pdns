# DNSSEC keys are imported by `<zone>/<key_id>`, the key id as shown by
# `pdnsutil zone list-keys` or the API. A missing trailing dot of the zone is
# added. The key id is split off at the last "/", so RFC 2317 zones such as
# `0/26.2.0.192.in-addr.arpa.` work too.
#
# The import sets algorithm to the name PowerDNS returns in lower case (e.g.
# ecdsap256sha256) and key_type to zsk, or to what PowerDNS reports for a KSK or
# CSK. Another spelling of the same algorithm in the configuration (ecdsa256),
# or ksk instead of csk, only updates the state on the next apply.
terraform import pdns_dnssec_key.ksk example.com./3
