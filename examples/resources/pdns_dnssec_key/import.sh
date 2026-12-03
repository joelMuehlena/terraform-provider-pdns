# DNSSEC keys are imported by `<zone>/<key_id>`, the key id as shown by
# `pdnsutil zone list-keys` or the API. A missing trailing dot of the zone is
# added. The key id is split off at the last "/", so RFC 2317 zones such as
# `0/26.2.0.192.in-addr.arpa.` work too.
#
# The import sets algorithm to the name PowerDNS returns in lower case (e.g.
# ecdsap256sha256) and key_type to zsk, or to what PowerDNS reports for a KSK or
# CSK. Another spelling of the same algorithm in the configuration (ecdsa256),
# or ksk instead of csk, only updates the state on the next apply.
#
# For a key the configuration imports with privatekey_wo, the import cannot
# set privatekey_wo_version. The next plan compares privatekey_wo with the
# DNSKEY of the key: if it is the same key, the apply only sets
# privatekey_wo_version in state; otherwise the key is replaced. Ed448 keys
# cannot be compared and would be replaced: keep them with
# lifecycle { ignore_changes = [privatekey_wo_version] }.
terraform import pdns_dnssec_key.ksk example.com./3
