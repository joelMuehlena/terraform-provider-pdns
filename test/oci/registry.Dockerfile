# Registry image of the OCI dry run (the oci job in .github/workflows/ci.yml),
# read from this FROM line by the job. Not built: the file only pins the
# version and digest so that Dependabot (docker ecosystem) proposes updates.
FROM docker.io/library/registry:3.1.3@sha256:29172d09b5bc18e830ee72cb587f969766f6305b479daacab52575e1bbc27469
