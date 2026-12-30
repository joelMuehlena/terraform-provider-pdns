# Registry image of the OCI dry run (the oci job in .github/workflows/ci.yml),
# read from this FROM line by the job. Not built: the file only pins the
# version and digest so that Dependabot (docker ecosystem) proposes updates.
FROM docker.io/library/registry:3.1.5@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586
