# Registry image of the OCI dry run (the oci job in .github/workflows/ci.yml),
# read from this FROM line by the job. Not built: the file only pins the
# version and digest so that Dependabot (docker ecosystem) proposes updates.
FROM docker.io/library/registry:3.1.4@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a
