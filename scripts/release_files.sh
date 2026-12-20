#!/usr/bin/env bash
# The notes and files of a release (ADR-0085, docs/releasing.md).
#
#   bash scripts/release_files.sh <tag> <commit>
#
# <tag>     vX.Y.Z.  scripts/release.py check holds it against the version in
#           the tree and the CHANGELOG.
# <commit>  The commit main's CI built the images from: the tagged commit, or,
#           for the pull-request dry run, main's last commit whose CI passed.
#
# Finds the two images main's CI published for <commit> (ghcr.io, tag
# sha-<commit>): the api image on ghcr.io/<repo> and the worker image on
# ghcr.io/<repo>-worker (#1067/ADR-0133), and verifies each one's two
# attestations: SLSA provenance and SBOM, both signed by ci.yml on
# refs/heads/main for <commit>.  Then writes:
#
#   release/dist/ctiparsor-X.Y.Z.tar.gz                 git archive of HEAD
#   release/dist/ctiparsor-X.Y.Z-image.cdx.json         the api image's SBOM, as attested
#   release/dist/ctiparsor-X.Y.Z-worker-image.cdx.json  the worker image's SBOM, as attested
#   release/dist/SHA256SUMS                             the three files above
#   release/notes.md                                    scripts/release.py notes
#   release/image                                       name@digest of the api image
#   release/worker-image                                name@digest of the worker image
#   release/version                                     X.Y.Z
#
# Publishes nothing: the Release workflow attests and uploads these files.
# Needs git, docker with buildx, gh (GH_TOKEN), python3, GITHUB_REPOSITORY.
set -euo pipefail

tag=${1:?usage: release_files.sh <tag> <commit>}
commit=${2:?usage: release_files.sh <tag> <commit>}
repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}

version=$(python3 scripts/release.py check "$tag")
name="ghcr.io/${repo,,}"   # GHCR names are lowercase; the owner is not
worker_name="$name-worker"

digest_of() {  # digest_of NAME: the digest of the sha-<commit> tag main's CI pushed on NAME
    docker buildx imagetools inspect "$1:sha-$commit" --format '{{json .Manifest}}' \
      | python3 -c 'import json, sys; print(json.load(sys.stdin)["digest"])'
}

image="$name@$(digest_of "$name")" \
    || { echo "release_files.sh: no $name:sha-$commit on ghcr.io: main's CI did not publish the api image for $commit" >&2; exit 1; }
worker_image="$worker_name@$(digest_of "$worker_name")" \
    || { echo "release_files.sh: no $worker_name:sha-$commit on ghcr.io: main's CI did not publish the worker image for $commit" >&2; exit 1; }
echo "Images main's CI published for $commit: $image and $worker_image"

# Built by this repository's ci.yml, on main, from <commit>: anything else,
# such as an image pushed by hand under that tag, fails here.
verify=(-R "$repo"
        --signer-workflow "$repo/.github/workflows/ci.yml"
        --source-ref refs/heads/main --source-digest "$commit")

mkdir -p release/dist
attested_sbom() {  # attested_sbom IMAGE VERIFY_JSON OUTFILE: verify IMAGE's attestations, write its SBOM
    gh attestation verify "oci://$1" "${verify[@]}" > /dev/null
    gh attestation verify "oci://$1" "${verify[@]}" \
      --predicate-type https://cyclonedx.org/bom --format json > "$2"
    python3 scripts/release.py predicate "$2" --type https://cyclonedx.org/bom > "$3"
}
attested_sbom "$image" release/sbom-verified.json "release/dist/ctiparsor-$version-image.cdx.json"
attested_sbom "$worker_image" release/sbom-worker-verified.json "release/dist/ctiparsor-$version-worker-image.cdx.json"

git archive --format=tar.gz --prefix="ctiparsor-$version/" \
  -o "release/dist/ctiparsor-$version.tar.gz" HEAD

(cd release/dist && sha256sum -- "ctiparsor-$version.tar.gz" "ctiparsor-$version-image.cdx.json" \
  "ctiparsor-$version-worker-image.cdx.json" > SHA256SUMS)

python3 scripts/release.py notes "$version" --image "$image" --worker-image "$worker_image" --repo "$repo" \
  > release/notes.md
printf '%s\n' "$image" > release/image
printf '%s\n' "$worker_image" > release/worker-image
printf '%s\n' "$version" > release/version
echo "Wrote release/notes.md and release/dist/:"
ls -l release/dist
