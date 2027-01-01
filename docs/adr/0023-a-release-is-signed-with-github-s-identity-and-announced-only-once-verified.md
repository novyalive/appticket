# A release is signed with GitHub's identity and announced only once verified

Whoever installs the help desk can check that an image, the chart or the Compose archive was built by
this repository's release workflow from the tag of its version. We sign with GitHub's artifact
attestations: a signature carries the identity of the workflow's run, and the project has no key.
Policies in clusters and the commands people have copied name the repository, the workflow's file and the
tag, so moving or renaming `release.yml` breaks them, and a signature that is out cannot be taken back.

The signatures need what is published to be in the registry first. So a version is there a little before
it is verified, and what announces it waits: the release runs on itself the commands that the guide gives
([Verifying a release](../verifying.md)), and only then does `latest` move, to the same digests, and the GitHub
release come out. What is signed is built in the release, without the caches of other runs: it takes longer, and
nothing that another run has left goes into it.

## Considered options

- **A key of the project's** (cosign, GPG). Checks without GitHub, but the key has to be kept, renewed and
  revoked, by a project with one maintainer, and whoever installs has to get it from somewhere they trust:
  this repository.
- **cosign without a key.** The same identity and the same transparency log; one more tool to fix to a
  version here and to install for whoever checks, where `gh` does it for images and files alike.
- **Announcing first and verifying after.** Simpler, but a version that fails is then the one that `latest`
  names.
