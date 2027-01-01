# Verifying a release

Each release says what is in it, and is signed by the build that made it. So whoever installs the help
desk can check that an image, the chart or the Compose archive was made from this project's source, by its
own release workflow and from the tag of that version, and has not changed since; and can search what the
images contain when a flaw in a library is announced.

The first signed version is the one after 0.14.0. Earlier versions have no signature and no bill of
materials, and these commands refuse them.

| What is signed | How it is named here |
|---|---|
| Each of the four images, for all its platforms | `oci://ghcr.io/novyalive/hd-core:1.2.3`, and the same with `hd-assistant`, `hd-zabbix` and `hd-meshcentral` |
| The bill of materials of each image, for amd64 and for arm64 | with its image, and as a file of the GitHub release, `hd-core-1.2.3-amd64.spdx.json` |
| The chart | `oci://ghcr.io/novyalive/charts/hd:1.2.3`, and the file that `helm pull` downloads, `hd-1.2.3.tgz` |
| The Compose archive | `hd-compose-1.2.3.tar.gz` |

The signatures are [GitHub's attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations).
There is no key to fetch or to trust: each says which repository, workflow, tag and commit it comes from, and
GitHub vouches for it. They are kept on GitHub, and those of the images and of the chart beside them in the
registry too.

Before it comes out, a release runs on itself the commands of these sections:
[The images](#the-images), [The chart](#the-chart), [The Compose archive](#the-compose-archive),
[The signatures in the registry](#the-signatures-in-the-registry),
[Without access to the internet](#without-access-to-the-internet) but for the copy to your registry, and
[The bills of materials](#the-bills-of-materials), for every image and platform, but for the scan with Grype. When
one of them fails, the release stops. The others are for what you have installed.

## Before you begin

You need the [GitHub CLI](https://cli.github.com/), `gh`, 2.103.0 or later, signed in with any GitHub account
(`gh auth login`), and a shell such as bash (on Windows, Git Bash or WSL). Some steps also need `helm`,
[`jq`](https://jqlang.org/) or [`skopeo`](https://github.com/containers/skopeo), as they say.

Set the version, without the `v` of its tag, and what a signature has to say:

```sh
version=1.2.3
signed() {
  gh attestation verify "$@" \
    --repo novyalive/appticket \
    --signer-workflow novyalive/appticket/.github/workflows/release.yml \
    --source-ref "refs/tags/v$version" \
    --deny-self-hosted-runners
}
```

`signed` then checks one thing at a time. It says *Verification succeeded* when this repository's release
workflow made it from the tag of that version. Anything else is a refusal: see
[When it refuses](#when-it-refuses). In a script, go by its exit status, which is 0 only when it
succeeds.

## The images

```sh
signed "oci://ghcr.io/novyalive/hd-core:$version"
signed "oci://ghcr.io/novyalive/hd-assistant:$version"
signed "oci://ghcr.io/novyalive/hd-zabbix:$version"
signed "oci://ghcr.io/novyalive/hd-meshcentral:$version"
```

Leave out the add-ons you do not use. Each command prints the image's digest, `sha256:…`, which names exactly
what was checked. To see the commit it was built from too:

```sh
signed "oci://ghcr.io/novyalive/hd-core:$version" --format json \
  --jq '.[].verificationResult.signature.certificate.sourceRepositoryDigest'
```

## The chart

With `helm`, download the chart, check the file and install that file:

```sh
helm pull oci://ghcr.io/novyalive/charts/hd --version "$version"
signed "hd-$version.tgz"
```

Then give `hd-1.2.3.tgz` to `helm install` and `helm upgrade` in place of
`oci://ghcr.io/novyalive/charts/hd --version 1.2.3`. For a tool that takes the chart from the registry
itself, such as Argo CD, check the one that is there:

```sh
signed "oci://ghcr.io/novyalive/charts/hd:$version"
```

## The Compose archive

[Download it](compose.md#install), and check it before you unpack it:

```sh
signed "hd-compose-$version.tar.gz"
```

The checksum beside it, `hd-compose-1.2.3.tar.gz.sha256`, only says that the download is whole.

## On Kubernetes

Check the images and the chart of a version before you install it or upgrade to it, as above. To check what a
cluster runs, take the digests of its images:

```sh
kubectl -n helpdesk get pods \
  -o jsonpath='{range .items[*].status.containerStatuses[*]}{.imageID}{"\n"}{end}' | grep /novyalive/ | sort -u
```

and check each, `sha256:…` standing for its digest:

```sh
signed "oci://ghcr.io/novyalive/hd-core@sha256:…"
```

Some container runtimes give the digest of the image for the node's platform alone, which is refused here. It has
to be one of those that the image you checked lists, which this prints:

```sh
skopeo inspect --raw "docker://ghcr.io/novyalive/hd-core:$version"
```

The cluster can also do it by itself, and refuse to run what is not signed. The chart does not set this up.
The usual tools are the Sigstore policy controller
([GitHub's guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/enforce-artifact-attestations))
and [Kyverno](https://kyverno.io/docs/policy-types/image-validating-policy/). Ask them for the same
things: the repository, the workflow and the tag. The other images that the chart runs, such as PostgreSQL,
are not this project's and do not have its signatures.

### The signatures in the registry

Those tools read the signatures that are in the registry beside the images and the chart, not those on GitHub.
This checks that they are there, and that they say the same:

```sh
for name in hd-core hd-assistant hd-zabbix hd-meshcentral charts/hd; do
  signed "oci://ghcr.io/novyalive/$name:$version" --bundle-from-oci
done
```

## With Compose

Check the archive before you unpack it and the images before `docker compose up`, as above. To check the
images that a host has already, by what it downloaded:

```sh
docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "ghcr.io/novyalive/hd-core:$version"
```

prints `ghcr.io/novyalive/hd-core@sha256:…`, which `signed` takes after `oci://`. Podman prints two of them, the
image's and the one for the host's platform alone, in no order: the image's is the one that is accepted.

## Without access to the internet

Download what you install, with its signatures, on a machine that has access. It needs `gh`, `helm` and
`skopeo`, and `signed` and `version` as [above](#before-you-begin). Start in an empty directory, to which you
add the Compose archive if you use it:

```sh
gh attestation trusted-root > trusted_root.jsonl
for image in hd-core hd-assistant hd-zabbix hd-meshcentral; do
  skopeo copy --all --preserve-digests \
    "docker://ghcr.io/novyalive/$image:$version" "oci-archive:$image-$version.tar"
  gh attestation download "oci://ghcr.io/novyalive/$image:$version" --repo novyalive/appticket
done
helm pull oci://ghcr.io/novyalive/charts/hd --version "$version"
for file in "hd-$version.tgz" "hd-compose-$version.tar.gz"; do
  if [ -f "$file" ]; then gh attestation download "$file" --repo novyalive/appticket; fi
done
cat sha256*.jsonl > signatures.jsonl
```

Carry the directory to the machine without access, which needs `gh` and `skopeo`. There `gh` needs no
account. Set `version` and `signed` again, and check:

```sh
for image in hd-core hd-assistant hd-zabbix hd-meshcentral; do
  skopeo inspect --raw "oci-archive:$image-$version.tar" > "$image-$version.json"
  signed "$image-$version.json" --bundle signatures.jsonl --custom-trusted-root trusted_root.jsonl
done
for file in "hd-$version.tgz" "hd-compose-$version.tar.gz"; do
  if [ -f "$file" ]; then
    signed "$file" --bundle signatures.jsonl --custom-trusted-root trusted_root.jsonl
  fi
done
```

The `.json` of an image is its list of platforms, whose digest is the image's. Then copy each image to your
own registry as it is, so that it keeps that digest:

```sh
skopeo copy --all --preserve-digests \
  "oci-archive:hd-core-$version.tar" "docker://registry.example.com/hd-core:$version"
```

Take a new `trusted_root.jsonl` with each version: it has what GitHub's signatures are checked against, which
changes a few times a year. On the machine without access nobody can tell whether the repository has changed
hands since. If you would rather carry less, check on the machine with access and compare the digests after
the copy.

## The bills of materials

Each image has a bill of materials for amd64 and one for arm64, in [SPDX](https://spdx.dev/) 2.3, which most
tools that look for vulnerabilities or check licences can read. It names, each with its version:

- the packages of Debian in the image;
- the Rust libraries (crates) compiled into the program;
- the npm packages in the agents' UI and in the requesters' portal, in the core's image. Those that only build
  or test the UI are not in it, as they are not in the image.

They are files of the [GitHub release](https://github.com/novyalive/appticket/releases/latest), such as
`hd-core-1.2.3-amd64.spdx.json`. Download the one you need and check it:

```sh
signed "hd-core-$version-amd64.spdx.json"
```

The signature of the image holds it too, and this writes it from there, into `hd-core-amd64.json`, or fails when
the image is not signed with it:

```sh
signed "oci://ghcr.io/novyalive/hd-core:$version" \
  --predicate-type https://spdx.dev/Document/v2.3 --format json \
  --jq "[.[].verificationResult.statement.predicate | select(.name == \"hd-core-$version-amd64\")][0] // error(\"not signed\")" \
  > hd-core-amd64.json
```

### Searching for a library

When a flaw in a library is announced, look for its name in the files of the version you run, with `jq`:

```sh
jq -r '.name as $image | .packages[] | select(.name | test("openssl|libssl"; "i"))
  | "\($image): \(.name) \(.versionInfo)"' hd-*.spdx.json
```

It prints the images that have it and at which version, or nothing when none does. Compare the version with
those of the announcement: Debian fixes a flaw in the version it has, whose number then ends in something
like `+deb13u4`, so for its packages look at
[Debian's security tracker](https://security-tracker.debian.org/tracker/).

A scanner does the whole list at once, from the file or from the image, which carries the same lists. With
[Grype](https://github.com/anchore/grype), for example:

```sh
grype "sbom:hd-core-$version-amd64.spdx.json"
grype "ghcr.io/novyalive/hd-core:$version"
```

A library in the list with a known flaw does not always mean that the product can be attacked through it. If
you think it can, [report it privately](../SECURITY.md).

A bill of materials does not name what has no package of its own: the C code that a crate brings with it
counts as that crate, the standard library of Rust and the few lines that the UI's build writes by itself are
part of those tools, and the list of certificate authorities is Debian's `ca-certificates`.

## When it refuses

Do not install what is refused. In the order in which to look:

- **`HTTP 404: Not Found`**, with an address that has `/attestations/sha256:` in it: this repository has signed
  nothing with that digest. The file has changed, a download stopped halfway, it was built by somebody
  else, or the version is 0.14.0 or earlier.
- **`expected SourceRepositoryRef to be refs/tags/v…`**: it is signed for another version than the one in
  `version`.
- **`verifying with issuer "sigstore.dev"`**: a signature is there, and it is for something else, or of another
  repository or workflow.
- **A sign-in or a network error**: nothing has been checked. Sign in with `gh auth login` and try again.

If a file downloaded again from the release, or an image of the version you meant, is still refused,
[tell us privately](../SECURITY.md).
