# Packages and releases

[Releases](https://github.com/kali-guru/PairRight-Relay/releases) provide the easiest installation for users without registry access. Each Linux bundle contains the Docker image for one architecture, the corresponding source and a launcher that supports plain Docker and Compose. Follow the checksum and extraction steps for that version. The checksum catches corrupted downloads. Verify that you downloaded the release from the expected repository.

## Pull a registry image

From a matching source checkout, use the release tag with Docker Engine running. On Linux, add `sudo` if your account requires it for Docker.

~~~sh
sh start.sh --image ghcr.io/kali-guru/pairright-relay:v0.1.1
~~~

The launcher pulls the selected image and starts it at [http://127.0.0.1:8080](http://127.0.0.1:8080). To use an exact build, replace the image argument with the full `ghcr.io/kali-guru/pairright-relay@sha256:…` reference shown in the release notes. If GHCR denies the pull, use the matching public release bundle and `sh start.sh --bundle` instead. A public repository and its container package have separate visibility settings.

Upgrades reuse the local `pairright_identities` volume. Back up the relay and encrypted browser keys first. Keep using the same origin and avoid running a second copy against the volume. The [HTTPS setup](hosting.md) uses separate storage.

## HTTPS with a prebuilt image

Complete the domain and configuration steps in the [hosting guide](hosting.md) first. Use the same HTTPS project and add the registry overlay when pulling and starting the relay. These commands need Compose and access to the image.

~~~sh
env PAIRRIGHT_IMAGE=ghcr.io/kali-guru/pairright-relay:v0.1.1 docker compose -f compose.https.yaml -f compose.registry.yaml pull
env PAIRRIGHT_IMAGE=ghcr.io/kali-guru/pairright-relay:v0.1.1 docker compose -f compose.https.yaml -f compose.registry.yaml up --no-build -d --wait
~~~

## Maintainers

After the Python, JavaScript, browser and Docker checks pass on the current `main` commit, [GitHub Actions](https://github.com/kali-guru/PairRight-Relay/actions/workflows/ci.yml) publishes `latest` and `sha-<full-commit>` for Linux AMD64 and ARM64 to GHCR. The build includes provenance and a software bill of materials. Pull requests and forks cannot publish through this workflow.

To cut a release, change `VERSION` to a new numeric version such as `0.1.2` and add `releases/v0.1.2.md` with notes and correct download commands in the same change. Merge on `main`. If the corresponding Git tag is absent, the workflow adds the versioned image tag, tests both architectures, packages the exact images by digest, starts the extracted AMD64 bundle and publishes the tag and GitHub Release. Existing Git tags are skipped. Reuse the manual workflow on the current main branch to retry failed checks. Inspect any existing draft and tag before retrying a partially published release.

The jobs use GitHub's built-in workflow token. Only the image job can publish packages and only the release job can write repository contents. The workflow does not deploy to a server.
