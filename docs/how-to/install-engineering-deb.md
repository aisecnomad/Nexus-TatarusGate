# Install the Debian engineering build

The unsigned `tatarusgate_0.1.0~1a.1_amd64.deb` targets Debian 13 on
x86-64. It installs five programs in `/usr/bin` and documentation in
`/usr/share/doc/tatarusgate`. Installation runs no maintainer scripts,
starts no services and provisions no identities, configuration or secrets.
The operator supplies those inputs separately.

| Program | Purpose |
| --- | --- |
| `tatarusctl` | Operator commands and local revocation drill |
| `tatarus-connector` | First-party resource server |
| `tatarus-extproc-server` | External processing and authorisation for Envoy |
| `tatarus-tokend` | Token Service |
| `tatarus-wald` | Receipt log replica |

## Build from the verified archive

On a trusted Debian 13 amd64 builder with Python 3.12 or 3.13, `dpkg-dev`
and `binutils`, follow [Build and retain the checksum](install-evaluation-bundle.md#build-and-retain-the-checksum).
Keep that shell open in the reviewed checkout. The following command uses
the original `out`, `archive`, `revision` and `digest` values.

```sh
set -eu
umask 077
deb="$out/tatarusgate_0.1.0~1a.1_amd64.deb"
deb_digest="$(python3 -I -B tools/ci/engineering_deb.py "$archive" "$deb" \
  --revision "$revision" --sha256 "$digest")"
printf 'Debian package %s\nCommit %s\nSHA-256 %s\n' "$deb" "$revision" "$deb_digest"
```

The [builder](../../tools/ci/engineering_deb.py) verifies the archive, copies
the five executables unchanged and derives dependencies from their imported
symbols with `dpkg-shlibdeps`. It fixes owner, modes, timestamps and compression
settings. For repeat builds, use matching Debian tools and library metadata.
Keep the package digest and source commit in a separate trusted record.

## Verify and try without root

If you already have a package, set `deb` to its absolute path and obtain
`deb_digest` and `revision` from your trusted build record. A digest supplied
alongside an unfamiliar package cannot authenticate the builder. Use a private
directory you control. Run these checks in a shell with `set -eu`.

```sh
set -eu
printf '%s  %s\n' "$deb_digest" "$deb" | sha256sum --check --strict
test "$(dpkg-deb --field "$deb" Package)" = tatarusgate
test "$(dpkg-deb --field "$deb" Version)" = '0.1.0~1a.1'
test "$(dpkg-deb --field "$deb" Architecture)" = amd64
test "$(dpkg-deb --field "$deb" X-TatarusGate-Revision)" = "$revision"
dpkg-deb --info "$deb"
dpkg-deb --contents "$deb"
private="$(mktemp -d)"
dpkg-deb --extract "$deb" "$private"
"$private/usr/bin/tatarusctl" --help
cat "$private/usr/share/doc/tatarusgate/evaluation.json"
```

The original manifest records executable digests under `bin/`, the
Cargo lockfile digest, the Git revision and `release_authorized: false`.
To run the [local drill](../phase-0.md), use the same checkout.

```sh
python3 -B examples/local_drill.py "$private/usr/bin/tatarusctl"
```

## Install on an evaluation host

Check that the host satisfies the displayed dependencies and has no
conflicting installation. The installer requires administrative access.
Use the verified file from the previous step.

```sh
sudo dpkg --install "$deb"
dpkg-query --show tatarusgate
/usr/bin/tatarusctl --help
```

Stop any processes that you started before removing the package with
`sudo dpkg --remove tatarusgate`. Operator-created state remains on disk.

The [release review](review-release-candidate.md) and
[distribution verification](verify-release-distribution.md) procedures
remain mandatory for publication. This private package carries no deployment
qualification, signing identity or authority to publish.
