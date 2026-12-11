# Releasing

Push a tag, and the [release workflow](../.github/workflows/release.yml)
publishes everything:

```sh
git tag v0.1.0 && git push origin v0.1.0
```

| What | Where |
|---|---|
| `lift` and `kubectl-lift` archives for Linux, macOS and Windows (amd64, arm64), with `checksums.txt` | the GitHub release, by GoReleaser |
| the container image, for linux/amd64 and arm64 | `ghcr.io/leeclarkuk/lift:VERSION`, and `latest` for releases that aren't prereleases |
| the Helm chart | `oci://ghcr.io/leeclarkuk/charts/lift` |
| Homebrew casks `lift` and `kubectl-lift`, for releases that aren't prereleases | `Casks/` in [leeclarkuk/homebrew-tap](https://github.com/leeclarkuk/homebrew-tap), by GoReleaser |
| the kubectl plugin | a pull request on [krew-index](https://github.com/kubernetes-sigs/krew-index), by [krew-release-bot](https://github.com/rajatjindal/krew-release-bot) |

A tag with a `-`, such as `v0.2.0-rc.1`, is a prerelease. GoReleaser marks
its GitHub release as one, so it doesn't become the latest release. It gets
an image (but not `latest`) and a chart. It isn't sent to krew (the
workflow skips the krew job for it), and the tap isn't updated. Tags with build metadata, such as
`v1.2.0+build.7`, can't be released, because image tags can't hold a `+`:
the workflow refuses them before publishing anything.

GoReleaser publishes the release, the images and the casks in the
`goreleaser` job. It pushes the casks over SSH with a deploy key that can
write only to the tap: the private half is the `HOMEBREW_TAP_DEPLOY_KEY`
secret in this repository, and the public half is a deploy key with write
access on the tap.
The chart and the krew update then run in jobs of their own (`chart` and
`krew`). If one of those fails, re-run just that job, not the whole run,
which would try to publish the release again.

Before tagging, check the configuration and build what would be released,
with the GoReleaser version the workflow uses. The build runs `make ui`
first, so it needs Node.js and npm, as `make ui` does:

```sh
go run github.com/goreleaser/goreleaser/v2@v2.20.3 check
go run github.com/goreleaser/goreleaser/v2@v2.20.3 release --snapshot --clean --skip=docker
```

## krew

[`.krew.yaml`](../.krew.yaml) is the plugin manifest's template. On each
release, krew-release-bot fills in the version and each archive's URL and
SHA-256, and opens a pull request on krew-index. Version updates of an
existing plugin are usually merged with little review.

The archive names in `.goreleaser.yaml` (`kubectl-lift_TAG_OS_ARCH`) must
match the URLs in `.krew.yaml`. Change one, change both.

### The first version, by hand

A new plugin goes through krew's own review, so the first version is
submitted by hand, once. krew-release-bot would submit it too, but as if it
were a version update, so the workflow runs the bot only once the
repository variable `KREW_INDEXED` is `true`. Until then the run shows the
`krew` job as skipped.

1. Release as above.
2. Render the manifest for that tag with the bot's own template command (it
   downloads the archives to work out their checksums). Use the image the
   workflow runs, by the same digest, so that you test exactly what the bot
   will later submit. It is krew-release-bot v0.0.50, built for amd64 only:

   ```sh
   docker run --rm --platform linux/amd64 --user "$(id -u)" \
     -v "$PWD/.krew.yaml:/tmp/.krew.yaml:ro" \
     ghcr.io/rajatjindal/krew-release-bot@sha256:6932be48286bacb7a7e45d375ded48a97e7edc36959cd693473b8d08730d62ba \
     krew-release-bot template --tag v0.1.0 --template-file /tmp/.krew.yaml > lift.yaml
   ```

   The workflow runs the bot by digest, not by tag, because it writes the
   manifest that krew serves under this plugin's name. To move to a newer
   bot, look up the new tag's digest with
   `docker buildx imagetools inspect ghcr.io/rajatjindal/krew-release-bot:TAG`,
   and change it in the workflow and here together.

3. Try it with [krew](https://krew.sigs.k8s.io/docs/user-guide/setup/install/):

   ```sh
   kubectl krew install --manifest=lift.yaml
   kubectl lift version
   kubectl krew uninstall lift
   ```

4. Fork krew-index, add the file as `plugins/lift.yaml`, and open a pull
   request, as krew's
   [guide to submitting a new plugin](https://krew.sigs.k8s.io/docs/developer-guide/release/new-plugin/)
   says. Reviewers check the name against krew's
   [naming guide](https://krew.sigs.k8s.io/docs/developer-guide/develop/naming-guide/),
   the description, and that the plugin does what it says.
5. Make every change the reviewers ask for in `.krew.yaml` too. The bot
   writes the whole manifest from it on each release, so an edit made only
   in the pull request is undone by the next one. If they ask for a more
   specific name than `lift`, the command becomes `kubectl NEWNAME`, and
   kubectl only runs it as that if the binary is called `kubectl-NEWNAME`,
   so rename the binary as well as the command:

   - Move `cmd/kubectl-lift` to `cmd/kubectl-NEWNAME`, and change the name
     it passes to `cli.Main` and the test that checks it in
     `internal/cli/inputs_test.go`.
   - In `.goreleaser.yaml`, change the build's `main` and `binary` and the
     archive's `name_template`.
   - In `.krew.yaml`, change `metadata.name`, every archive URL and every
     `bin:`. Keep usage examples out of the description: krew's guidelines
     don't allow them, and the README has them.
   - Change the `go build` lines in the `Makefile` and
     `.github/workflows/ci.yml`, and the `kubectl lift` line in `ci.yml`'s
     e2e job.
   - In the README, change every `kubectl lift`, `krew install lift` and
     `bin/kubectl-lift`.

   Find them all with
   `git grep -n -e 'kubectl lift' -e 'kubectl-lift' -e 'krew install lift'`,
   and run `make build` and the tests before you push.
6. Once the pull request is merged, set the variable
   (Settings → Secrets and variables → Actions → Variables, or
   `gh variable set KREW_INDEXED --body true`).

From the next release on, the bot keeps it up to date.
