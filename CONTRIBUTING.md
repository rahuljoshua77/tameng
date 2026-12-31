# Contributing

Issues and pull requests are welcome.

## Setup

You need Go 1.21 or newer; it fetches the version that `go.mod` names by itself. There are two libraries, SQLite and YAML. The CI refuses a third one, so talk about it in an issue first.

```sh
make test   # vet and all tests, about two minutes
make race   # data race checks, several minutes
make eval   # false positives on the bundled traffic
make fuzz   # random requests, log lines and rules, two minutes
make load   # the platform under load, three minutes
make docs   # the parts of the documents that the program writes
make bench  # time per request
```

The gateway is in `internal/{inspect,behaviour,decide,brain,…}`, the server and the agent are in `internal/soc`. [Architecture of the platform](docs/platform/architecture.md) and [of the gateway](docs/architecture.md) say what is where.

## A detection rule of the platform

1. Write it in the fitting file in `internal/soc/rules`, in Sigma, with at least one test that fires and one that must stay silent. Do not copy rules of other projects.
2. Explain in the description what was seen and what it may mean, and name harmless causes. Choose the confidence for the worst customer you can think of.
3. Run `tameng rules test internal/soc/rules/*.yml`, `go test ./internal/soc/...` and `make docs`.

A new decoder belongs in `internal/soc/parse`, with an example from the documentation of the product, and all addresses and names replaced.

## A rule of the gateway

1. Add the rule in `internal/inspect/signatures.go`. Its `method` must exist in `internal/core/catalog.json`.
2. Add one attack example and one similar legitimate example to `internal/inspect/inspect_test.go`.
3. Run `make test eval`. A new false positive needs a good reason. Before a release, also run the [benchmark](docs/benchmark.md): recorded traffic finds mistakes that nobody thinks of.
4. Run `make docs` if you changed the catalogue or a scenario.

A request that exploits one published vulnerability belongs in `internal/inspect/known.json`, in the format of [your own rules](docs/rules.md). Name the CVE as `id`, describe the flaw in the title without copying the text of another project, and check the product and the number against the CVE record.

Decide first whether you have proof or a hint. Refuse only what does not occur in ordinary text. For a mere word, use a confidence of about 0.4; a visitor who tries many different ones is stopped anyway.

## Releases

[release-please](https://github.com/googleapis/release-please) keeps one release pull request open on `main`. It lists what changed since the last version and holds the new version number and the changelog. Merging it makes the tag and the release, and the workflow adds the binaries and the image. Nobody tags by hand.

It reads the title of each commit on `main`, so merge pull requests with **squash** and give them a title that starts with a type: `feat:` (new version 0.x.0), `fix:` or `perf:` (0.x.y), and `feat!:` or a `BREAKING CHANGE:` footer for something that needs action when updating (also 0.x.0 until 1.0). `docs:`, `test:`, `ci:` and `chore:` do not make a release by themselves. Before you merge the release pull request, you can edit `CHANGELOG.md` on its branch.

## Principles

- **A wrong block is a bug.** Prefer refusing one request over blocking a visitor.
- **The AI advises, code decides.** Limits on what a model may do belong in Go, never only in a prompt.
- **No personal data** in logs, errors, metrics, tests or issues.
- **Test data is invented.** Use `@example.com` and the documentation address ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- The Indonesian texts in `testdata/`, `internal/heal/benign.txt` and the sample visitors are there on purpose. They make sure that text in another language than English is not mistaken for an attack. New languages are welcome.
- The files in `testdata/` and the public benchmark data have been used for tuning. If you add a new set, record its first result before changing any rule.
