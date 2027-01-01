## What changes, and why

## Checks

- [ ] The title starts with `feat:`, `fix:`, `perf:`, `docs:`, `test:`, `ci:` or `chore:`, because it becomes the line in the changelog
- [ ] `make test` passes
- [ ] `make eval` shows no new false positives, or the new ones are explained here
- [ ] A new rule has one attack example and one similar legitimate example in the tests
- [ ] `make docs` was run if the catalogue, a rule or a scenario changed
- [ ] Documents and files in `deploy/` match the change
- [ ] Test data is invented (`@example.com`, documentation IP ranges, no real names)
