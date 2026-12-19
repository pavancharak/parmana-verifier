# Chapter 13: Issues met and lessons


- A helper was removed and an import that was still used went with it. Caught by tests and restored. Check remaining uses before deleting an import.
- Test setup errors (a trust window starting in 2025, a downgrade guard requiring every trusted key) were mistakes in the tests, not in the verifier.
- A test read `exitCode` where `spawnSync` returns `status`.
- A commit was made without a sign-off and amended before pushing.
- A branch was deleted on the remote after its PR merged. A check with `git fetch` came before the next push.
- GraphQL is refused for `gh pr create` in this environment. PRs were opened with `gh api repos/.../pulls`.
- The site's first build ran before `npm ci` had finished. Fixed by waiting for it.
- A loose test selector clicked the wrong element in the refund demo. The logic was correct; the selector was fixed.
- Horizontal overflow on the refund demo and the Developers page was fixed with containment rules, and re-measured.
- A plain-object lookup in the verifier could match built-in names. Fixed with a `Map`, with a test.
- Documentation was sometimes placed under the wrong heading or left stale. Corrected in later passes; the process record now carries dated addenda rather than rewrites.
- Claims made in chat were not always written down. Section 8 and the process record now hold them.
