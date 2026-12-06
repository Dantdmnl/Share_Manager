# Releases and CI

**For:** the maintainer who publishes a new version. Updating an installed copy is covered in
[Updates](updates.md).

## What CI runs

| Workflow | When | What it does |
| --- | --- | --- |
| **PowerShell quality checks** (`.github/workflows/powershell.yml`) | Every push and pull request to `main`, version tags, weekly and on demand | The same checks as `.\scripts\check.ps1` in Windows PowerShell 5.1 with Pester 4.10.1 and PSScriptAnalyzer 1.25.0, the Fluent smoke test in PowerShell 7, and a PSScriptAnalyzer security scan. For a version tag it then publishes the release. |
| **Documentation** (`.github/workflows/docs.yml`) | Changes to `docs/` | Strict Zensical build; publishes to GitHub Pages from `main` once [enabled](documentation.md#publish-on-github-pages). |

Test failures and analyzer errors fail the run; analyzer warnings stay visible in the uploaded
diagnostics. Only the release job may write to the repository, and only to create the release.

For an NUnit report of a local run, add `-OutputPath .\Debug\test-results\regression.xml` to
`Debug\test_regression.ps1`; `Debug/test-results/` is ignored by Git.

## Publish a version

1. Make sure `CHANGELOG.md` lists the changes under **Unreleased**.
2. Set the version. This updates the script header, `README.md` and `CHANGELOG.md` (the
   **Unreleased** notes become the release, dated today) and builds `Share_Manager.ps1`. Then
   remake the screenshots, because the windows show the version:

    ```powershell
    .\scripts\set-version.ps1 -Version 2.7.0
    .\scripts\docs-screenshots.ps1
    ```

3. Run `.\scripts\check.ps1`, and test by hand on Windows 10 and 11: update progress and prompts,
   a read-only script folder, reconnecting after a server password change, and Disconnect All
   with only unavailable (red X) mappings.
4. Commit, push to `main`, and wait until CI passes on that commit. A local pass is not enough.
5. Tag that commit and push the tag:

    ```powershell
    git tag -a V2.7.0 -m "Share Manager 2.7.0"
    git push origin V2.7.0
    ```

CI runs all checks again on the tag. When they pass, the **Publish GitHub release** job checks
that the tag is on `main`, that it is `V` plus the script version, and that `CHANGELOG.md` has a
dated section for it. It then creates the release with `Share_Manager.ps1` as its only asset and
that section as notes; `.\scripts\set-version.ps1 -Notes` shows them beforehand. GitHub adds the
SHA-256 digest that the [updater](updates.md) checks.

If a check or the job fails, nothing is published. Remove the tag with
`git push origin --delete V2.7.0` and `git tag -d V2.7.0`, fix the cause on `main`, and tag the
new commit.

## Published versions do not change

The job never changes an existing release. Do not move or reuse a published tag, and do not
replace its asset: users may already have installed it, and the updater only offers newer
versions. Publish a fix as a new version instead.
