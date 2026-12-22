# Building and releasing

## Trying a version without releasing it

Every pull request and every commit on `main` builds the files a release is made of. Open its
**CI** run in the Actions tab and take `windows-amd64`, `linux-amd64` or `macos-universal` at the
bottom of the page (`macos-arm64`, for Apple Silicon alone, on a pull request). For any other branch: **Actions › Build › Run workflow**, then the branch and
the systems. From a terminal:

```bash
gh workflow run build.yml --ref my-branch -f systems=windows
gh run download RUN_ID -n windows-amd64
```

They are kept fourteen days, and downloading them takes a GitHub account. A trial build:

- calls itself `dev` and never looks for an update: install a release over it to go back;
- uses the same data as an installed SyslogStudio: make a backup first;
- is not signed, so Windows and macOS ask before opening it, as they do for a release.

## The notes

Each version has its notes in `.github/release-notes/vX.Y.Z.md`, merged into `main` before the release, which refuses to
start without them. They become the text of the GitHub release, and what the application shows beside **Update**. Take
the last ones as a model:

- in English, for a person who uses SyslogStudio: what they can do now, what no longer goes wrong. Not pull requests,
  file names or dependency versions;
- the first line is `## What's new in vX.Y.Z`, then one or two sentences that say what the version is about;
- `### Features`, `### Fixes`, then if needed `### Good to know` (what the person has to do, a new default, a limit) and
  `### Under the hood`, in a few lines. A section with nothing in it is left out;
- each entry starts with its subject in bold, and says where it is in the application;
- everything since the last tag that a person can notice, and nothing that was only broken between two releases;
- the last line links to the comparison with the version before.

## Releasing

1. **Actions › Release › Run workflow**, on `main`, with the version (`v1.12.0`), or
   `gh workflow run release.yml -f version=v1.12.0`. It needs CI to have passed on that commit, and its notes.
   Pushing a `v*` tag does the same.
2. The files are built, and the run waits. Download them from it and try them: they already carry
   the version they will be released as.
3. **Review deployments**:
   - *Approve*: those very files are checksummed, signed, checked as the updater will check them,
     and published. The tag is created if there was none.
   - *Reject*: nothing is published. The same number can be used again, unless a tag was pushed:
     delete it first.

A copy installed from a rejected run has the number of the version that replaces it, so it is not
offered that update: install it by hand.

Who may approve is set in **Settings › Environments › release**, which only `main` and `v*` tags
may use. Without that environment's reviewers, a release would not wait for anybody.
