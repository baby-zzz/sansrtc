# AGENTS.md

Instructions for coding agents (and humans) working on SansRTC.

## Commits
- Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `ci:`, `build:`, `chore:`; `!` for breaking).
- **No `Co-Authored-By` or other trailers** in commit messages, whatever a tool's default is.
- Keep commits focused.

## Code
- No third-party dependencies: Apple frameworks only. The engine stays sans-IO (no sockets, clock, threads or logging).
- Code is written from the RFCs; none is copied from other projects.
- Input from the network is untrusted: it is bounded, and it never crashes the process.

## Checks
- `swift build` and `swift test --no-parallel` must pass.
- `swiftlint lint` when SwiftLint is installed; fix code rather than adding inline suppressions.

## Releases
- Development happens on the maintainers' own Git server; GitHub is a mirror. Releases are cut there by a release job,
  never on GitHub: it derives the next version from the Conventional Commits since the last `vX.Y.Z` tag, writes the
  `CHANGELOG.md` section and the version strings marked `x-release-please-version`, commits, tags, runs the tests and,
  after an approval, pushes to GitHub and creates the GitHub Release with the notes.
- Don't edit versions or the changelog by hand, and keep the version markers.
