# repoguard

A local MCP server that checks the project you are working in. It needs no API keys or account. It never changes your code: only `save_report` and `accept_risk` write a file.

| Tool | What it does |
| --- | --- |
| `full_check` | Runs everything and gives one overview with one ordered to-do list. Start here |
| `scan_dependencies` | Lists vulnerable packages by urgency: what pulls them in, where your code imports them, how to fix them, and what changed since the last scan |
| `check_package` | Checks one package before you install it: does it exist, is it vulnerable, malicious, deprecated or brand new |
| `explain_vulnerability` | Explains one CVE, GHSA or other OSV ID |
| `scan_secrets` | Finds hardcoded keys and passwords, entirely on this machine; optionally also in git history |
| `scan_runtimes` | Finds base images, runtimes and databases that no longer get security updates |
| `scan_config` | Finds mistakes in Terraform, Docker and Kubernetes files, using Trivy, and sensitive files such as `.env` or `.git` that `COPY .` takes into an image |
| `scan_code` | Finds mistakes in your own source code, such as SQL injection, cross-site scripting and unsafe uploads, using Semgrep |
| `scan_image` | Finds vulnerable system and app packages in a Docker image on this machine, using Trivy |
| `accept_risk` | Records that you accept a finding until a date |
| `save_report` | Runs every check and writes `repoguard-report.md` in the project |

For everything about one package, ask for `scan_dependencies` with `detail: full` and the package name.

## Install

Needs Node 22.18 or newer. The built server is in `dist/`, so `npm install` is only needed for development.

    node scripts/install.mjs

This copies the server to `~/.local/share/repoguard` and prints the `claude mcp add` command that enables it in every project.

`scan_config` and `scan_image` need Trivy 0.72.0 or newer (`brew install trivy`). `scan_dependencies` uses it as a second vulnerability database next to OSV, which misses some PHP and Ruby advisories; without Trivy, projects with those are reported as `INCOMPLETE`. Older versions are refused: 0.69.4 was a compromised release, and later ones had security flaws.

`scan_image` works for images based on Alpine, Debian, Ubuntu, Red Hat and other systems Trivy knows. Alpine only publishes vulnerabilities that already have a fix, so unfixed ones cannot be shown.

`scan_code` needs Semgrep (`brew install semgrep`). Without it, "Your own code" is reported as not checked. It understands PHP, JavaScript, TypeScript, Python, Go, Java, Kotlin, C#, Ruby and more.

- **Likely mistakes** get an urgency. **Possible** ones ask for a look and are often false alarms: read the code first. **Weak hints** are only counted; ask for them with `weak`.
- Escaping helpers of your own, such as `h()` around `htmlspecialchars()`, are recognized automatically.
- When you have checked a place and it is fine, use `accept_risk` with the id from the table and the file name.
- Test files, minified files and third-party folders (`vendor`, `node_modules`) are left out, and the result says how many.
- Clean means that no known pattern matched. It cannot see mistakes in logic, such as a missing permission check.

## How results are ranked

| Label | When |
| --- | --- |
| FIX NOW | In the CISA list of known exploited vulnerabilities, or reported as malware |
| FIX SOON | EPSS of 10% or more, or critical severity |
| PLAN | High severity |
| REVIEW | No severity published |
| ROUTINE | Medium or low severity |

`CLEAN` is only reported when everything found was checked. Otherwise the result says `INCOMPLETE` or `NOT CHECKED` and lists why. If OSV cannot be reached, the call fails.

## Does an upgrade break something else?

For npm and Python packages, every suggested upgrade is compared with the requirements that packages publish, with all suggested upgrades applied together.

| Result | Meaning |
| --- | --- |
| ✅ No | Every package that uses it accepts the new version, and it accepts what is installed |
| ⚠️ Your own limit | The project itself limits the version, for example `pypdf<7` |
| ⚠️ Old copy stays | npm would keep the vulnerable copy for a package that does not accept the new version |
| ❌ Yes | Another package does not accept it; the result says whether upgrading that package too solves it |
| ❔ Not checked | Not enough information, or another ecosystem |

If the full upgrade clashes and a smaller one fits, the smaller one is suggested first. Python needs a `.venv` for this. For PHP the result gives the `composer why-not` command to run.

This finds version conflicts, not changed behaviour. Run your tests after each upgrade.

## Accepting a risk

Accepted risks are kept in `.repoguard.json` in the project, each with a reason and an end date at most a year away. They no longer count, but stay listed, and return after the end date. A vulnerability that is known to be exploited is always shown.

## Staying up to date

Vulnerability data is fetched live and reused for at most 6 hours (known exploited list), 12 hours (EPSS) or a day (end-of-life dates). Trivy updates its own database; update Trivy itself with `brew upgrade trivy`. Semgrep fetches current rules on every scan; update the program with `brew upgrade semgrep`.

    npm run update

This updates repoguard's own packages, skipping versions less than a week old, and installs the result only if every test passes. Open a new chat afterwards: a chat keeps the version it started with, and results say so when a newer one is installed. The version in use is shown in the `full_check` overview.

## Status colors

Every result starts with a line such as `🟢 repoguard | CLEAN: ...`, and Claude is asked to repeat it in its answer.

| Color | Meaning |
| --- | --- |
| 🟢 | Checked, nothing found |
| 🟡 | Caution, or not everything could be checked |
| 🟠 | Issues, but nothing urgent, or outdated software |
| 🔴 | Act: urgent vulnerability, serious misconfiguration, possible secret, or do not install |
| 🔵 | Information, or a report was saved |
| ⚪ | The check failed, no conclusion |

## Supported files

| Files | Notes |
| --- | --- |
| npm, pnpm, Yarn and Bun (`bun.lock`) lockfiles, `uv.lock`, `poetry.lock`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`, `packages.lock.json`, `Pipfile.lock`, `pdm.lock`, `pubspec.lock`, `mix.lock`, `Package.resolved` | Fully checked |
| `go.mod`, `gradle.lockfile` | Fully checked, but the file does not say what pulls a package in |
| `requirements*.txt`, `*-requirements.txt`, `requirements/*.txt`, `pyproject.toml` without a lockfile | Uses the versions installed in `.venv`, `venv` or `env` next to or above the file; a package that is not installed there is checked in the version a new install would get today |
| `.csproj`, `Directory.Packages.props`, `pom.xml` | Direct packages only, so the result is never `CLEAN` |
| `bun.lockb`, Deno, CocoaPods, Carthage, Conan, vcpkg, Conda, sbt, R, `setup.py` and a few more | Recognised and reported as not checked |

"Used in" works for JavaScript, TypeScript, Python, PHP, Go, Rust and Ruby.

`scan_runtimes` reads Dockerfiles, compose files, GitHub workflows, `.csproj` and version files such as `.nvmrc`. Version ranges in `package.json` or `pyproject.toml` are not judged.

## What leaves your machine

Package names and versions go to osv.dev, and CVE IDs to first.org and cve.org. `check_package` also asks the package's registry or, for Go, Rust, Ruby, Java and .NET, deps.dev; the compatibility check asks npm or PyPI, and `scan_runtimes` sends product names such as `nodejs` to endoflife.date. Semgrep downloads its rules from semgrep.dev on each scan; your code stays on this machine and its usage statistics are turned off. Trivy downloads its rules and may download Terraform modules your code refers to. File contents, paths and secrets are never sent.

Packages that a lockfile shows as coming from a private registry are withheld. Some formats do not record the registry (Yarn 2+, `go.mod`, and `requirements.txt` and `.venv` when the index is configured elsewhere), so list private names yourself. Packages installed straight from a git address are withheld too, and `GOPRIVATE` is respected:

| Variable | Example |
| --- | --- |
| `REPOGUARD_PRIVATE_PACKAGES` | `@acme/*,internal-lib` (never sent; `-`, `_`, `.` and capitals make no difference) |
| `REPOGUARD_TRUSTED_REGISTRIES` | `npm.acme.com` (a mirror of public packages, may be sent) |
| `REPOGUARD_CACHE_DIR` | Default `~/.cache/repoguard` |

## Scanning code you do not trust

A project from someone else can be scanned safely. Links to places outside the project are not followed, git settings in the project cannot start programs or hide history, scanner settings and `trivy:ignore` comments in the project have no effect (use `accept_risk`), text from the project cannot pose as a result, and a file made to be slow is stopped and listed as not checked.

## Limits

- Installed packages and caches (`node_modules`, `.venv`, `vendor` filled by Composer, and similar) are left out. Folders such as `build` and `dist` are searched.
- Libraries copied into a project by hand, or loaded from another website, are not checked for vulnerabilities.
- Git repositories inside the scanned folder are included in the secret scan, with their history.
- It shows where a package is imported, not whether your code calls the vulnerable part.
- `scan_secrets` matches known patterns and can miss unusual formats. The history search stops after 90 seconds and says so.
- The last scan is remembered in the cache folder; clearing it resets "since the last scan".

## Development

    npm install
    npm run typecheck && npm test && npm run build
    node test/live.mjs    # uses the real services
