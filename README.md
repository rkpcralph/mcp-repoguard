# repoguard

A local MCP server that checks the project you are working in. It needs no API keys or account. It checks when you ask, and in Claude Code also [by itself](#automatic-checks) if you switch that on. It never changes your code: only `save_report` and `accept_risk` write a file in the project, and `interactive` adds or removes repoguard's own entries in your Claude settings.

| Tool | What it does |
| --- | --- |
| `full_check` | Runs everything and gives one overview with one ordered to-do list. Start here |
| `scan_dependencies` | Lists vulnerable packages by urgency, also those that other packages pull in: where they come from, where your code imports them, how to fix them, and what changed since the last scan |
| `check_package` | Checks one package before you install it: does it exist, is it vulnerable, malicious, deprecated or brand new |
| `explain_vulnerability` | Explains one CVE, GHSA or other OSV ID |
| `scan_secrets` | Finds hardcoded keys and passwords, entirely on this machine; optionally also in git history |
| `scan_runtimes` | Finds base images, runtimes and databases that no longer get security updates |
| `scan_config` | Finds mistakes in Terraform, Docker and Kubernetes files, using Trivy, and sensitive files such as `.env` or `.git` that `COPY .` takes into an image |
| `scan_code` | Finds mistakes in your own source code, such as SQL injection, cross-site scripting and unsafe uploads, using Semgrep |
| `review_access` | Lists every page and address of a web project, with the login and role checks it can see, so your AI assistant knows which code to read for mistakes in the design |
| `scan_ai_settings` | Checks what AI tools read from the project: MCP servers, hooks, permissions and hidden orders in files such as `CLAUDE.md` |
| `list_outdated` | Lists packages with a newer version, and which step should not break anything |
| `scan_licenses` | Lists packages whose license can oblige you to something, limits commercial use, or is missing |
| `scan_image` | Finds vulnerable system and app packages in a Docker image on this machine, using Trivy |
| `interactive` | Switches automatic checks in Claude Code on or off, for everything or for one project |
| `accept_risk` | Records that you accept a finding until a date |
| `save_report` | Runs every check and writes `repoguard-report.md` in the project |

Every scan says what is new since the last one. `scan_secrets` and `scan_code` can look at changed files only: `changed` for everything since the last commit, `base` for everything since the branch split off.

For everything about one package, ask for `scan_dependencies` with `detail: full` and the package name.

## Install

Works on macOS, Linux and Windows. It needs git and Node 22.18 or newer (`node --version` shows yours):

| System | Git and Node |
| --- | --- |
| macOS | `brew install git node` |
| Windows | `winget install Git.Git` and `winget install OpenJS.NodeJS.LTS`, then open a new terminal |
| Linux | git from your package manager, Node from [nodejs.org](https://nodejs.org/en/download), because the packaged version is often too old |

Then, on every system:

    git clone https://github.com/rkpcralph/mcp-repoguard.git
    cd mcp-repoguard
    node scripts/install.mjs

This copies the server to `.local/share/repoguard` in your home folder and prints the `claude mcp add` command that enables it in every project. Run that command once and open a new chat. It also works if you only use Claude Code as an editor extension: the printed command then contains the full path. repoguard updates itself from then on. The built server is in `dist/`, so `npm install` is only needed for development.

Two checks need another program. Without it, that part is reported as not checked.

| System | Trivy: configuration, Docker images, PHP and Ruby | Semgrep: your own code |
| --- | --- | --- |
| macOS | `brew install trivy` | `brew install semgrep` |
| Windows | `winget install AquaSecurity.Trivy` | `pipx install semgrep` |
| Linux | [See Trivy's instructions](https://trivy.dev/docs/latest/getting-started/installation/) | `pipx install semgrep` |

If `pipx` is missing:

- **Windows**: install Python with `winget install Python.Python.3.13`, open a new terminal, then run `py -m pip install --user pipx` and `py -m pipx ensurepath`.
- **Linux**: install it with your package manager, for example `sudo apt install pipx`, then run `pipx ensurepath`.

Open a new terminal and restart your editor afterwards, so they can find the programs. If a program is installed in an unusual place, put its full path in `REPOGUARD_TRIVY` or `REPOGUARD_SEMGREP`.

`scan_config` and `scan_image` need Trivy 0.72.0 or newer. `scan_dependencies` uses it as a second vulnerability database next to OSV, which misses some PHP and Ruby advisories and knows nothing about CocoaPods and only part of the C and C++ libraries; without Trivy, projects with those are reported as `INCOMPLETE`. Older versions are refused: 0.69.4 was a compromised release, and later ones had security flaws.

`scan_image` works for images based on Alpine, Debian, Ubuntu, Red Hat and other systems Trivy knows. Alpine only publishes vulnerabilities that already have a fix, so unfixed ones cannot be shown.

`scan_code` needs Semgrep. Without it, "Your own code" is reported as not checked. It understands PHP, JavaScript, TypeScript, Python, Go, Java, Kotlin, C#, Ruby, Rust, C, C++ and more.

- **Likely mistakes** get an urgency. **Possible** ones ask for a look and are often false alarms: read the code first. **Weak hints** are only counted; ask for them with `weak`. In PHP, text from a visitor that is printed or used as a file name is "possible". When it first went through a function of your own, or only served to look something up, it is a weak hint. A function of your own that hands its input back unchanged is recognized, so mistakes behind it stay "possible".
- Visitor input is recognized in plain PHP and through Laravel, Symfony, CodeIgniter, CakePHP, Yii and Slim, in Express, Flask, FastAPI and Django, and in ASP.NET and Spring. With `changed` or `base`, only functions in the changed files are recognized as handing their input back.
- Escaping helpers of your own, such as `h()` around `htmlspecialchars()`, are recognized automatically.
- When you have checked a place and it is fine, use `accept_risk` with the id from the table. The id belongs to that one piece of code: it survives moved lines, and counts again when the code changes.
- Test files, minified files and third-party folders (`vendor`, `node_modules`) are left out, and the result says how many.
- Clean means that no known pattern matched. It cannot see mistakes in logic, such as a missing permission check: ask for `review_access` for those.

### Mistakes in the design

Ask "review who can do what in this project". `review_access` lists the ways in, with the most doubtful ones on top, and Claude then reads that code and tells you what is really wrong. It answers questions such as: can a customer open somebody else's invoice, is the admin check also done on the server, can a stranger make your site send mail, and does an AI assistant get data it should not share. It runs in seconds and needs no other program.

## Before you trust a downloaded project

An AI tool reads settings and instructions from the project it works in, and some of those start programs. `scan_ai_settings` looks at Claude Code, Cursor, VS Code, Codex, Gemini, Windsurf, Roo, Zed and others. It reports:

- commands that download and run something, or read your keys;
- MCP servers without encryption or without a fixed version;
- settings that stop the AI from asking permission, or that send your chats to another address;
- text you cannot see, orders in hidden comments, and orders to keep something from you.

It also lists everything that starts by itself, even when nothing is wrong with it. It is part of `full_check` and runs entirely on this machine. A cleverly worded instruction can still slip through, so read the files of a project you do not know.

## Package names, versions and licenses

- **Names**: fake packages often copy a well-known name with a small change. `check_package` and `scan_dependencies` compare names with the most used packages of npm, PyPI, RubyGems, crates.io, Packagist and NuGet. The list is part of repoguard. For npm, a name that looks suspicious is looked up to see how often it is downloaded.
- **Versions**: `list_outdated` shows what is behind. Outdated is not the same as unsafe.
- **Licenses**: `scan_licenses` shows what packages say about themselves. It is not legal advice. Licenses of Bioconductor packages cannot be looked up, and the result says so.

To accept a name or license you have checked, use `accept_risk` with `name-<package>` or `license-<package>`.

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

For npm, Python, PHP, Ruby and Rust packages, every suggested upgrade is compared with the requirements that packages publish, with all suggested upgrades applied together.

| Result | Meaning |
| --- | --- |
| ✅ No | Every package that uses it accepts the new version, and it accepts what is installed |
| ⚠️ Your own limit | The project itself limits the version, for example `pypdf<7` |
| ⚠️ Old copy stays | npm or Cargo would keep the vulnerable copy for a package that does not accept the new version |
| ❌ Yes | Another package does not accept it; the result says whether upgrading that package too solves it |
| ❔ Not checked | Not enough information, or another ecosystem |

If the full upgrade clashes and a smaller one fits, the smaller one is suggested first. Python needs a `.venv` for this. PHP uses `composer.lock`, including the versions packages refuse to be installed with; required PHP extensions are not compared.

This finds version conflicts, not changed behaviour. Run your tests after each upgrade.

## Accepting a risk

Accepted risks are kept in `.repoguard.json` in the project, each with a reason and an end date at most a year away. They no longer count, but stay listed, and return after the end date. A vulnerability that is known to be exploited is always shown.

Before 0.6.0 a code finding was accepted for a whole file. Those entries no longer count, because they also hid later mistakes; the result names them, so you can accept each place again. Configuration findings also have an id per place since 0.8.0; an older entry for a whole file keeps working, with a warning.

## Staying up to date

Vulnerability data is fetched live and reused for at most 6 hours (known exploited list), 12 hours (EPSS) or a day (end-of-life dates). Trivy updates its own database. Semgrep fetches current rules on every scan, and its results for files that did not change are reused for at most a day. Those are kept on your machine in `~/.cache/repoguard`, without any code in them.

Once a day, during a scan in a chat, repoguard looks for newer versions of itself, Trivy and Semgrep.

- **repoguard** installs its own new version, and says so in the next chat. Every release is signed with a key that is not on GitHub. A version is only used when the signature fits, the file is exactly the signed one, and it starts properly. The version before it is kept as `server.previous.mjs` in the same folder.
- **Trivy and Semgrep** are never changed. A result ends with a message and the command to run, at most once a day.

| Variable | Effect |
| --- | --- |
| `REPOGUARD_AUTO_UPDATE=off` | Only a message when there is a new repoguard |
| `REPOGUARD_UPDATE_CHECK=off` | Never looks for updates |
| `REPOGUARD_RELEASE_URL` | For your own copy: its public `package.json`. Only gives a message |

A copy that runs from a git folder is never replaced. To update by hand, run `git pull` and then `node scripts/install.mjs` in the folder you cloned.

To update the packages repoguard is built from:

    npm run update

This updates repoguard's own packages, skipping versions less than a week old, and installs the result only if every test passes. Open a new chat afterwards: a chat keeps the version it started with, and results say so when a newer one is installed. The version in use is shown in the `full_check` overview.

## Automatic checks

By default repoguard only checks when you ask. In Claude Code it can also check by itself. Ask Claude to "switch repoguard interactive on", or run:

    node ~/.local/share/repoguard/server.mjs interactive on         # macOS and Linux
    node $HOME\.local\share\repoguard\server.mjs interactive on     # Windows PowerShell

| When Claude wants to | repoguard looks at | What you see |
| --- | --- | --- |
| Install or run a package | Does it exist, is it malware, does it have serious vulnerabilities, is it brand new, does its name look like a well-known one. Also the packages it brings along: are those malware, or do they have serious vulnerabilities | One line when it is fine. A question when something is wrong. A package that does not exist, is known malware or brings malware along is stopped |
| Install or build from a project file it just changed | The same, for packages that were added to `package.json`, `requirements.txt`, `pom.xml`, `build.gradle`, `libs.versions.toml` or `go.mod` since the last commit | The same. What was fine is mentioned once a day, not at every build |
| Make a commit | Passwords and keys that this commit adds | One line when it is fine. A question when it finds one |
| End its answer | Mistakes in the code that just changed, such as visitor input that ends up in a database query | One line at your next message. When something is wrong, Claude is asked to look at it right away |

A package usually takes one to five seconds, a commit less. After any other command it says nothing. When Claude Code is in auto mode or set to never ask, repoguard stops the command instead of asking. When something could not be checked, for example without internet, it says so and lets the command go on.

`interactive off` switches it off again, `interactive status` shows how it is set, and a folder at the end limits it to one project: `interactive off ~/code/my-project`. Switching it on adds three entries to the Claude settings in `~/.claude/settings.json`, and keeps a copy of the old file next to it. Switch it off before you remove repoguard.

The check of new code runs in the background, so you do not wait for it. It needs [Semgrep](#install) and a project that uses git. It reports each place once, leaves out lines that were already in the last commit, and asks Claude to look at most three times in 15 minutes. After that it only tells you. To leave this part out, use `interactive on --without-code`. Did you switch automatic checks on with version 0.11.0? Then run `interactive on` once more to add this part.

The checks cost few tokens: the lines that say all is well are only shown to you and not sent to Claude. Claude only uses tokens when something is found, and then for reading and fixing that place.

It is a safety net, not a wall: it only sees commands that Claude runs itself, and it does not look inside scripts. It knows npm, pnpm, yarn, bun, npx, `npm create`, Deno, pip, uv, pipx, poetry, pdm, pipenv, Composer, Cargo, RubyGems, .NET, Go, Maven, Gradle, Dart and Flutter. Packages without a version are checked at the newest version. The packages that come along are checked for npm, Python, PHP, Rust, Ruby, Go and Java, not for .NET, Dart and Flutter: use `scan_dependencies` for those. The versions you really get can differ a little, for example when your project already has some of them. A serious vulnerability in a package that comes along is mentioned, and only leads to a question when attackers use it now. Go and Java packages that are not in a public list are reported as not checked, because they may be your own.

## Git hooks and build servers

The same file also works as a command:

    node ~/.local/share/repoguard/server.mjs check [folder]         # macOS and Linux
    node $HOME\.local\share\repoguard\server.mjs check [folder]     # Windows PowerShell

| Option | What it does |
| --- | --- |
| `--changed` | Only secrets and own code, in files changed since the last commit |
| `--base main` | The same, for everything since this branch split off |
| `--only secrets,code` | Only these checks |
| `--fail-on planned` | Lowest urgency that fails: `now`, `soon` (default), `planned`, `review`, `routine` or `never` |
| `--strict` | Also fail when something could not be checked |
| `--format sarif` | For GitHub code scanning and similar tools; `json` also exists |
| `--sarif-file out.sarif` | Show the normal result, and also write that file |

It exits with 0 when nothing reaches that level, 1 for findings, and 2 when a check could not run. To stop a commit that holds a secret, create the file `.git/hooks/pre-commit` with the text below. It is the same on Windows, because git brings its own shell. On macOS and Linux also run `chmod +x .git/hooks/pre-commit`.

    #!/bin/sh
    exec node ~/.local/share/repoguard/server.mjs check --changed --only secrets

This also looks at the staged version of a file when that differs from the one on disk. The code check only sees the file on disk, and says so.

### Check every change on GitHub

Put this in your project as `.github/workflows/repoguard.yml`. From then on GitHub checks every pull request, and everything that reaches `main`. The result is on the summary page of the run, and the run fails when something has to be fixed soon.

    name: repoguard
    on:
      pull_request:
      push:
        branches: [main]
    permissions:
      contents: read
    jobs:
      check:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v7
            with:
              persist-credentials: false
          - uses: rkpcralph/mcp-repoguard@v0.16.0

It installs Semgrep and Trivy by itself. These settings go under `with:`, and all are optional:

| Setting | What it does |
| --- | --- |
| `path: website` | Check only this folder |
| `changes-only: true` | In a pull request, only secrets and own code, in the files it changes. Also put `fetch-depth: 0` under `with:` of the checkout step |
| `only: dependencies,secrets` | Only these checks |
| `history: true` | Also look for secrets in older versions of files. This needs `fetch-depth: 0` too |
| `fail-on: planned` | Lowest urgency that fails, as in the table above |
| `strict: true` | Also fail when something could not be checked |
| `sarif-file: repoguard.sarif` | Also write a file for GitHub code scanning, which `github/codeql-action/upload-sarif` can send |
| `install-tools: false` | Do not install Semgrep and Trivy |

The part after `@` is the version. It stays the same until you change it.

A pull request can also change `.repoguard.json`, the list of accepted risks. Look at that file when you review one.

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
| npm, pnpm, Yarn and Bun (`bun.lock`) lockfiles, `uv.lock`, `poetry.lock`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`, `packages.lock.json`, `Pipfile.lock`, `pdm.lock`, `pubspec.lock`, `mix.lock`, `Package.resolved`, `pylock.toml`, `renv.lock` (R), `packages.config` (older .NET projects) | Fully checked |
| `go.mod`, `gradle.lockfile` | Fully checked, but the file does not say what pulls a package in |
| `requirements*.txt`, `*-requirements.txt`, `requirements/*.txt`, `pyproject.toml` without a lockfile | Uses the versions installed in `.venv`, `venv` or `env` next to or above the file; a package that is not installed there is checked in the version a new install would get today. Without such a folder, what the packages in a requirements file pull in is looked up, so the result is never `CLEAN` |
| `pom.xml` | The packages it lists and what those pull in, worked out with the rules of Maven. Versions set by a parent or BOM are read from the project itself or Maven Central. Maven can still choose other versions, so the result is never `CLEAN` |
| `.csproj`, `Directory.Packages.props` | The packages it lists and what those pull in for the target framework, worked out with the rules of NuGet. The result is never `CLEAN`: for that, make a `packages.lock.json` |
| `build.gradle`, `build.gradle.kts` without a `gradle.lockfile`, also for Android | The packages it lists and what those pull in, worked out with the rules of Gradle. Version catalogs, `gradle.properties`, `buildSrc`, BOMs and the Spring Boot plugin are read. The file is read, not run, so what a plugin of your own adds is missed. What could not be read is named, and the result is never `CLEAN`: for that, make a `gradle.lockfile` |
| `conan.lock`, `conanfile.txt` (C and C++) | Compared with Trivy's database and, for about 45 well-known libraries, with what osv.dev knows about their source code. Public reports about C and C++ libraries are often not tied to a package, so the result is never `CLEAN`. Of a `conanfile.txt` only the packages it lists |
| `vcpkg.json` (C and C++) | The packages it lists and what those pull in, in the versions of its `builtin-baseline`, compared in the same way as Conan. Without a baseline, only versions under `overrides` are known. The result is never `CLEAN` |
| `Podfile.lock` (CocoaPods) | Checked with Trivy's database only. There are few public reports about CocoaPods packages, so the result is never `CLEAN` |
| `bun.lockb`, Deno, Carthage, `conanfile.py`, Conda, sbt, `setup.py` and a few more | Recognised and reported as not checked |

"Used in" works for JavaScript, TypeScript, Python, PHP, Go, Rust and Ruby. For Python packages with a different import name, it looks in the virtual environment.

`scan_runtimes` reads Dockerfiles, compose files, GitHub workflows, `.csproj`, `global.json`, `.tool-versions`, `mise.toml`, `.sdkmanrc`, `rust-toolchain`, the `toolchain` line in `go.mod`, and version files for Node, Python, Ruby, PHP, Java, Go, Perl, Bun and Deno, such as `.nvmrc` or `.java-version`. Java without a named supplier is judged as Eclipse Temurin. Version ranges in `package.json` or `pyproject.toml`, and the `go` line in `go.mod`, only give a lowest version and are not judged. Swift is not covered, because endoflife.date does not have it.

## What leaves your machine

Package names and versions go to osv.dev (not those of CocoaPods, which are only compared on this machine; C and C++ libraries go as the public address of their source code, and only when that address is known), and CVE IDs to first.org and cve.org. `check_package` and the automatic check of packages also ask the package's registry or, for Go, Rust, Ruby, Java and .NET, deps.dev; to see what a package brings along, the automatic check also asks deps.dev or, for Go, proxy.golang.org; for a `pom.xml`, a Gradle or .NET project without a lockfile or a requirements file without a virtual environment, `scan_dependencies` asks deps.dev and sometimes PyPI what the packages pull in, and it gets the parents and BOMs of a `pom.xml` or `build.gradle` from repo.maven.apache.org or, for Android, dl.google.com by their name, unless they are in the project or listed in `REPOGUARD_PRIVATE_PACKAGES`; for a `vcpkg.json` it gets the public descriptions of the packages from raw.githubusercontent.com by their name; the compatibility check asks npm, PyPI, Packagist, RubyGems or crates.io; `list_outdated` asks those same registries and `scan_licenses` asks deps.dev, Packagist, Hex, pub.dev or, for R, crandb.r-pkg.org, and `scan_runtimes` sends product names such as `nodejs` to endoflife.date. Semgrep downloads its rules from semgrep.dev on each scan; your code stays on this machine and its usage statistics are turned off. Trivy downloads its rules and may download Terraform modules your code refers to. The daily update check asks formulae.brew.sh and raw.githubusercontent.com for the newest version numbers, and downloads a new repoguard from there, without sending which versions you have. File contents, paths and secrets are never sent.

Packages that a lockfile shows as coming from a private registry are withheld. Some formats do not record the registry (Yarn 2+, `go.mod`, and `requirements.txt` and `.venv` when the index is configured elsewhere), so list private names yourself. Packages installed straight from a git address are withheld too, and `GOPRIVATE` is respected:

| Variable | Example |
| --- | --- |
| `REPOGUARD_PRIVATE_PACKAGES` | `@acme/*,internal-lib` (never sent; `-`, `_`, `.` and capitals make no difference) |
| `REPOGUARD_TRUSTED_REGISTRIES` | `npm.acme.com` (a mirror of public packages, may be sent) |
| `REPOGUARD_CACHE_DIR` | Default `.cache/repoguard` in your home folder |
| `REPOGUARD_CONFIG_DIR` | Where the choice for automatic checks is kept. Default `.config/repoguard` in your home folder |

## Scanning code you do not trust

A project from someone else can be scanned safely. Links to places outside the project are not followed, git settings in the project cannot start programs or hide history, scanner settings and `trivy:ignore` comments in the project have no effect (use `accept_risk`), text from the project cannot pose as a result, and a file made to be slow is stopped and listed as not checked.

## Limits

- Installed packages and caches (`node_modules`, `.venv`, `vendor` filled by Composer, and similar) are left out. Folders such as `build` and `dist` are searched.
- Libraries copied into a project by hand, or loaded from another website, are not checked for vulnerabilities.
- Git repositories inside the scanned folder are included in the secret scan, with their history.
- Without a lockfile, `scan_dependencies` works out which packages come along with those in a `pom.xml`, `build.gradle`, .NET project or requirements file. The versions you really get can differ: only a lockfile or virtual environment shows those. For Maven and Gradle, profiles and repositories of your own are not taken into account.
- It shows where a package is imported, not whether your code calls the vulnerable part.
- `scan_secrets` matches known patterns and can miss unusual formats. Values without quotes are only recognized in settings files such as `.env`, YAML, `.ini` and `.properties`. In files over 2 MB, which are nearly always built by a program, only keys with a recognizable shape are found; files over 20 MB are reported as not checked. The history search stops after 90 seconds and says so.
- `scan_code` mostly looks at one file at a time. In PHP it does follow visitor input that reaches another file through the session, or as the name of a file to include. In JavaScript, TypeScript, Python, PHP, Java, C# and Go it follows visitor input that is passed to a function in another file, through at most two functions of your own. In Java, C# and Go it also finds the class behind an interface. It shows those places as "possible". Other routes between files are missed.
- In C and C++, `scan_code` finds unsafe functions, commands and database commands made from text, and some use of removed memory. It misses most memory mistakes, such as writing past the end, so finding nothing says little. Also use compiler warnings, clang-tidy or AddressSanitizer.
- In Rust, `scan_code` does not see a method that is called inside a macro, such as `format!("{}", name.trim())`.
- `scan_code` cannot judge whether the design is right: a page that forgets to check who is logged in, a check that only runs in the browser, or an AI assistant that is given data it should not share. Ask for `review_access` for that. It only says where to look: your AI assistant reads the code and judges, and can be wrong.
- `review_access` knows PHP pages, Laravel, Symfony, Express, Fastify, Next.js, NestJS, Flask, FastAPI, Django, Spring, JAX-RS, ASP.NET, Ruby on Rails, the usual Go routers (net/http, Gin, Echo, Chi, Gorilla, Fiber), and Actix Web, Axum and Rocket for Rust. gRPC services are not listed. It can miss addresses that are made in another way, and checks done by the web server or a framework setting.
- `scan_code` can give false alarms. Checks written as a pattern (`preg_match`, regular expressions) are not recognized as making a value safe everywhere, so a possible mistake can be a false alarm.
- The last scan is remembered in the cache folder; clearing it resets "since the last scan".

## Help and changes

Something wrong or unclear? [Open an issue](https://github.com/rkpcralph/mcp-repoguard/issues/new/choose). Report security problems in repoguard itself privately, as described in [SECURITY.md](SECURITY.md). [CHANGELOG.md](CHANGELOG.md) lists what changed in each version.

## Development

    npm install
    npm run typecheck && npm test && npm run build
    node test/live.mjs    # uses the real services

Keep the folder on a local disk: on a network drive the tests take 80 seconds or more instead of about 25.

Once a month, GitHub refreshes the list of popular package names, takes small package updates that are at least a week old, rebuilds and tests, and opens a pull request with the result (`.github/workflows/upkeep.yml`). It never merges or releases by itself.

To release: raise the version in `package.json` and `src/version.ts`, put the date in `CHANGELOG.md`, build, merge to `main`, wait for the tests on GitHub, then run `npm run release`. This needs the signing key.

## License

MIT, see [LICENSE](LICENSE). The licenses of the packages inside `dist/server.mjs` are in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
