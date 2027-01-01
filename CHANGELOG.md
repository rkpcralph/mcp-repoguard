# Changelog

What changed in each version, newest first. Installed copies update themselves after a release.

## 0.16.0 (not released yet)

- `scan_code` follows visitor input between Java, C# and Go files too, for database commands, commands, file names and addresses, also when there is an interface in between.
- `scan_code` finds mistakes in Go projects with Gin, Echo and Fiber, and more in Java.

## 0.15.0 (not released yet)

- `scan_code` finds mistakes in Rust web projects (Actix Web, Axum and Rocket): database commands, commands, file names, addresses, redirects and pages made from visitor input.
- `scan_code` finds more in C, and for the first time mistakes in C++. Its result says that most memory mistakes need other tools.
- `review_access` lists the addresses and login checks of Actix Web, Axum and Rocket projects.
- vcpkg projects are checked, including what their packages pull in.
- Conan and vcpkg packages are also compared with what osv.dev knows about the source code of about 45 well-known C and C++ libraries. Results for C and C++ packages are never called complete, because many public reports are not tied to a package.
- Versions such as 1.1.1l are placed after 1.1.1, as OpenSSL means them.

## 0.14.0 (not released yet)

- `review_access` also lists the pages and login checks of Spring, JAX-RS, ASP.NET, Ruby on Rails and Go projects.
- Gradle projects without a lockfile are checked, also for Android: the packages in the build files and what those pull in.
- Older .NET projects with a `packages.config` are checked.
- Conan (C and C++) and CocoaPods packages are checked with Trivy's database on your own machine.
- `scan_code` finds more mistakes in C#: database commands, commands, file names, addresses, redirects and pages made from visitor input. It also finds two more kinds in Java.

## 0.13.0 (not released yet)

- Maven: versions set by a parent or BOM are found, as in most Spring projects. Those packages were not checked before.
- Maven: what comes along is worked out with Maven's own rules, so excluded packages and packages used only to build a library are no longer reported.
- .NET: projects without a lockfile are also checked for what their packages pull in.
- `scan_licenses` knows the licenses of R packages from CRAN.

## 0.12.0 (not released yet)

- Automatic checks also look at the packages that a new package brings along, and stop an install that brings malware.
- Packages that were just added to a project file are checked before they are installed or built.
- Commands of Deno, Go, Maven, Gradle, Dart, Flutter and `npm create` are recognized.
- `scan_dependencies` also checks what the packages in a `pom.xml` or requirements file pull in.
- `pylock.toml` and `renv.lock` (R) are read.
- `scan_code` follows visitor input between PHP files.
- Scanners and their temporary folders are cleaned up when repoguard is stopped.

## 0.11.1 (2026-12-29)

- With automatic checks on, code that just changed is checked in the background. If you switched automatic checks on before this version, run `interactive on` once more.
- `scan_code` follows visitor input between JavaScript, TypeScript and Python files.
- The secrets check covers text files up to 20 MB.

## 0.11.0 (2026-12-29)

- New: automatic checks in Claude Code, off by default. Switch them on with `interactive on`.
- New: `review_access` lists the pages and addresses of a web project with their login and role checks.
- Fewer false alarms in `scan_code`.

## 0.10.0 (2026-12-29)

- `scan_code` finds more mistakes in JavaScript, TypeScript, Python and PHP, and repeat scans are faster.
- New: a GitHub action that checks every change to a project.

## 0.9.0 (2026-12-29)

- New: `scan_ai_settings`, `list_outdated` and `scan_licenses`.
- Package names that look like a well-known one are pointed out.
- Upgrade conflicts are also found for Ruby and Rust.

## 0.8.1 (2026-12-29)

- Far fewer false alarms in PHP code.

## 0.8.0 (2026-12-28)

- Works on Windows and Linux.
- Installed copies update themselves to signed releases.
- Configuration findings are accepted per place instead of per file.
