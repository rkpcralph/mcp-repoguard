import { basename, dirname } from "node:path";
import type { Origin } from "./lockfiles.ts";

/** Names and versions come from files in the project, and the result is meant to be run: allow nothing a shell could interpret. */
const SAFE = /^@?[A-Za-z0-9][\w.@/:+-]*$/;

export function fixCommand(o: Origin, name: string, version: string, dev: boolean): string | undefined {
  if (!SAFE.test(name) || !SAFE.test(version)) return undefined;
  const parent = o.via?.[0] && SAFE.test(o.via[0]) ? o.via[0] : undefined;
  const nested = o.direct === false;
  const orParent = parent ? `; if the old version stays, upgrade ${parent} or add an override` : "";
  const text = (() => {
    switch (o.manager) {
      case "npm": return nested ? `npm update ${name}${orParent}` : `npm install ${dev ? "-D " : ""}${name}@${version}`;
      case "pnpm": return nested ? `pnpm update ${name} --depth Infinity${orParent}` : `pnpm add ${dev ? "-D " : ""}${name}@${version}`;
      case "yarn": return nested ? `add "${name}": "${version}" to "resolutions" in package.json, then yarn install` : `yarn add ${dev ? "-D " : ""}${name}@${version}`;
      case "bun": return nested ? `add "${name}": "${version}" to "overrides" in package.json, then bun install` : `bun add ${dev ? "-d " : ""}${name}@${version}`;
      case "pip": return nested ? `add ${name}==${version} to ${o.file}${parent ? `, or upgrade ${parent}` : ""}, then reinstall` : `set ${name}==${version} in ${o.file}, then reinstall`;
      case "venv": return `${basename(o.file)}/${o.python ?? "bin/python"} -m pip install "${name}==${version}"${o.direct === false || /^(pip|setuptools|wheel)$/.test(name) ? "" : ", and pin the same version in your requirements"}`;
      case "uv": return nested ? `uv lock --upgrade-package ${name}==${version}` : `uv add "${name}>=${version}"`;
      case "poetry": return nested ? `poetry update ${name}` : `poetry add ${name}@^${version}`;
      case "cargo": return `cargo update -p ${name} --precise ${version}${nested ? "" : "; for a larger jump, first change the version in Cargo.toml"}`;
      case "composer": return nested ? `composer update ${name} --with-dependencies` : `composer require ${dev ? "--dev " : ""}${name}:^${version}`;
      case "bundler": return `bundle update ${name}${nested ? "" : "; if the Gemfile limits the version, change it first"}`;
      case "go": return `go get ${name}@v${version} && go mod tidy`;
      case "nuget": return `dotnet add package ${name} --version ${version}`;
      case "pipenv": return nested ? `pipenv upgrade ${name}` : `pipenv ${dev ? "install --dev" : "install"} "${name}==${version}"`;
      case "pdm": return nested ? `pdm update ${name}` : `pdm add ${dev ? "-dG dev " : ""}"${name}>=${version}"`;
      case "pub": return nested ? `dart pub upgrade ${name}` : `dart pub add ${dev ? "dev:" : ""}${name}:^${version}`;
      case "mix": return `mix deps.update ${name}; if mix.exs limits the version, change it first`;
      case "swift": return `set ${name} to at least ${version} in Package.swift or Xcode, then swift package update`;
      case "maven": if (o.from && SAFE.test(o.from)) return `upgrade ${o.from}, or set ${name} to ${version} under dependencyManagement in ${o.file}`; return nested ? `${parent ? `upgrade ${parent}, or ` : ""}set ${name} to ${version} under dependencyManagement in ${o.file}` : `set ${name} to ${version} in ${o.file}`;
      case "pylock": return `ask for ${name}>=${version} in your requirements, then make ${basename(o.file)} again`;
      case "renv": return `Rscript -e 'renv::install("${name}@${version}"); renv::snapshot()'`;
      case "cocoapods": return `pod update ${name}; if the Podfile limits the version, change it first`;
      case "conan": return `set ${name}/${version} in the conanfile${nested ? " (with override=True when another package asks for it)" : ""}, then conan lock create .`;
      case "vcpkg": return `set "builtin-baseline" in ${basename(o.file)} to a newer one (vcpkg x-update-baseline), or add { "name": "${name}", "version": "${version}" } to "overrides"`;
      case "packages.config": return `Update-Package ${name} -Version ${version} (in the Package Manager Console of Visual Studio)`;
      case "gradle": if (!o.file.endsWith("gradle.lockfile")) return o.from && SAFE.test(o.from) ? `upgrade ${o.from}, or set ${name} to ${version} in ${o.file}` : nested ? `${parent ? `upgrade ${parent}, or ` : ""}add constraints { implementation("${name}:${version}") } to the dependencies in ${o.file}` : `set ${name} to ${version} in ${o.file} or where its version is set`; return `set ${name} to ${version} in the build file, then gradle dependencies --write-locks`;
    }
  })();
  const dir = dirname(o.file);
  return dir === "." || o.manager === "pip" || o.manager === "maven" || (o.manager === "gradle" && !o.file.endsWith("gradle.lockfile")) ? text : `in folder ${JSON.stringify(dir)}: ${text}`;
}
