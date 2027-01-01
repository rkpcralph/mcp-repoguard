import { posix, win32 } from "node:path";

/**
 * Reads a shell command just well enough to see which packages it installs and where it commits. It never runs anything.
 * What it does not understand is left out: this is a safety net, not a wall.
 */
export interface Wanted { ecosystem: string; name: string; /** Only an exact version. */ version?: string; dir: string; /** Runs a package without installing it, such as npx. */ runs?: boolean; /** A range of versions, from a project file. */ spec?: string; /** Read from a project file, where someone just wrote it down. */ written?: boolean }
export interface Commit { dir: string; /** Only the named files go in, whatever else is staged. */ only?: boolean; /** Everything that changed goes in, not only what is staged. */ all: boolean; /** Files and folders added in the same command. */ paths: string[] }
/** A command that installs what is written in the project's own files. */
export interface Build { dir: string; tool: "npm" | "pip" | "maven" | "gradle" | "go" }
export interface Plan { packages: Wanted[]; commits: Commit[]; builds: Build[] }

/** Cuts a command line into simple commands of words. Text in quotes stays one word. */
export function simpleCommands(line: string): string[][] {
  // The text of a heredoc is data: a README that mentions "npm install" installs nothing.
  const text = line.slice(0, 200_000).replace(/<<-?\s*(["']?)(\w+)\1([^\n]*)\n(?:[\s\S]*?\n)??[ \t]*\2(?=\n|\)|"|$)/g, " $3");
  const out: string[][] = []; let words: string[] = [], word = "", open = false, quote = "";
  const endWord = () => { if (open) words.push(word); word = ""; open = false; };
  const end = () => { endWord(); if (words.length) out.push(words); words = []; };
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quote) { if (c === quote) quote = ""; else if (c === "\\" && quote === '"' && /["\\$`]/.test(text[i + 1] ?? "")) word += text[++i]; else word += c; continue; }
    if (c === '"' || c === "'") { quote = c; open = true; }
    else if (c === "\\" && text[i + 1] === "\n") i++;
    // A backslash before a letter is a Windows path.
    else if (c === "\\" && /[^\w.]/.test(text[i + 1] ?? "a")) { word += text[++i]; open = true; }
    else if (c === "#" && !open) { while (i + 1 < text.length && text[i + 1] !== "\n") i++; }
    else if (/[;&|\n(){}]/.test(c)) { if (c === "&" && /[<>]$/.test(word)) word += c; else end(); }
    else if (/\s/.test(c)) endWord();
    else { word += c; open = true; }
  }
  end();
  return out;
}

const PREFIX = /^(sudo|command|time|nohup|exec|then|do|else|if|!)$/;
/** Options that take the next word as their value. */
const VALUE = /^(--(prefix|registry|workspace|tag|filter|cwd|dir|package|python|target|requirement|constraint|index-url|extra-index-url|find-links|group|extra|source|version|features|working-dir|with|from|index|git|path|branch|rev|root|manifest-path|framework)|-[wCrctifpFGvd])$/;
/** Another source than the public one. Its names are private, so they are not looked up. */
const OTHER_SOURCE = /^(--(registry|index-url|extra-index-url|index|find-links|source|repository|git|path)(=|$)|-[if]$)/;

export const npmSpec = (s: string): { name: string; version?: string } | undefined => {
  const spec = /^(?:@[\w.-]+\/)?[\w.-]+@npm:(.+)$/.exec(s)?.[1] ?? s;
  const m = /^((?:@[a-z0-9~_-][\w.~-]*\/)?[a-z0-9~_-][\w.~-]*)(?:@(.*))?$/i.exec(spec);
  if (!m || m[2]?.includes(":") || /\.(tgz|tar\.gz)$/.test(spec)) return undefined;
  return { name: m[1]!, ...(m[2] && /^v?\d+\.\d+\.\d+[\w.+-]*$/.test(m[2]) ? { version: m[2].replace(/^v/, "") } : {}) };
};
export const pySpec = (s: string) => {
  const m = /^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:(==|@)\s*([\w.!+-]+)|[<>~!=^].*)?$/.exec(s);
  return !m || /\.(whl|zip|gz|txt)$/.test(s) ? undefined : { name: m[1]!, ...(m[3] && /^\d/.test(m[3]) && !m[3].includes("*") ? { version: m[3] } : {}) };
};
const withVersion = (at: string, name: RegExp) => (s: string) => { const i = s.indexOf(at, 1), n = i < 0 ? s : s.slice(0, i), v = i < 0 ? "" : s.slice(i + 1); return name.test(n) ? { name: n, ...(/^v?\d+(\.\d+){1,3}[\w.+-]*$/.test(v) ? { version: v.replace(/^v/, "") } : {}) } : undefined; };
const SPEC: Record<string, (s: string) => { name: string; version?: string } | undefined> = {
  npm: npmSpec, PyPI: pySpec, Packagist: withVersion(":", /^[\w.-]+\/[\w.-]+$/), "crates.io": withVersion("@", /^[A-Za-z][\w-]*$/), RubyGems: withVersion(":", /^[A-Za-z][\w.-]*$/), NuGet: withVersion("@", /^[A-Za-z][\w.-]*$/),
  // Go downloads a module from an address. A part inside a module, such as /cmd/tool, is sorted out later.
  Go: withVersion("@", /^[a-z0-9][\w-]*(\.[\w-]+)+\/[\w.~/-]*[\w~-]$/i),
  Maven: (s) => { const [group, artifact, version] = s.split(":"); return /^[\w.-]+$/.test(group ?? "") && /^[\w.-]+$/.test(artifact ?? "") ? { name: `${group}:${artifact}`, ...(version && /^\d[\w.+-]*$/.test(version) ? { version } : {}) } : undefined; },
  Pub: (s) => { const m = /^(?:dev:|override:)?([a-z_]\w*)(?::["']?(.*?)["']?)?$/.exec(s); return m && !m[2]?.includes("{") ? { name: m[1]!, ...(m[2] && /^\d+\.\d+\.\d+[\w.+-]*$/.test(m[2]) ? { version: m[2] } : {}) } : undefined; },
};
/** "npm create vite" runs the package create-vite. */
const starter = (s: string) => { const m = /^(@[^/@]+)?\/?([^@]*)(@.*)?$/.exec(s); return !m || /[:\\]|\/.*\//.test(s) || (!m[1] && s.includes("/")) ? s : m[1] ? `${m[1]}/create${m[2] ? `-${m[2]}` : ""}${m[3] ?? ""}` : `create-${m[2]}${m[3] ?? ""}`; };

/** Which project files this command installs from. */
function builds(program: string, args: string[]): { tool: Build["tool"]; at?: string } | undefined {
  const verb = args.find((a) => !a.startsWith("-")), after = (...o: string[]) => { const i = args.findIndex((a) => o.includes(a)); return i >= 0 ? args[i + 1] : undefined; };
  switch (program) {
    case "npm": case "pnpm": case "yarn": case "bun": {
      const at = after("--prefix", "--cwd", "--dir", "-C"), words = args.filter((a, i) => !a.startsWith("-") && !VALUE.test(args[i - 1] ?? "") && args[i - 1] !== "-C");
      return (words.length === 1 && /^(install|i|in|ci|update|up|clean-install)$/.test(words[0]!)) || (program === "yarn" && !words.length && !args.some((a) => /^(-v|--version|-h|--help)$/.test(a))) ? { tool: "npm", ...(at ? { at } : {}) } : undefined;
    }
    case "python": case "python3": case "py": { const i = args.indexOf("-m"); return i >= 0 && args[i + 1] === "pip" ? builds("pip", args.slice(i + 2)) : undefined; }
    case "uv": return verb === "pip" ? builds("pip", args.slice(args.indexOf("pip") + 1)) : undefined;
    case "pip": case "pip3": return verb === "install" && args.some((a) => /^(-r|--requirement)/.test(a)) ? { tool: "pip" } : undefined;
    // These download and run whatever the project file names, whichever part of the build is asked for.
    case "mvn": case "mvnw": case "mvnd": return verb && verb !== "clean" && !/^dependency:get$/.test(verb) ? { tool: "maven" } : undefined;
    case "gradle": case "gradlew": case "gradlew.bat": return verb && !/^(wrapper|init|help|tasks)$/.test(verb) ? { tool: "gradle" } : undefined;
    case "go": return verb && /^(build|run|test|install|get|mod|vet|generate)$/.test(verb) && !(verb === "mod" && args.includes("init")) ? { tool: "go" } : undefined;
  }
  return undefined;
}

/** Which packages this command takes, as words after the verb, with the kind of package. */
function installs(program: string, args: string[]): { ecosystem: string; rest: string[]; runs?: boolean; one?: boolean } | undefined {
  const words = args.filter((a) => !a.startsWith("-")), after = (...verbs: string[]) => { const i = args.findIndex((a, k) => !a.startsWith("-") && !VALUE.test(args[k - 1] ?? "")); return i >= 0 && verbs.includes(args[i]!) ? args.slice(i + 1) : undefined; };
  const nested = (first: string, ...verbs: string[]) => { const rest = after(first); if (!rest) return undefined; const i = rest.findIndex((a) => !a.startsWith("-")); return i >= 0 && verbs.includes(rest[i]!) ? rest.slice(i + 1) : undefined; };
  let rest: string[] | undefined;
  switch (program) {
    case "npm": case "pnpm": case "yarn": case "bun":
      if (words[0] === "create" || (program === "npm" && /^(init|innit)$/.test(words[0] ?? ""))) return (rest = after(words[0]!)) && { ecosystem: "npm", rest: rest.map((a) => (a.startsWith("-") ? a : starter(a))), runs: true, one: true };
      if ((rest = program === "yarn" ? after("add") ?? nested("global", "add") : after("install", "i", "in", "ins", "add"))) return { ecosystem: "npm", rest };
      return (rest = after("dlx", "x", "exec", "create")) && !(program === "yarn" && words[0] === "exec") && !(program === "pnpm" && words[0] === "exec") && words[0] !== "create" ? { ecosystem: "npm", rest, runs: true, one: true } : undefined;
    case "npx": case "bunx": case "pnpx": return { ecosystem: "npm", rest: args, runs: true, one: true };
    case "pip": case "pip3": return (rest = after("install")) && { ecosystem: "PyPI", rest };
    case "python": case "python3": case "py": { const i = args.indexOf("-m"); return i >= 0 && args[i + 1] === "pip" ? installs("pip", args.slice(i + 2)) : undefined; }
    case "uv": return (rest = after("add") ?? nested("pip", "install")) ? { ecosystem: "PyPI", rest } : (rest = nested("tool", "install", "run")) && { ecosystem: "PyPI", rest, one: true };
    case "uvx": return { ecosystem: "PyPI", rest: args, runs: true, one: true };
    case "pipx": return (rest = after("install", "run")) && { ecosystem: "PyPI", rest, one: words[0] === "run" };
    case "poetry": case "pdm": return (rest = after("add")) && { ecosystem: "PyPI", rest };
    case "pipenv": return (rest = after("install")) && { ecosystem: "PyPI", rest };
    case "composer": return (rest = after("require") ?? nested("global", "require")) && { ecosystem: "Packagist", rest };
    case "cargo": return (rest = after("add", "install")) && { ecosystem: "crates.io", rest };
    case "gem": return (rest = after("install")) && { ecosystem: "RubyGems", rest };
    case "bundle": return (rest = after("add")) && { ecosystem: "RubyGems", rest };
    case "dotnet": {
      if (args[0] === "tool") return /^(install|update)$/.test(args[1] ?? "") ? { ecosystem: "NuGet", rest: args.slice(2), one: true } : undefined;
      const i = args.indexOf("package"); return (args[0] === "add" && i > 0) || (i === 0 && args[1] === "add") ? { ecosystem: "NuGet", rest: args.slice(i === 0 ? 2 : i + 1), one: true } : undefined;
    }
    case "nuget": return (rest = after("install")) && { ecosystem: "NuGet", rest, one: true };
    // Only "go run" with a version downloads something.
    case "go": return (rest = after("get", "install")) ? { ecosystem: "Go", rest: rest.filter((a) => !a.startsWith("-")) } : (rest = after("run")) && /@/.test(rest.find((a) => !a.startsWith("-")) ?? "") ? { ecosystem: "Go", rest: rest.filter((a) => !a.startsWith("-")), runs: true, one: true } : undefined;
    case "mvn": case "mvnw": case "mvnd": { const a = args.map((a) => /^-Dartifact=(.+)$/.exec(a)?.[1]).find(Boolean); return a && words.some((w) => /^(\S+:)?dependency(-plugin)?(:[\d.]+)?:get$|:get$/.test(w)) ? { ecosystem: "Maven", rest: [a], one: true } : undefined; }
    case "dart": case "flutter": return (rest = nested("pub", "add")) ? { ecosystem: "Pub", rest } : (rest = nested("pub", "global")) && rest[0] === "activate" ? { ecosystem: "Pub", rest: rest.slice(1), one: true } : undefined;
    case "deno": return (rest = after("add", "install", "i")) && { ecosystem: "npm", rest: rest.filter((a) => a.startsWith("npm:")).map((a) => a.slice(4)) };
  }
  return undefined;
}

export function planOf(line: string, cwd: string): Plan {
  const path = /^[A-Za-z]:[\\/]|^\\\\/.test(cwd) ? win32 : posix;
  const out: Plan = { packages: [], commits: [], builds: [] }, added: { dir: string; all: boolean; paths: string[] }[] = [];
  let dir = cwd;
  const at = (from: string, to: string) => (/[$`*?~]/.test(to) ? from : path.resolve(from, to));
  for (let words of simpleCommands(line)) {
    while (words.length && (PREFIX.test(words[0]!) || /^\w+=/.test(words[0]!) || (words[0] === "env" && words.length > 1))) words = words.slice(1);
    if (!words.length) continue;
    const cut = words.findIndex((w) => /^\d?[<>]/.test(w)); if (cut > 0) words = words.slice(0, cut);
    const program = words[0]!.split(/[\\/]/).at(-1)!.toLowerCase().replace(/\.(exe|cmd|ps1)$/, ""), args = words.slice(1);
    if (/^(cd|pushd|set-location|sl|chdir)$/.test(program)) { const to = args.find((a) => !a.startsWith("-")); if (to) dir = at(dir, to); continue; }
    if (program === "git") {
      let where = dir, i = 0;
      for (; i < args.length && args[i]!.startsWith("-"); i++) { if (args[i] === "-C") where = at(where, args[++i] ?? "."); else if (/^(-c|--git-dir|--work-tree|--namespace)$/.test(args[i]!)) i++; }
      const verb = args[i], rest = args.slice(i + 1);
      if (verb === "add" || verb === "stage") added.push({ dir: where, all: rest.some((a) => /^(-A|--all|-u|--update)$/.test(a) || /[$`*?]/.test(a)), paths: rest.filter((a) => !a.startsWith("-")).map((a) => at(where, a)) });
      if (verb === "commit" && !rest.includes("--dry-run")) {
        const paths: string[] = []; let all = false;
        for (let k = 0; k < rest.length; k++) {
          const a = rest[k]!;
          if (/^--all$|^-[a-z]*a[a-z]*$/i.test(a) && !/^-[mFCct]/.test(a)) all = true;
          if (/^(--(message|file|author|date|template|reuse-message|reedit-message|fixup|squash|cleanup|trailer)|-[a-zA-Z]*[mFCct])$/.test(a)) k++;
          else if (!a.startsWith("-")) paths.push(at(where, a));
        }
        const before = added.filter((x) => x.dir === where || x.paths.length);
        if (paths.length && !all && !rest.some((a) => /^(-i|--include|--pathspec-from-file.*)$/.test(a))) out.commits.push({ dir: where, only: true, all: paths.some((p) => /[*?$`]/.test(p)), paths });
        else out.commits.push({ dir: where, all: all || before.some((x) => x.all), paths: [...before.flatMap((x) => x.paths), ...paths] });
      }
      continue;
    }
    const build = builds(program, args);
    if (build) out.builds.push({ dir: build.at ? at(dir, build.at) : dir, tool: build.tool });
    const found = installs(program, args);
    if (!found || args.some((a) => OTHER_SOURCE.test(a) && !(found.runs && !/registry|index/.test(a)))) continue;
    for (let i = 0; i < found.rest.length && out.packages.length < 40; i++) {
      const word = found.rest[i]!;
      if (word === "--") continue;
      if (word.startsWith("-")) {
        // npx -p <package> <command>, and uvx --from <package> <command>: the package is the value.
        const named = found.runs && /^(-p|--package|--from)(?:=(.+))?$/.exec(word);
        if (named) { const spec = SPEC[found.ecosystem]!(named[2] ?? found.rest[i + 1] ?? ""); if (spec) out.packages.push({ ecosystem: found.ecosystem, ...spec, dir, runs: true }); break; }
        if (VALUE.test(word) && !(found.ecosystem === "npm" && /^-[dDcifprtv]$/.test(word))) i++;
        continue;
      }
      if (!/[$`]/.test(word)) { const spec = SPEC[found.ecosystem]!(word); if (spec) out.packages.push({ ecosystem: found.ecosystem, ...spec, dir, ...(found.runs ? { runs: true } : {}) }); }
      if (found.one) break;
    }
    if (found.ecosystem === "NuGet") { const v = args[args.findIndex((a) => /^(-v|--version|-Version)$/.test(a)) + 1], p = out.packages.at(-1); if (p && v && v !== args[0] && /^\d+(\.\d+)+[\w.-]*$/.test(v)) p.version = v; }
  }
  return out;
}
