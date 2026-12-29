// Publishes a version: checks everything, signs dist/server.mjs with the key on this computer, and pushes the release.
// The work happens in a fresh copy from GitHub in a temporary folder, so it also works when the project is on a network drive.
//   node scripts/release.mjs --new-key   creates the key, once
//   npm run release                      publishes the version in package.json
import { execFileSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL("..", import.meta.url));
const keyFile = process.env.REPOGUARD_RELEASE_KEY ?? join(homedir(), ".config", "repoguard", "release-key.pem");
const publicOf = (key) => createPublicKey(key).export({ format: "der", type: "spki" }).toString("base64");
const stop = (why) => { console.error(`Not released: ${why}`); process.exit(1); };

if (process.argv.includes("--new-key")) {
  if (existsSync(keyFile)) stop(`${keyFile} already exists. Replacing it would cut off everyone who has repoguard installed`);
  const { privateKey } = generateKeyPairSync("ed25519");
  mkdirSync(dirname(keyFile), { recursive: true, mode: 0o700 });
  writeFileSync(keyFile, privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600, flag: "wx" });
  console.log(`Key saved in ${keyFile}\nKeep a copy in a safe place, such as a password manager, and never put it online.\n\nRELEASE_KEY for src/version.ts:\n${publicOf(privateKey)}`);
  process.exit(0);
}

const shell = process.platform === "win32";
const run = (cmd, ...args) => { console.log(`> ${cmd} ${args.join(" ")}`); execFileSync(cmd, args, { cwd: work, stdio: "inherit", shell: shell && cmd === "npm" }); };
const askIn = (cwd, cmd, ...args) => execFileSync(cmd, args, { cwd }).toString().trim();
const ask = (cmd, ...args) => askIn(root, cmd, ...args);
let work = root;
const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8")), tag = `v${version}`;
const source = readFileSync(join(root, "src", "version.ts"), "utf8");
if (!existsSync(keyFile)) stop(`there is no key in ${keyFile}`);
const key = createPrivateKey(readFileSync(keyFile));
if (!source.includes(`"${publicOf(key)}"`)) stop("the key does not belong to RELEASE_KEY in src/version.ts");
if (!source.includes(`VERSION = "${version}"`)) stop("package.json and src/version.ts have different versions");
if (ask("git", "branch", "--show-current") !== "main") stop("this is not the main branch");
if (ask("git", "status", "--porcelain")) stop("there are changes that are not committed");
run("git", "fetch", "--quiet", "--tags", "origin");
const head = ask("git", "rev-parse", "HEAD");
if (head !== ask("git", "rev-parse", "origin/main")) stop("main is not the same as on GitHub");
if (ask("git", "tag", "--list", tag)) stop(`${tag} already exists; raise the version first`);
const ci = JSON.parse(ask("gh", "run", "list", "--commit", head, "--workflow", "ci.yml", "--json", "conclusion"));
if (!ci.some((r) => r.conclusion === "success")) stop("the tests on GitHub have not passed for this commit");

const temporary = mkdtempSync(join(tmpdir(), "repoguard-release-"));
process.on("exit", () => rmSync(temporary, { recursive: true, force: true, maxRetries: 3 }));
const address = ask("git", "remote", "get-url", "origin"), author = ["user.name", "user.email"].map((k) => [k, ask("git", "config", k)]);
run("git", "clone", "--quiet", "--branch", "main", address, join(temporary, "repoguard"));
work = join(temporary, "repoguard");
if (askIn(work, "git", "rev-parse", "HEAD") !== head) stop("main changed on GitHub in the meantime");
for (const [k, v] of author) askIn(work, "git", "config", k, v);
run("npm", "ci", "--ignore-scripts");
run("npm", "run", "typecheck"); run("npm", "test"); run("npm", "run", "build");
if (askIn(work, "git", "status", "--porcelain")) stop("building again gives a different result than what is committed");

const sha256 = createHash("sha256").update(readFileSync(join(work, "dist", "server.mjs"))).digest("hex");
// The same text as signedText() in src/selfupdate.ts.
const signature = sign(null, Buffer.from(`repoguard release\n${version}\n${sha256}\n`), key).toString("base64");
writeFileSync(join(work, "release.json"), `${JSON.stringify({ version, sha256, signature }, null, 2)}\n`);
run("git", "add", "release.json");
run("git", "commit", "--quiet", "-m", `Release ${tag}`);
run("git", "tag", tag);
run("git", "push", "--atomic", "origin", "main", tag);
console.log(`\n${tag} is released. Installed copies pick it up within a day.`);
// The release is out by now, so a problem here is only worth a remark.
try { askIn(root, "git", "pull", "--quiet", "--ff-only", "--tags", "origin", "main"); } catch { console.log("This folder could not be brought up to date: run git pull."); }
