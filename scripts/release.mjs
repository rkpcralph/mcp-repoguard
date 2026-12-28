// Publishes a version: checks everything, signs dist/server.mjs with the key on this computer, and pushes the release.
//   node scripts/release.mjs --new-key   creates the key, once
//   npm run release                      publishes the version in package.json
import { execFileSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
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
const run = (cmd, ...args) => { console.log(`> ${cmd} ${args.join(" ")}`); execFileSync(cmd, args, { cwd: root, stdio: "inherit", shell: shell && cmd === "npm" }); };
const ask = (cmd, ...args) => execFileSync(cmd, args, { cwd: root }).toString().trim();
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
if (!existsSync(join(root, "node_modules"))) run("npm", "ci", "--ignore-scripts");
run("npm", "run", "typecheck"); run("npm", "test"); run("npm", "run", "build");
if (ask("git", "status", "--porcelain")) stop("building again gives a different result than what is committed");

const sha256 = createHash("sha256").update(readFileSync(join(root, "dist", "server.mjs"))).digest("hex");
// The same text as signedText() in src/selfupdate.ts.
const signature = sign(null, Buffer.from(`repoguard release\n${version}\n${sha256}\n`), key).toString("base64");
writeFileSync(join(root, "release.json"), `${JSON.stringify({ version, sha256, signature }, null, 2)}\n`);
run("git", "add", "release.json");
run("git", "commit", "--quiet", "-m", `Release ${tag}`);
run("git", "tag", tag);
run("git", "push", "--atomic", "origin", "main", tag);
console.log(`\n${tag} is released. Installed copies pick it up within a day.`);
