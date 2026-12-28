// Manual check against the real services through the built server: node test/live.mjs
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
const dir = await mkdtemp(join(tmpdir(), "rg-live-"));
await writeFile(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/lodash": { version: "4.17.20" }, "node_modules/minimist": { version: "1.2.8" } } }));
await writeFile(join(dir, "requirements.txt"), "django==3.2.1\nrequests>=2\n");
await writeFile(join(dir, "go.mod"), "module m\ngo 1.21\nrequire golang.org/x/net v0.10.0\n");
await writeFile(join(dir, "Dockerfile"), "FROM node:18-alpine3.16\nFROM python:3.12-slim\n");
await writeFile(join(dir, "app.js"), "import _ from 'lodash';\n");
const client = new Client({ name: "live", version: "0" });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [new URL("../dist/server.mjs", import.meta.url).pathname], cwd: dir }));
console.log((await client.listTools()).tools.map((t) => t.name).join(", "));
const calls = [
  ["scan_dependencies", {}], ["scan_secrets", {}], ["scan_runtimes", {}], ["scan_config", {}], ["full_check", {}], ["check_package", { ecosystem: "npm", name: "lodash", version: "4.18.1", path: dir }], ["scan_dependencies", { package: "lodash", detail: "full" }], ["check_package", { ecosystem: "npm", name: "zod" }],
  ["check_package", { ecosystem: "npm", name: "surely-not-a-real-package-name-8841" }], ["check_package", { ecosystem: "PyPI", name: "requests", version: "2.19.0" }],
  ["explain_vulnerability", { id: "CVE-2021-44228" }], ["check_package", { ecosystem: "Go", name: "x" }],
];
const results = await Promise.all(calls.map(async ([name, args]) => {
  const t = Date.now();
  const r = await client.callTool({ name, arguments: args });
  return `\n=== ${name} ${JSON.stringify(args)} ${Date.now() - t}ms error=${!!r.isError}\n${r.content[0].text}`;
}));
console.log(results.join("\n"));
await client.close();
