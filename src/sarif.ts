import type { Priority } from "./intel.ts";
import { plain } from "./safe.ts";
import type { Everything } from "./tools.ts";
import { VERSION } from "./version.ts";

const LEVEL: Record<Priority, string> = { now: "error", soon: "error", planned: "warning", review: "warning", routine: "note" };
const address = (file: string) => file.split(/[\\/]/).map(encodeURIComponent).join("/");

/** The format GitHub and other tools read findings from. */
export function sarif(e: Everything): string {
  const places = e.results.flatMap((r) => r.o.places ?? []);
  const rules = [...new Set(places.map((p) => p.rule))];
  const problems = e.results.flatMap((r) => [...(r.failed ? [`${r.name}: ${r.o.text.split("\n", 1)[0]}`] : []), ...r.o.gaps.map((g) => `${r.name}: ${g.file}: ${g.reason}`)]);
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
    runs: [{
      tool: { driver: { name: "repoguard", version: VERSION, rules: rules.map((id) => ({ id, shortDescription: { text: plain(id, 200) } })) } },
      invocations: [{ executionSuccessful: !e.results.some((r) => r.failed), toolExecutionNotifications: problems.map((text) => ({ level: "warning", message: { text: plain(text, 500) } })) }],
      results: places.map((p) => ({
        ruleId: p.rule, ruleIndex: rules.indexOf(p.rule), level: LEVEL[p.priority], message: { text: plain(p.message, 1000) },
        locations: [{ physicalLocation: { artifactLocation: { uri: address(p.file) }, region: { startLine: Math.max(1, p.line ?? 1) } } }],
        partialFingerprints: { "repoguard/v1": plain(`${p.id}|${p.file}`, 500) },
      })),
    }],
  }, null, 2);
}
