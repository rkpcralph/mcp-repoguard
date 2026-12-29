/** Puts a colored status in front of a result, so it is visible at a glance that repoguard ran and how it went. */
export function badge(text: string): string {
  return `${color(text)} repoguard | ${text}`;
}

function color(text: string): string {
  const first = text.split("\n", 1)[0]!;
  if (/^CHECK FAILED/.test(first)) return "⚪";
  if (/^(DO NOT INSTALL|FOUND)/.test(first)) return "🔴";
  if (/^ACTION NEEDED/.test(first)) return "🔴";
  if (/^ISSUES FOUND/.test(first)) return "🟠";
  if (/^(VULNERABLE|MISCONFIGURED|SUSPICIOUS CODE|RISKY AI SETTINGS)/.test(first)) return /^ {2}- \[FIX (NOW|SOON)\]|^\|(?: \d+ \|)? 🔴 /m.test(text) ? "🔴" : "🟠";
  if (/^END OF LIFE/.test(first)) return "🟠";
  if (/^(INTERACTIVE ON|CLEAN|SUPPORTED|OK|ALL CLEAR|UP TO DATE)\b/.test(first) || (/^NONE FOUND/.test(first) && !first.includes("skipped"))) return "🟢";
  if (/^(REVIEW|OUTDATED|INCOMPLETE|NOT CHECKED|NOTHING TO CHECK|NOT FOUND|CAUTION|ENDING SOON|NONE FOUND)/.test(first)) return "🟡";
  return "🔵";
}
