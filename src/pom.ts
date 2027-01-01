import { between, without } from "./safe.ts";

export interface PomDep { name: string; version?: string; scope?: string; type?: string; /** What it may not pull in. */ excluded?: string[] }
/** What one pom.xml says itself, before anything is filled in from its parents. */
export interface Pom { group?: string; artifact?: string; version?: string; parent?: { name: string; version: string; path: string }; props: Map<string, string>; managed: PomDep[]; deps: PomDep[] }

const tag = (s: string, t: string) => between(s, `<${t}>`, `</${t}>`)[0]?.trim();
const cut = (s: string, ...tags: string[]) => tags.reduce((x, t) => without(x, `<${t}>`, `</${t}>`), s);

export function readPom(text: string): Pom {
  const xml = cut(without(text, "<!--", "-->"), "profiles", "build", "reporting");
  const list = (s: string): PomDep[] => between(s, "<dependency>", "</dependency>").map((all) => {
    const d = cut(all, "exclusions"), excluded = between(all, "<exclusion>", "</exclusion>").map((e) => `${tag(e, "groupId")}:${tag(e, "artifactId") ?? "*"}`);
    return { name: `${tag(d, "groupId")}:${tag(d, "artifactId")}`, version: tag(d, "version"), scope: tag(d, "scope"), type: tag(d, "type"), ...(excluded.length ? { excluded } : {}) };
  });
  const up = between(xml, "<parent>", "</parent>")[0], own = cut(xml, "parent", "dependencyManagement", "dependencies", "properties", "licenses", "developers", "contributors", "scm");
  return {
    group: tag(own, "groupId") ?? (up && tag(up, "groupId")), artifact: tag(own, "artifactId"), version: tag(own, "version") ?? (up && tag(up, "version")),
    ...(up ? { parent: { name: `${tag(up, "groupId")}:${tag(up, "artifactId")}`, version: tag(up, "version") ?? "", path: /<relativePath\s*\/>/.test(up) ? "" : tag(up, "relativePath") ?? "../pom.xml" } } : {}),
    props: new Map([...(between(xml, "<properties>", "</properties>")[0] ?? "").matchAll(/<([\w.-]{1,200})>([^<]{0,500})<\//g)].map((m) => [m[1]!, m[2]!.trim()])),
    managed: list(between(xml, "<dependencyManagement>", "</dependencyManagement>").join("")), deps: list(cut(xml, "dependencyManagement")),
  };
}

/** Fills in ${...}, also when one value refers to another. */
export function filler(props: Map<string, string>): (v?: string) => string | undefined {
  return (v) => { for (let i = 0; v?.includes("${") && v.length < 2000 && i < 10; i++) v = v.replace(/\$\{([^}]{1,200})\}/g, (all, k) => props.get(k) ?? all); return v; };
}
