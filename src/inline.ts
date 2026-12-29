/** Scripts inside a page are JavaScript too, but Semgrep only looks at files. So they are offered to it as a file of their own. */
export const INLINE = ".repoguard-inline.js";
export const holdsPages = (file: string) => /\.(html?|php|phtml|inc)$/i.test(file);

/** The same characters with everything but line ends made blank, so each line and column stays where it was. */
const blank = (s: string) => s.replace(/[^\n\r]/g, " ");
/** A value filled in by PHP becomes a 0, because the script needs something there. Other PHP disappears. */
const withoutPhp = (s: string) => s.replace(/<\?(=|php\s{1,20}echo\b)?(?:(?!\?>)[^])*(?:\?>|$)/g, (m, prints) => (prints ? `0${blank(m.slice(1))}` : blank(m)));

/** The scripts of a page, on their own lines, or undefined when it has none. */
export function inlineScripts(text: string): string | undefined {
  let out = "", at = 0, found = false;
  const open = /<script\b((?:<\?(?:(?!\?>)[^])*\?>|[^<>])*)>/gi;
  for (let m; (m = open.exec(text));) {
    const from = m.index + m[0].length, end = text.slice(from).search(/<\/script\s*>/i);
    if (end < 0) break;
    const type = /\btype\s*=\s*\\?["']?([^"'\s>\\]+)/i.exec(m[1]!)?.[1]?.toLowerCase();
    let body = text.slice(from, from + end);
    open.lastIndex = from + end;
    if (!body.trim() || (type && !/^(module|(text|application)\/(x-)?(java|ecma)script)$/.test(type))) continue;
    // Inside a PHP text with double quotes, the script's own quotes are written as \".
    if (/\\"/.test(m[1]!) || (/\\"/.test(body) && !/(^|[^\\])"/.test(body))) body = body.replace(/\\"/g, ' "');
    out += blank(text.slice(at, from)) + withoutPhp(body);
    // Keeps two scripts on one line apart.
    at = from + end;
    out += ";"; at++;
    found = true;
  }
  return found ? out : undefined;
}
