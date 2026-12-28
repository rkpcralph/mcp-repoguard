import { constants } from "node:fs";
import { copyFile, lstat, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { mapLimit } from "./http.ts";
import { isInside } from "./safe.ts";

/**
 * Gives a scanner a temporary local copy of just the files it needs. Scanners read everything they are pointed at, which takes minutes on a
 * network drive, and in a copy the project's own scanner settings cannot switch checks off.
 */
export async function withLocalCopy<T>(root: string, files: string[], use: (dir: string) => Promise<T>, change?: (text: string) => string): Promise<T> {
  const dir = await realpath(await mkdtemp(join(tmpdir(), "repoguard-copy-")));
  try {
    await mapLimit(files, 16, async (path) => {
      const to = join(dir, relative(root, path));
      // Never write outside the copy, and never copy what a link points to.
      if (!isInside(dir, to) || to === dir || !(await lstat(path)).isFile()) return;
      await mkdir(dirname(to), { recursive: true });
      // Latin-1 keeps every byte as it is, whatever the file's real encoding.
      if (change) await writeFile(to, change(await readFile(path, "latin1")), "latin1");
      else await copyFile(path, to, constants.COPYFILE_EXCL);
    });
    return await use(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
