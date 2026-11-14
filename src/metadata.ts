import { promises as fs, constants } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

export const metadataDigest = (content: Buffer) => `sha256:${createHash('sha256').update(content).digest('hex')}`;
export class MetadataReplaceError extends Error {
  constructor(public readonly retainedPath: string) { super(`Metadata changed or could not be replaced; previous content retained at ${retainedPath}.`); }
}
/** Read bounded regular metadata without following a final symlink where supported. */
export async function readMetadata(file: string): Promise<{ content: Buffer; mode: number }> {
  const entry = await fs.lstat(file);
  if (!entry.isFile() || entry.isSymbolicLink() || entry.size > 10_000_000) throw new Error('Metadata is not a supported regular file.');
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > 10_000_000 || stat.dev !== entry.dev || stat.ino !== entry.ino) throw new Error('Metadata changed while opening.');
    const content = await handle.readFile();
    if (content.length > 10_000_000) throw new Error('Metadata exceeds size limit.');
    return { content, mode: stat.mode & 0o777 };
  } finally { await handle.close(); }
}
/** Move the original aside, verify it, then install without replacing a concurrent file. */
export async function replaceMetadata(file: string, expected: string, content: Buffer, mode: number): Promise<string> {
  const holder = await fs.mkdtemp(path.join(path.dirname(file), '.update-skills-metadata-'));
  const previous = path.join(holder, 'previous'); const temp = path.join(holder, 'replacement'); let moved = false;
  try {
    await fs.writeFile(temp, content, { flag: 'wx', mode });
    await fs.rename(file, previous); moved = true;
    if (metadataDigest((await readMetadata(previous)).content) !== expected) throw new Error('Metadata changed concurrently.');
    await fs.link(temp, file); // Exclusive: never overwrite a new file created during the swap.
    return previous;
  } catch (error) {
    if (!moved) throw error;
    try { await fs.link(previous, file); } catch { /* A concurrent file remains untouched. */ }
    throw new MetadataReplaceError(previous);
  } finally {
    await fs.rm(temp, { force: true }).catch(() => {});
    if (!moved) await fs.rmdir(holder).catch(() => {});
  }
}
