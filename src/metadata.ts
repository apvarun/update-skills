import { promises as fs } from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';

export const metadataDigest = (content: Buffer) => `sha256:${createHash('sha256').update(content).digest('hex')}`;
/** Read regular metadata without following a final symlink; refuse large files. */
export async function readMetadata(file: string): Promise<{ content: Buffer; mode: number }> {
  const stat = await fs.lstat(file);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 10_000_000) throw new Error('Metadata is not a supported regular file.');
  const content = await fs.readFile(file);
  if (content.length > 10_000_000) throw new Error('Metadata exceeds size limit.');
  return { content, mode: stat.mode & 0o777 };
}
/** Replace metadata with a same-directory atomic rename after checking its current digest. */
export async function replaceMetadata(file: string, expected: string, content: Buffer, mode: number): Promise<void> {
  const temp = path.join(path.dirname(file), `.update-skills-${randomUUID()}.tmp`);
  try {
    await fs.writeFile(temp, content, { flag: 'wx', mode });
    if (metadataDigest((await readMetadata(file)).content) !== expected) throw new Error('Metadata changed concurrently.');
    await fs.rename(temp, file);
  } finally { await fs.rm(temp, { force: true }).catch(() => {}); }
}
