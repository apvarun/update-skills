import { promises as fs } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';
import type { SourceRef } from './index.js';

const IndexSchema = z.object({ schemaVersion: z.literal(1), key: z.string().regex(/^[a-f0-9]{64}$/), commit: z.string().regex(/^[a-f0-9]{40,64}$/), candidateDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/), resolvedAt: z.iso.datetime() }).strict();
type CacheIndex = z.infer<typeof IndexSchema>;
const sha = (value: string) => createHash('sha256').update(value).digest('hex');
export function defaultCacheDir(home = os.homedir()): string {
  return process.env.XDG_CACHE_HOME ? path.join(process.env.XDG_CACHE_HOME, 'update-skills') : process.platform === 'win32' && process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'update-skills', 'cache') : path.join(home, '.cache', 'update-skills');
}
function key(source: SourceRef, ref = source.ref): string { return sha(JSON.stringify([source.uri, ref, source.relativePath])); }
function repository(root: string, source: SourceRef, commit: string): string { return path.join(root, 'sources', `repo-${sha(source.uri ?? '')}-${commit}`); }
/** Reject symlinks, alternate object stores, unusual Git configuration and oversized caches. */
async function validateRepository(repo: string): Promise<void> {
  let size = 0; let count = 0;
  async function walk(dir: string, relative: string, depth: number): Promise<void> {
    if (depth > 64) throw new Error('Cached repository exceeds depth limit.');
    for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
      const name = relative ? `${relative}/${entry.name}` : entry.name;
      if (++count > 15000) throw new Error('Cached repository exceeds file limit.');
      if (entry.isSymbolicLink()) throw new Error('Cached repository contains a symlink.');
      if (entry.isDirectory()) await walk(path.join(dir, entry.name), name, depth + 1);
      else if (entry.isFile()) {
        if (name === 'objects/info/alternates' || name === 'objects/info/http-alternates') throw new Error('Cached repository uses an external object store.');
        size += (await fs.stat(path.join(dir, entry.name))).size;
        if (size > 100_000_000) throw new Error('Cached repository exceeds size limit.');
      } else throw new Error('Cached repository contains an unsupported file.');
    }
  }
  await walk(repo, '', 0);
  const file = path.join(repo, 'config'); const stat = await fs.lstat(file);
  if (!stat.isFile() || stat.size > 8192) throw new Error('Invalid cached Git configuration.');
  const allowedCore = new Set(['repositoryformatversion', 'filemode', 'bare', 'ignorecase', 'precomposeunicode', 'symlinks', 'logallrefupdates']);
  let section = ''; let bare = false; const seen = new Set<string>();
  for (const raw of (await fs.readFile(file, 'utf8')).split(/\r?\n/)) {
    const line = raw.trim(); if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const header = /^\[([A-Za-z]+)\]$/.exec(line);
    if (header) { section = header[1]!.toLowerCase(); if (!['core', 'extensions'].includes(section)) throw new Error('Unsafe cached Git configuration.'); continue; }
    const item = /^([A-Za-z][A-Za-z0-9]*)\s*=\s*([A-Za-z0-9-]+)$/.exec(line);
    if (!item) throw new Error('Unsafe cached Git configuration.');
    const name = item[1]!.toLowerCase(); const value = item[2]!.toLowerCase(); const entry = `${section}.${name}`;
    if (seen.has(entry)) throw new Error('Duplicate cached Git configuration.');
    seen.add(entry);
    if (section === 'core' && allowedCore.has(name)) {
      if (name === 'bare') { if (value !== 'true') throw new Error('Cached repository is not bare.'); bare = true; }
      else if (name === 'repositoryformatversion') { if (!['0', '1'].includes(value)) throw new Error('Unsupported Git format.'); }
      else if (!['true', 'false'].includes(value)) throw new Error('Unsafe cached Git configuration.');
    }
    else if (!(section === 'extensions' && name === 'objectformat' && ['sha1', 'sha256'].includes(value))) throw new Error('Unsafe cached Git configuration.');
  }
  if (!bare) throw new Error('Cached repository is not bare.');
}
/** Cache a fetched bare Git repository and index both its ref and immutable commit. */
export async function writeCandidateCache(root: string, source: SourceRef, repo: string, commit: string, candidateDigest: string, resolvedAt: string): Promise<void> {
  if (!source.uri || !source.ref || !source.relativePath) return;
  const dir = path.join(root, 'sources'); await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const destination = repository(root, source, commit); const stage = path.join(dir, `.repo-${randomUUID()}`);
  try {
    try { await fs.access(destination); }
    catch {
      await fs.cp(repo, stage, { recursive: true, errorOnExist: true, force: false, verbatimSymlinks: true });
      try { await fs.rename(stage, destination); }
      catch (error) { if (!['EEXIST', 'ENOTEMPTY'].includes((error as NodeJS.ErrnoException).code ?? '')) throw error; }
    }
    for (const ref of new Set([source.ref, commit])) {
      const entry = IndexSchema.parse({ schemaVersion: 1, key: key(source, ref), commit, candidateDigest, resolvedAt });
      const target = path.join(dir, `index-${entry.key}.json`); const temp = path.join(dir, `.index-${randomUUID()}`);
      try { await fs.writeFile(temp, `${JSON.stringify(entry)}\n`, { mode: 0o600, flag: 'wx' }); await fs.rename(temp, target); }
      finally { await fs.rm(temp, { force: true }).catch(() => {}); }
    }
  } finally { await fs.rm(stage, { recursive: true, force: true }).catch(() => {}); }
}
export async function readCandidateCache(root: string, source: SourceRef): Promise<{ index: CacheIndex; repo: string }> {
  if (!source.uri || !source.ref || !source.relativePath) throw new Error('Cache identity is incomplete.');
  const indexFile = path.join(root, 'sources', `index-${key(source)}.json`);
  const stat = await fs.lstat(indexFile); if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 4096) throw new Error('Invalid cache index.');
  const index = IndexSchema.parse(JSON.parse(await fs.readFile(indexFile, 'utf8')));
  if (index.key !== key(source)) throw new Error('Cache identity mismatch.');
  const repo = repository(root, source, index.commit); const repoStat = await fs.lstat(repo);
  if (!repoStat.isDirectory() || repoStat.isSymbolicLink()) throw new Error('Invalid cached repository.');
  await validateRepository(repo);
  return { index, repo };
}
