import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { digestSkill, type ListOptions } from './index.js';
import { acquireWriteLocks } from './locks.js';
import { metadataDigest, readMetadata } from './metadata.js';
import { defaultStateDir, readOperations, unfinishedUpdates, type OperationEvent } from './state.js';

export interface RetainedItem { path: string; operationId: string; skillId: string; kind: 'installation' | 'metadata'; removable: boolean; removed: boolean; reason: string }
export interface CleanupOptions extends ListOptions { apply?: boolean }

const missing = (error: unknown) => (error as NodeJS.ErrnoException).code === 'ENOENT';
const excluded = new Set(['.git', '.hg', '.svn', 'node_modules', '.cache']);

/** Describe every entry, including the ones that skill digests leave out. */
async function snapshot(root: string): Promise<{ digest: string; hasExcluded: boolean }> {
  const entries: string[][] = []; let hasExcluded = false;
  async function walk(dir: string, prefix: string): Promise<void> {
    for (const name of (await fs.readdir(dir)).sort()) {
      const full = path.join(dir, name); const relative = `${prefix}${name}`; const stat = await fs.lstat(full);
      if (excluded.has(name)) hasExcluded = true;
      if (stat.isSymbolicLink()) entries.push([relative, 'link', await fs.readlink(full)]);
      else if (stat.isDirectory()) { entries.push([relative, 'directory']); await walk(full, `${relative}/`); }
      else if (stat.isFile()) entries.push([relative, (stat.mode & 0o111) ? 'executable' : 'file', createHash('sha256').update(await fs.readFile(full)).digest('hex')]);
      else throw new Error('Unsupported file type.');
    }
  }
  await walk(root, '');
  return { digest: createHash('sha256').update(JSON.stringify(entries)).digest('hex'), hasExcluded };
}

/** Removable only when nothing in the folder would be lost. */
async function inspect(target: string, kind: RetainedItem['kind'], events: OperationEvent[]): Promise<{ removable: boolean; reason: string }> {
  const keep = { removable: false, reason: 'Content differs from the recorded versions; inspect it and remove it yourself.' };
  try {
    if (kind === 'metadata') {
      const digest = metadataDigest((await readMetadata(target)).content);
      return events.some(event => event.metadata?.some(entry => entry.beforeDigest === digest || entry.afterDigest === digest)) ? { removable: true, reason: 'Unchanged lockfile copy.' } : keep;
    }
    if (!(await fs.lstat(target)).isDirectory()) return keep;
    const retained = await snapshot(target);
    for (const event of events) {
      if (!retained.hasExcluded && await digestSkill(target) === event.candidateDigest) return { removable: true, reason: 'Unchanged copy of the reviewed candidate.' };
      if (event.backupPath && retained.digest === await snapshot(event.backupPath).then(value => value.digest, () => '')) return { removable: true, reason: 'Identical to the retained backup.' };
    }
    return keep;
  } catch { return keep; }
}

/** List folders left beside installations and lockfiles; with `apply`, delete the unchanged ones. */
export async function cleanup(options: CleanupOptions = {}): Promise<{ items: RetainedItem[] }> {
  const root = path.resolve(options.stateDir ?? defaultStateDir(options.home));
  let events: OperationEvent[];
  try { events = await readOperations(root); }
  catch (error) { if (missing(error)) return { items: [] }; throw error; }
  const release = options.apply ? await acquireWriteLocks(root, []) : undefined;
  try {
    if (release) events = await readOperations(root);
    const unfinished = new Set((await unfinishedUpdates(root)).map(event => `${event.operationId}\0${event.skillId}`));
    const candidates = new Map<string, { kind: RetainedItem['kind']; event: OperationEvent }>();
    for (const event of events) {
      for (const target of [event.retainedPath, event.displacedPath]) if (target) candidates.set(target, { kind: 'installation', event });
      for (const target of event.retainedMetadataPaths ?? []) candidates.set(target, { kind: 'metadata', event });
    }
    const items: RetainedItem[] = [];
    for (const [target, { kind, event }] of [...candidates].sort(([a], [b]) => a < b ? -1 : 1)) {
      // Only ever touch the two names this tool creates inside its own holder folders.
      const holder = path.dirname(target);
      if (!path.isAbsolute(target) || path.basename(target) !== (kind === 'metadata' ? 'previous' : 'installation') || !path.basename(holder).startsWith('.update-skills-')) continue;
      try { await fs.lstat(target); } catch (error) { if (missing(error)) continue; throw error; }
      const related = events.filter(other => other.operationId === event.operationId && other.skillId === event.skillId);
      const state = unfinished.has(`${event.operationId}\0${event.skillId}`) ? { removable: false, reason: 'The update did not finish; recover it first.' } : await inspect(target, kind, related);
      let removed = false;
      if (release && state.removable) {
        if (release.interrupted()) break;
        await fs.rm(target, { recursive: true }); removed = true;
        await fs.rmdir(holder).catch(() => {});
      }
      items.push({ path: target, operationId: event.operationId, skillId: event.skillId, kind, removed, ...state });
    }
    return { items };
  } finally { await release?.(); }
}
