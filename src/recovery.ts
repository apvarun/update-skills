import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
import { globalSkillsLockPath } from './interoperability.js';
import { z } from 'zod';
import { list, digestSkill, type ListOptions } from './index.js';
import { acquireWriteLocks } from './locks.js';
import { metadataDigest, readMetadata, replaceMetadata, MetadataReplaceError } from './metadata.js';
import { appendOperation, defaultStateDir, readOperations, readSnapshotBaseline, restoreBaseline } from './state.js';

export interface RecoveryResult { operationId: string; skillId: string; status: 'recovered' | 'already_restored'; digest: string; retainedPath?: string; retainedMetadataPaths: string[] }
export interface RecoveryOptions extends ListOptions { replaceIncomplete?: boolean }
const missing = (error: unknown) => (error as NodeJS.ErrnoException).code === 'ENOENT';

/** An interrupted update can leave nothing discoverable, so fall back to the configured record. */
async function findInstallation(skillId: string, canonicalPath: string, options: ListOptions) {
  const found = (await list(options)).find(skill => skill.id === skillId && skill.canonicalPath === canonicalPath);
  if (found) return found;
  const { loadConfig, sourceForInstallation } = await import('./config.js');
  const source = await sourceForInstallation(await loadConfig({ cwd: options.cwd, home: options.home }), options.cwd ?? process.cwd(), canonicalPath);
  if (!source) return undefined;
  const scope = (['project', 'global'] as const).find(value => `skill:${createHash('sha256').update(`${value}\0${canonicalPath}\0${source.uri}\0${source.relativePath}`).digest('hex').slice(0, 24)}` === skillId);
  return scope ? { canonicalPath, scope, source } : undefined;
}
/** Restore a verified retained backup only when the current content is unchanged. */
export async function recover(operationId: string, skillId: string, recoveryOptions: RecoveryOptions = {}): Promise<RecoveryResult> {
  const { replaceIncomplete, ...options } = recoveryOptions;
  z.uuid().parse(operationId); z.string().regex(/^skill:[a-f0-9]{24}$/).parse(skillId);
  const root = path.resolve(options.stateDir ?? defaultStateDir(options.home));
  const records = await readOperations(root); const start = records.find(record => record.operationId === operationId && record.skillId === skillId && record.phase === 'started');
  if (!start) throw new Error('Recovery record not found.');
  const expectedBackup = path.join(root, 'backups', operationId, skillId.replace(/[^a-zA-Z0-9_-]/g, '_'));
  if (start.backupPath !== expectedBackup || !path.isAbsolute(start.canonicalPath)) throw new Error('Recovery record contains an invalid path.');
  const installation = await findInstallation(skillId, start.canonicalPath, options);
  if (!installation) throw new Error('Recovery requires the original installation to be discoverable.');
  const metadata = start.metadata ?? [];
  const permittedLock = installation.scope === 'global' ? globalSkillsLockPath(path.resolve(options.home ?? os.homedir())) : path.resolve(options.cwd ?? process.cwd(), 'skills-lock.json');
  if (metadata.length > 1 || metadata.some((entry, index) => entry.path !== permittedLock || entry.backupPath !== `${expectedBackup}.metadata-${index}`)) throw new Error('Recovery record contains unsupported metadata paths.');
  const release = await acquireWriteLocks(root, [installation.canonicalPath, ...metadata.map(entry => entry.path)]);
  try {
    const events = await readOperations(root);
    const latestStart = events.filter(event => event.skillId === skillId && event.phase === 'started').at(-1);
    if (!latestStart || latestStart.operationId !== operationId) throw new Error('A later update exists; this backup cannot be restored automatically.');
    // Without a final outcome the update may have stopped midway, so partial content is expected.
    const incomplete = !events.some(event => event.operationId === operationId && event.skillId === skillId && ['updated', 'rolled_back', 'recovered'].includes(event.phase));
    const present = await fs.lstat(installation.canonicalPath).then(() => true, error => { if (missing(error)) return false; throw error; });
    const current = present ? await digestSkill(installation.canonicalPath) : null;
    if (current !== null && current !== start.beforeDigest && current !== start.candidateDigest && !(incomplete && replaceIncomplete)) {
      throw new Error(incomplete
        ? 'Installation is incomplete or changed after an interrupted update. Inspect it, then use --replace-incomplete to move it aside and restore the backup.'
        : 'Installation has changed since the update; recovery would overwrite local edits.');
    }
    const backupInfo = await fs.lstat(expectedBackup);
    if (!backupInfo.isDirectory() || backupInfo.isSymbolicLink() || await digestSkill(expectedBackup) !== start.beforeDigest) throw new Error('Backup does not match the recorded digest.');
    const { loadConfig } = await import('./config.js');
    const config = await loadConfig({ cwd: options.cwd, home: options.home });
    const source = await (await import('./config.js')).sourceForInstallation(config, options.cwd ?? process.cwd(), installation.canonicalPath);
    if (!source || source.uri !== installation.source.uri || source.ref !== installation.source.ref || source.relativePath !== installation.source.relativePath) throw new Error('Provenance configuration changed; recovery requires manual review.');
    const previous = await readSnapshotBaseline(`${expectedBackup}.baselines.json`, skillId);
    if ((previous && previous.configuredDigest !== source.baselineDigest) || (previous?.installedDigest ?? source.baselineDigest) !== start.beforeDigest) throw new Error('Backup baseline does not match current provenance configuration.');
    const metadataCurrent: { content: Buffer | null; digest: string | null }[] = [];
    for (const entry of metadata) {
      const backup = await readMetadata(entry.backupPath);
      if (metadataDigest(backup.content) !== entry.beforeDigest) throw new Error('Metadata backup does not match the recorded digest.');
      const value = await readMetadata(entry.path).then(result => result.content, error => { if (incomplete && missing(error)) return null; throw error; });
      const digest = value && metadataDigest(value);
      if (digest !== null && digest !== entry.beforeDigest && digest !== entry.afterDigest) throw new Error('Metadata has changed since the update; recovery would overwrite local edits.');
      metadataCurrent.push({ content: value, digest });
    }
    const retainedMetadataPaths: string[] = [];
    const replace = async (...args: Parameters<typeof replaceMetadata>) => { try { retainedMetadataPaths.push(await replaceMetadata(...args)); } catch (error) { if (error instanceof MetadataReplaceError) retainedMetadataPaths.push(error.retainedPath); throw error; } };
    const holder = await fs.mkdtemp(path.join(path.dirname(installation.canonicalPath), '.update-skills-recovery-'));
    const currentBackup = path.join(holder, 'installation'); let moved = false; let created = false; let retainedDigest: string | undefined; let metadataRestored = 0;
    const copyToNewPath = async (source: string) => {
      await fs.mkdir(installation.canonicalPath, { mode: (await fs.stat(source)).mode & 0o777 });
      created = true;
      for (const entry of await fs.readdir(source)) await fs.cp(path.join(source, entry), path.join(installation.canonicalPath, entry), { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true, verbatimSymlinks: true });
    };
    try {
      if (present) {
        await fs.rename(installation.canonicalPath, currentBackup); moved = true;
        retainedDigest = await digestSkill(currentBackup);
        if (retainedDigest !== current) throw new Error('Installation changed during recovery.');
      }
      await copyToNewPath(expectedBackup);
      if (await digestSkill(installation.canonicalPath) !== start.beforeDigest) throw new Error('Restored digest does not match backup.');
      for (const [index, entry] of metadata.entries()) {
        const saved = await readMetadata(entry.backupPath);
        if (metadataDigest(saved.content) !== entry.beforeDigest) throw new Error('Metadata backup changed during recovery.');
        const digest = metadataCurrent[index]!.digest;
        if (digest === null) await fs.writeFile(entry.path, saved.content, { flag: 'wx', mode: entry.mode });
        else if (digest !== entry.beforeDigest) await replace(entry.path, digest, saved.content, entry.mode);
        metadataRestored++;
      }
      await restoreBaseline(root, skillId, `${expectedBackup}.baselines.json`, installation.canonicalPath);
    } catch {
      let rollbackFailed = false; let failedPath: string | undefined;
      for (let index = metadataRestored - 1; index >= 0; index--) {
        const entry = metadata[index]!; const original = metadataCurrent[index]!;
        // A lockfile that was missing keeps its restored, verified content.
        if (original.content === null || original.digest === entry.beforeDigest) continue;
        try { await replace(entry.path, entry.beforeDigest, original.content, entry.mode); }
        catch { rollbackFailed = true; }
      }
      if (moved || created) {
        try {
          try { const destination = path.join(holder, 'failed-installation'); await fs.rename(installation.canonicalPath, destination); failedPath = destination; }
          catch (error) { if (!missing(error)) throw error; }
          if (moved) {
            await copyToNewPath(currentBackup);
            if (retainedDigest && await digestSkill(installation.canonicalPath) !== retainedDigest) throw new Error('Recovery rollback mismatch');
          }
        } catch { rollbackFailed = true; }
      }
      if (!moved) await fs.rmdir(holder).catch(() => {});
      if (rollbackFailed) throw new Error(`Recovery and recovery rollback failed; retained content: ${holder}. Retained metadata: ${retainedMetadataPaths.join(', ') || 'none'}.`);
      const outcome = moved ? `current content was restored and retained at ${currentBackup}.` : 'no previous installation was moved.';
      throw new Error(`Recovery failed; ${outcome}${failedPath ? ` Interrupted recovery content retained at ${failedPath}.` : ''}${retainedMetadataPaths.length ? ` Retained metadata: ${retainedMetadataPaths.join(', ')}.` : ''}`);
    }
    if (!moved) await fs.rmdir(holder).catch(() => {});
    const retainedPath = moved ? currentBackup : undefined;
    try { await appendOperation(root, { ...start, timestamp: new Date().toISOString(), phase: 'recovered', retainedPath, retainedMetadataPaths }); }
    catch { throw new Error('Content was recovered, but recording the recovery outcome failed.'); }
    return { operationId, skillId, status: current === start.beforeDigest && metadataCurrent.every((value, index) => value.digest === metadata[index]!.beforeDigest) ? 'already_restored' : 'recovered', digest: start.beforeDigest, ...(retainedPath ? { retainedPath } : {}), retainedMetadataPaths };
  } finally { await release(); }
}
