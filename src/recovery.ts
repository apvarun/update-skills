import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { globalSkillsLockPath } from './interoperability.js';
import { z } from 'zod';
import { list, digestSkill, type ListOptions } from './index.js';
import { acquireWriteLocks } from './locks.js';
import { metadataDigest, readMetadata, replaceMetadata, MetadataReplaceError } from './metadata.js';
import { appendOperation, defaultStateDir, readOperations, readSnapshotBaseline, restoreBaseline } from './state.js';

export interface RecoveryResult { operationId: string; skillId: string; status: 'recovered' | 'already_restored'; digest: string; retainedPath: string; retainedMetadataPaths: string[] }
/** Restore a verified retained backup only when the current content is unchanged. */
export async function recover(operationId: string, skillId: string, options: ListOptions = {}): Promise<RecoveryResult> {
  z.uuid().parse(operationId); z.string().regex(/^skill:[a-f0-9]{24}$/).parse(skillId);
  const root = path.resolve(options.stateDir ?? defaultStateDir(options.home));
  const records = await readOperations(root); const start = records.find(record => record.operationId === operationId && record.skillId === skillId && record.phase === 'started');
  if (!start) throw new Error('Recovery record not found.');
  const expectedBackup = path.join(root, 'backups', operationId, skillId.replace(/[^a-zA-Z0-9_-]/g, '_'));
  if (start.backupPath !== expectedBackup || !path.isAbsolute(start.canonicalPath)) throw new Error('Recovery record contains an invalid path.');
  const installation = (await list(options)).find(skill => skill.id === skillId && skill.canonicalPath === start.canonicalPath);
  if (!installation) throw new Error('Recovery requires the original installation to be discoverable.');
  const metadata = start.metadata ?? [];
  const permittedLock = installation.scope === 'global' ? globalSkillsLockPath(path.resolve(options.home ?? os.homedir())) : path.resolve(options.cwd ?? process.cwd(), 'skills-lock.json');
  if (metadata.length > 1 || metadata.some((entry, index) => entry.path !== permittedLock || entry.backupPath !== `${expectedBackup}.metadata-${index}`)) throw new Error('Recovery record contains unsupported metadata paths.');
  const release = await acquireWriteLocks(root, [installation.canonicalPath, ...metadata.map(entry => entry.path)]);
  try {
    const events = await readOperations(root);
    const latestStart = events.filter(event => event.skillId === skillId && event.phase === 'started').at(-1);
    if (!latestStart || latestStart.operationId !== operationId) throw new Error('A later update exists; this backup cannot be restored automatically.');
    const current = await digestSkill(installation.canonicalPath);
    if (current !== start.beforeDigest && current !== start.candidateDigest) throw new Error('Installation has changed since the update; recovery would overwrite local edits.');
    const backupInfo = await fs.lstat(expectedBackup);
    if (!backupInfo.isDirectory() || backupInfo.isSymbolicLink() || await digestSkill(expectedBackup) !== start.beforeDigest) throw new Error('Backup does not match the recorded digest.');
    const { loadConfig } = await import('./config.js');
    const config = await loadConfig({ cwd: options.cwd, home: options.home });
    const source = await (await import('./config.js')).sourceForInstallation(config, options.cwd ?? process.cwd(), installation.canonicalPath);
    if (!source || source.uri !== installation.source.uri || source.ref !== installation.source.ref || source.relativePath !== installation.source.relativePath) throw new Error('Provenance configuration changed; recovery requires manual review.');
    const previous = await readSnapshotBaseline(`${expectedBackup}.baselines.json`, skillId);
    if ((previous && previous.configuredDigest !== source.baselineDigest) || (previous?.installedDigest ?? source.baselineDigest) !== start.beforeDigest) throw new Error('Backup baseline does not match current provenance configuration.');
    const metadataCurrent: { content: Buffer; digest: string }[] = [];
    for (const entry of metadata) {
      const backup = await readMetadata(entry.backupPath);
      if (metadataDigest(backup.content) !== entry.beforeDigest) throw new Error('Metadata backup does not match the recorded digest.');
      const value = (await readMetadata(entry.path)).content; const digest = metadataDigest(value);
      if (digest !== entry.beforeDigest && digest !== entry.afterDigest) throw new Error('Metadata has changed since the update; recovery would overwrite local edits.');
      metadataCurrent.push({ content: value, digest });
    }
    const retainedMetadataPaths: string[] = [];
    const replace = async (...args: Parameters<typeof replaceMetadata>) => { try { retainedMetadataPaths.push(await replaceMetadata(...args)); } catch (error) { if (error instanceof MetadataReplaceError) retainedMetadataPaths.push(error.retainedPath); throw error; } };
    const holder = await fs.mkdtemp(path.join(path.dirname(installation.canonicalPath), '.update-skills-recovery-'));
    const currentBackup = path.join(holder, 'installation'); let moved = false; let retainedDigest: string | undefined; let metadataRestored = 0;
    const copyToNewPath = async (source: string) => {
      await fs.mkdir(installation.canonicalPath, { mode: (await fs.stat(source)).mode & 0o777 });
      for (const entry of await fs.readdir(source)) await fs.cp(path.join(source, entry), path.join(installation.canonicalPath, entry), { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true, verbatimSymlinks: true });
    };
    try {
      await fs.rename(installation.canonicalPath, currentBackup); moved = true;
      retainedDigest = await digestSkill(currentBackup);
      if (retainedDigest !== current) throw new Error('Installation changed during recovery.');
      await copyToNewPath(expectedBackup);
      if (await digestSkill(installation.canonicalPath) !== start.beforeDigest) throw new Error('Restored digest does not match backup.');
      for (const [index, entry] of metadata.entries()) {
        const saved = await readMetadata(entry.backupPath);
        if (metadataDigest(saved.content) !== entry.beforeDigest) throw new Error('Metadata backup changed during recovery.');
        if (metadataCurrent[index]!.digest !== entry.beforeDigest) await replace(entry.path, metadataCurrent[index]!.digest, saved.content, entry.mode);
        metadataRestored++;
      }
      await restoreBaseline(root, skillId, `${expectedBackup}.baselines.json`, installation.canonicalPath);
    } catch {
      let rollbackFailed = false; let failedPath: string | undefined;
      for (let index = metadataRestored - 1; index >= 0; index--) {
        const entry = metadata[index]!; const original = metadataCurrent[index]!;
        if (original.digest === entry.beforeDigest) continue;
        try { await replace(entry.path, entry.beforeDigest, original.content, entry.mode); }
        catch { rollbackFailed = true; }
      }
      if (moved) {
        try {
          try { const destination = path.join(holder, 'failed-installation'); await fs.rename(installation.canonicalPath, destination); failedPath = destination; }
          catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
          await copyToNewPath(currentBackup);
          if (retainedDigest && await digestSkill(installation.canonicalPath) !== retainedDigest) throw new Error('Recovery rollback mismatch');
        } catch { rollbackFailed = true; }
      } else await fs.rmdir(holder).catch(() => {});
      if (rollbackFailed) throw new Error(`Recovery and recovery rollback failed; retained content: ${holder}. Retained metadata: ${retainedMetadataPaths.join(', ') || 'none'}.`);
      throw new Error(moved ? `Recovery failed; current content was restored and retained at ${currentBackup}.${failedPath ? ` Interrupted recovery content retained at ${failedPath}.` : ''}${retainedMetadataPaths.length ? ` Retained metadata: ${retainedMetadataPaths.join(', ')}.` : ''}` : 'Recovery failed before the installation was moved.');
    }
    try { await appendOperation(root, { ...start, timestamp: new Date().toISOString(), phase: 'recovered', retainedPath: currentBackup, retainedMetadataPaths }); }
    catch { throw new Error('Content was recovered, but recording the recovery outcome failed.'); }
    return { operationId, skillId, status: current === start.beforeDigest && metadataCurrent.every((value, index) => value.digest === metadata[index]!.beforeDigest) ? 'already_restored' : 'recovered', digest: start.beforeDigest, retainedPath: currentBackup, retainedMetadataPaths };
  } finally { await release(); }
}
