import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { globalSkillsLockPath } from './interoperability.js';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { list, digestSkill, type ListOptions } from './index.js';
import { acquireWriteLocks } from './locks.js';
import { metadataDigest, readMetadata, replaceMetadata } from './metadata.js';
import { appendOperation, defaultStateDir, readOperations, readSnapshotBaseline, restoreBaseline } from './state.js';

export interface RecoveryResult { operationId: string; skillId: string; status: 'recovered' | 'already_restored'; digest: string }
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
    const source = config.sources?.find(value => value.uri === installation.source.uri && value.relativePath === installation.source.relativePath && value.ref === installation.source.ref && (path.resolve(options.cwd ?? process.cwd(), value.path) === installation.canonicalPath || installation.aliases.includes(path.resolve(options.cwd ?? process.cwd(), value.path))));
    if (!source) throw new Error('Provenance configuration changed; recovery requires manual review.');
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
    const currentBackup = `${expectedBackup}.recovery-${randomUUID()}`;
    await fs.cp(installation.canonicalPath, currentBackup, { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true, verbatimSymlinks: true });
    if (await digestSkill(currentBackup) !== current || await digestSkill(installation.canonicalPath) !== current) throw new Error('Installation changed during recovery backup.');
    let metadataRestored = 0;
    try {
      await fs.rm(installation.canonicalPath, { recursive: true, force: true });
      await fs.cp(expectedBackup, installation.canonicalPath, { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true, verbatimSymlinks: true });
      if (await digestSkill(installation.canonicalPath) !== start.beforeDigest) throw new Error('Restored digest does not match backup.');
      for (const [index, entry] of metadata.entries()) {
        const saved = await readMetadata(entry.backupPath);
        if (metadataDigest(saved.content) !== entry.beforeDigest) throw new Error('Metadata backup changed during recovery.');
        if (metadataCurrent[index]!.digest !== entry.beforeDigest) await replaceMetadata(entry.path, metadataCurrent[index]!.digest, saved.content, entry.mode);
        metadataRestored++;
      }
      await restoreBaseline(root, skillId, `${expectedBackup}.baselines.json`, installation.canonicalPath);
    } catch {
      let rollbackFailed = false;
      for (let index = metadataRestored - 1; index >= 0; index--) {
        const entry = metadata[index]!; const original = metadataCurrent[index]!;
        if (original.digest === entry.beforeDigest) continue;
        try { await replaceMetadata(entry.path, entry.beforeDigest, original.content, entry.mode); }
        catch { rollbackFailed = true; }
      }
      try {
        await fs.rm(installation.canonicalPath, { recursive: true, force: true });
        await fs.cp(currentBackup, installation.canonicalPath, { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true, verbatimSymlinks: true });
        if (await digestSkill(installation.canonicalPath) !== current) throw new Error('Recovery rollback mismatch');
      } catch { rollbackFailed = true; }
      if (rollbackFailed) throw new Error(`Recovery and recovery rollback failed; retained backup: ${currentBackup}`);
      throw new Error('Recovery failed; the original current content was restored.');
    }
    try { await appendOperation(root, { ...start, timestamp: new Date().toISOString(), phase: 'recovered' }); }
    catch { throw new Error('Content was recovered, but recording the recovery outcome failed.'); }
    return { operationId, skillId, status: current === start.beforeDigest && metadataCurrent.every((value, index) => value.digest === metadata[index]!.beforeDigest) ? 'already_restored' : 'recovered', digest: start.beforeDigest };
  } finally { await release(); }
}
