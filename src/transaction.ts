import { promises as fs } from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { list, digestSkill, type ListOptions, type SkillInstallation } from './index.js';
import { acquireWriteLocks } from './locks.js';
import { metadataDigest, readMetadata, replaceMetadata, MetadataReplaceError } from './metadata.js';
import { appendOperation, defaultStateDir, recordBaseline, type OperationEvent } from './state.js';
import { plan, UpdatePlanSchema, type UpdatePlan, type UpdatePlanItem } from './plan.js';

export interface UpdateResult {
  skillId: string;
  status: 'updated' | 'skipped' | 'blocked' | 'failed' | 'rolled_back';
  beforeDigest: string;
  afterDigest?: string;
  retainedPath?: string;
  retainedMetadataPaths?: string[];
  /** Set when a termination signal stopped the session before this update started. */
  interrupted?: boolean;
  error?: string;
}
/** Implementations are trusted code and must limit writes to the given installation. */
export interface PreparedUpdate { metadata: { path: string; beforeDigest: string; after: Buffer }[]; readonly retainedPath?: string; apply(): Promise<void> }
export interface UpdateBackend {
  id: string;
  supports(item: UpdatePlanItem, skill: SkillInstallation): Promise<{ supported: boolean; reason?: string; metadataPaths?: string[] }>;
  prepare?(item: UpdatePlanItem, skill: SkillInstallation): Promise<PreparedUpdate>;
  apply(item: UpdatePlanItem, skill: SkillInstallation): Promise<void>;
}
export interface ApplyOptions extends ListOptions { stateDir?: string }

/**
 * Re-evaluate a plan under a write-session lock, back up each installation and
 * verify the reviewed digest. Backups are retained for manual recovery.
 */
export async function applyPlanWithBackend(input: UpdatePlan, backend: UpdateBackend, options: ApplyOptions = {}): Promise<UpdateResult[]> {
  const approved = UpdatePlanSchema.parse(input);
  if (new Set(approved.items.map(item => item.skillId)).size !== approved.items.length) throw new Error('Duplicate plan items');
  const results: UpdateResult[] = [];
  const eligible = approved.items.filter(item => item.decision === 'selected');
  for (const item of approved.items) if (item.decision !== 'selected') results.push({ skillId: item.skillId, status: item.decision === 'blocked' ? 'blocked' : 'skipped', beforeDigest: item.installedDigest, error: item.reasons.join(' ') || undefined });
  if (!eligible.length) return results;
  const stateDir = options.stateDir ?? defaultStateDir(options.home);
  const discovery = { ...options, stateDir };
  const inventory = await list(discovery);
  const available: { item: UpdatePlanItem; skill: SkillInstallation; metadataPaths: string[] }[] = [];
  for (const item of eligible) {
    const skill = inventory.find(value => value.id === item.skillId);
    if (!skill) { results.push({ skillId: item.skillId, status: 'blocked', beforeDigest: item.installedDigest, error: 'Installation no longer exists.' }); continue; }
    const support = await backend.supports(item, skill);
    if (!support.supported) { results.push({ skillId: item.skillId, status: 'blocked', beforeDigest: item.installedDigest, error: support.reason ?? 'Backend does not support this installation.' }); continue; }
    const metadataPaths = (support.metadataPaths ?? []).map(file => path.resolve(file)).sort();
    if (new Set(metadataPaths).size !== metadataPaths.length) throw new Error('Duplicate metadata paths.');
    available.push({ item, skill, metadataPaths });
  }
  if (!available.length) return results;
  const root = path.resolve(stateDir);
  const release = await acquireWriteLocks(root, available.flatMap(({ skill, metadataPaths }) => [skill.canonicalPath, ...metadataPaths]));
  try {
    // Re-run policy and resolve the branch inside the lock; a supplied plan cannot
    // turn an untracked, modified, or newly blocked installation into an update.
    const fresh = await plan(available.map(({ item }) => item.skillId), discovery);
    for (const { item, skill, metadataPaths } of available) {
      if (release.interrupted()) { results.push({ skillId: item.skillId, status: 'skipped', beforeDigest: item.installedDigest, interrupted: true, error: 'Interrupted before this update started.' }); continue; }
      const checked = fresh.items.find(value => value.skillId === item.skillId);
      if (!checked || checked.decision !== 'selected' || fresh.policyHash !== approved.policyHash || checked.installedDigest !== item.installedDigest || checked.candidateDigest !== item.candidateDigest || checked.source.commit !== item.source.commit || JSON.stringify(checked.source) !== JSON.stringify(item.source)) {
        results.push({ skillId: item.skillId, status: 'blocked', beforeDigest: item.installedDigest, error: 'Installation, policy, or reviewed candidate changed; create a new plan.' }); continue;
      }
      const support = await backend.supports(item, skill);
      if (!support.supported || JSON.stringify((support.metadataPaths ?? []).map(file => path.resolve(file)).sort()) !== JSON.stringify(metadataPaths)) {
        results.push({ skillId: item.skillId, status: 'blocked', beforeDigest: item.installedDigest, error: 'Backend support or metadata scope changed; create a new plan.' }); continue;
      }
      const beforeDigest = await digestSkill(skill.canonicalPath);
      if (beforeDigest !== item.installedDigest) { results.push({ skillId: item.skillId, status: 'blocked', beforeDigest, error: 'Installation changed before backup.' }); continue; }
      const backup = path.join(root, 'backups', approved.planId, item.skillId.replace(/[^a-zA-Z0-9_-]/g, '_'));
      let backedUp = false;
      let started = false;
      let metadataWritten = 0;
      let metadata: NonNullable<OperationEvent['metadata']> = [];
      let prepared: PreparedUpdate | undefined;
      let displacedPath: string | undefined;
      const retainedMetadataPaths: string[] = [];
      const replace = async (...args: Parameters<typeof replaceMetadata>) => { try { retainedMetadataPaths.push(await replaceMetadata(...args)); } catch (error) { if (error instanceof MetadataReplaceError) retainedMetadataPaths.push(error.retainedPath); throw error; } };
      let result: UpdateResult;
      const event = (phase: OperationEvent['phase']): OperationEvent => ({ schemaVersion: 1, operationId: approved.planId, skillId: item.skillId, timestamp: new Date().toISOString(), phase, canonicalPath: skill.canonicalPath, backupPath: backup, beforeDigest, candidateDigest: item.candidateDigest, ...(metadata.length ? { metadata } : {}), ...(prepared?.retainedPath ? { retainedPath: prepared.retainedPath } : {}), ...(displacedPath ? { displacedPath } : {}), ...(retainedMetadataPaths.length ? { retainedMetadataPaths } : {}) });
      try {
        prepared = backend.prepare ? await backend.prepare(item, skill) : undefined;
        const changes = prepared?.metadata ?? [];
        if (JSON.stringify(changes.map(change => path.resolve(change.path)).sort()) !== JSON.stringify(metadataPaths)) throw new Error('Prepared metadata scope changed.');
        metadata = [];
        for (const [index, change] of changes.entries()) {
          if (change.after.length > 10_000_000) throw new Error('Prepared metadata exceeds size limit.');
          const file = path.resolve(change.path); const current = await readMetadata(file);
          if (metadataDigest(current.content) !== change.beforeDigest) throw new Error('Metadata changed before backup.');
          metadata.push({ path: file, backupPath: `${backup}.metadata-${index}`, beforeDigest: change.beforeDigest, afterDigest: metadataDigest(change.after), mode: current.mode });
        }
        await fs.mkdir(path.dirname(backup), { recursive: true, mode: 0o700 });
        // Preserve the state that informed this operation alongside the skill backup.
        try { await fs.copyFile(path.join(root, 'baselines.json'), `${backup}.baselines.json`, 1); }
        catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
        for (const entry of metadata) {
          const current = await readMetadata(entry.path);
          if (metadataDigest(current.content) !== entry.beforeDigest) throw new Error('Metadata changed during backup.');
          await fs.writeFile(entry.backupPath, current.content, { flag: 'wx', mode: 0o600 });
        }
        await fs.cp(skill.canonicalPath, backup, { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true, verbatimSymlinks: true });
        if (await digestSkill(backup) !== item.installedDigest || await digestSkill(skill.canonicalPath) !== item.installedDigest) throw new Error('Installation changed during backup.');
        await appendOperation(root, event('started'));
        started = true;
        backedUp = true;
        if (prepared) await prepared.apply(); else await backend.apply(item, skill);
        const afterDigest = await digestSkill(skill.canonicalPath);
        if (afterDigest !== item.candidateDigest) throw new Error('Installed content does not match the approved candidate.');
        for (const [index, entry] of metadata.entries()) {
          await replace(entry.path, entry.beforeDigest, prepared!.metadata[index]!.after, entry.mode);
          metadataWritten++;
          if (metadataDigest((await readMetadata(entry.path)).content) !== entry.afterDigest) throw new Error('Applied metadata does not match the reviewed update.');
        }
        if (!skill.baselineDigest) throw new Error('Missing verified baseline');
        const config = await (await import('./config.js')).loadConfig({ cwd: discovery.cwd, home: discovery.home });
        const provenance = await (await import('./config.js')).sourceForInstallation(config, discovery.cwd ?? process.cwd(), skill.canonicalPath);
        if (!provenance || provenance.uri !== skill.source.uri || provenance.ref !== skill.source.ref || provenance.relativePath !== skill.source.relativePath || provenance.baselineDigest !== skill.configuredBaselineDigest) throw new Error('Provenance configuration changed during update');
        await recordBaseline(root, skill.id, provenance.baselineDigest, afterDigest, skill.canonicalPath, skill.source);
        result = { skillId: item.skillId, status: 'updated', beforeDigest, afterDigest, ...(prepared?.retainedPath ? { retainedPath: prepared.retainedPath } : {}) };
      } catch {
        if (!backedUp) result = { skillId: item.skillId, status: 'failed', beforeDigest, error: 'Backup, operation log, or verification failed before application.' };
        else {
          let recoveryFailed = false;
          for (const entry of metadata.slice(0, metadataWritten).reverse()) {
            try {
              const saved = await readMetadata(entry.backupPath);
              if (metadataDigest(saved.content) !== entry.beforeDigest) throw new Error('Metadata backup differs.');
              await replace(entry.path, entry.afterDigest, saved.content, entry.mode);
            } catch { recoveryFailed = true; }
          }
          for (const entry of metadata.slice(metadataWritten)) {
            try { if (metadataDigest((await readMetadata(entry.path)).content) !== entry.beforeDigest) recoveryFailed = true; }
            catch { recoveryFailed = true; }
          }
          // Keep the displaced directory: it may contain edits made while the backend ran.
          const displaced = path.join(path.dirname(skill.canonicalPath), `.update-skills-recovery-${randomUUID()}`);
          try {
            await fs.mkdir(displaced, { mode: 0o700 });
            const target = path.join(displaced, 'installation');
            try { await fs.rename(skill.canonicalPath, target); displacedPath = target; }
            catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT' || !prepared?.retainedPath) throw error; await fs.rmdir(displaced); }
            await fs.cp(backup, skill.canonicalPath, { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true, verbatimSymlinks: true });
            if (await digestSkill(skill.canonicalPath) !== beforeDigest) throw new Error('Restored digest differs');
          } catch { recoveryFailed = true; }
          const retained = `${displacedPath ? ` Displaced content retained at ${displacedPath}.` : ''}${prepared?.retainedPath ? ` Original content retained at ${prepared.retainedPath}.` : ''}`;
          result = recoveryFailed
            ? { skillId: item.skillId, status: 'failed', beforeDigest, error: `Application failed and recovery was incomplete; backup retained at ${backup}.${retained}` }
            : { skillId: item.skillId, status: 'rolled_back', beforeDigest, error: `Application or verification failed; backup restored.${retained}` };
        }
      }
      if (started) {
        try { await appendOperation(root, event(result.status === 'updated' ? 'updated' : result.status === 'rolled_back' ? 'rolled_back' : 'failed')); }
        catch { result = { ...result, status: 'failed', error: result.status === 'updated' ? 'Content was updated, but recording the outcome failed. Inspect the retained backup and operation log.' : `${result.error ?? 'Update failed.'} Recording the outcome also failed.` }; }
      }
      if (retainedMetadataPaths.length) result = { ...result, retainedMetadataPaths };
      results.push(result);
    }
    return results;
  } finally { await release(); }
}
