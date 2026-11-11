import { promises as fs } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { list, digestSkill, type ListOptions, type SkillInstallation } from './index.js';
import { appendOperation, defaultStateDir, recordBaseline, type OperationEvent } from './state.js';
import { plan, UpdatePlanSchema, type UpdatePlan, type UpdatePlanItem } from './plan.js';

export interface UpdateResult {
  skillId: string;
  status: 'updated' | 'skipped' | 'blocked' | 'failed' | 'rolled_back';
  beforeDigest: string;
  afterDigest?: string;
  error?: string;
}
/** Implementations are trusted code and must limit writes to the given installation. */
export interface UpdateBackend {
  id: string;
  supports(item: UpdatePlanItem, skill: SkillInstallation): Promise<{ supported: boolean; reason?: string }>;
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
  const available: { item: UpdatePlanItem; skill: SkillInstallation }[] = [];
  for (const item of eligible) {
    const skill = inventory.find(value => value.id === item.skillId);
    if (!skill) { results.push({ skillId: item.skillId, status: 'blocked', beforeDigest: item.installedDigest, error: 'Installation no longer exists.' }); continue; }
    const support = await backend.supports(item, skill);
    if (!support.supported) { results.push({ skillId: item.skillId, status: 'blocked', beforeDigest: item.installedDigest, error: support.reason ?? 'Backend does not support this installation.' }); continue; }
    available.push({ item, skill });
  }
  if (!available.length) return results;
  const root = path.resolve(stateDir);
  await fs.mkdir(root, { recursive: true, mode: 0o700 });
  const lock = path.join(root, 'write.lock');
  try { await fs.mkdir(lock, { mode: 0o700 }); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new Error('Another update session holds the write lock.'); throw error; }
  const installationLocks: string[] = [];
  try {
    // The per-installation lock is independent of the state directory, so two
    // clients with different state roots still serialize writes to one path.
    const paths = [...new Set(available.map(({ skill }) => skill.canonicalPath))].sort();
    for (const installation of paths) {
      const normalized = process.platform === 'win32' ? installation.toLowerCase() : installation;
      const token = createHash('sha256').update(normalized).digest('hex').slice(0, 24);
      const installLock = path.join(path.dirname(installation), `.update-skills-lock-${token}`);
      try { await fs.mkdir(installLock, { mode: 0o700 }); }
      catch (error) { if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new Error('Another update session holds the installation lock.'); throw error; }
      installationLocks.push(installLock);
    }
    // Re-run policy and resolve the branch inside the lock; a supplied plan cannot
    // turn an untracked, modified, or newly blocked installation into an update.
    const fresh = await plan(available.map(({ item }) => item.skillId), discovery);
    for (const { item, skill } of available) {
      const checked = fresh.items.find(value => value.skillId === item.skillId);
      if (!checked || checked.decision !== 'selected' || fresh.policyHash !== approved.policyHash || checked.installedDigest !== item.installedDigest || checked.candidateDigest !== item.candidateDigest || checked.source.commit !== item.source.commit || JSON.stringify(checked.source) !== JSON.stringify(item.source)) {
        results.push({ skillId: item.skillId, status: 'blocked', beforeDigest: item.installedDigest, error: 'Installation, policy, or reviewed candidate changed; create a new plan.' }); continue;
      }
      const beforeDigest = await digestSkill(skill.canonicalPath);
      if (beforeDigest !== item.installedDigest) { results.push({ skillId: item.skillId, status: 'blocked', beforeDigest, error: 'Installation changed before backup.' }); continue; }
      const backup = path.join(root, 'backups', approved.planId, item.skillId.replace(/[^a-zA-Z0-9_-]/g, '_'));
      let backedUp = false;
      let started = false;
      let result: UpdateResult;
      const event = (phase: OperationEvent['phase']): OperationEvent => ({ schemaVersion: 1, operationId: approved.planId, skillId: item.skillId, timestamp: new Date().toISOString(), phase, canonicalPath: skill.canonicalPath, backupPath: backup, beforeDigest, candidateDigest: item.candidateDigest });
      try {
        await fs.mkdir(path.dirname(backup), { recursive: true, mode: 0o700 });
        // Preserve the state that informed this operation alongside the skill backup.
        try { await fs.copyFile(path.join(root, 'baselines.json'), `${backup}.baselines.json`, 1); }
        catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
        await fs.cp(skill.canonicalPath, backup, { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true, verbatimSymlinks: true });
        if (await digestSkill(backup) !== item.installedDigest || await digestSkill(skill.canonicalPath) !== item.installedDigest) throw new Error('Installation changed during backup.');
        await appendOperation(root, event('started'));
        started = true;
        backedUp = true;
        await backend.apply(item, skill);
        const afterDigest = await digestSkill(skill.canonicalPath);
        if (afterDigest !== item.candidateDigest) throw new Error('Installed content does not match the approved candidate.');
        if (!skill.baselineDigest) throw new Error('Missing verified baseline');
        const config = await (await import('./config.js')).loadConfig({ cwd: discovery.cwd, home: discovery.home });
        const provenance = config.sources?.find(source => source.uri === skill.source.uri && source.relativePath === skill.source.relativePath && source.ref === skill.source.ref && (path.resolve(discovery.cwd ?? process.cwd(), source.path) === skill.canonicalPath || skill.aliases.includes(path.resolve(discovery.cwd ?? process.cwd(), source.path))));
        if (!provenance) throw new Error('Provenance configuration changed during update');
        await recordBaseline(root, skill.id, provenance.baselineDigest, afterDigest);
        result = { skillId: item.skillId, status: 'updated', beforeDigest, afterDigest };
      } catch {
        if (!backedUp) result = { skillId: item.skillId, status: 'failed', beforeDigest, error: 'Backup, operation log, or verification failed before application.' };
        else {
          try {
            await fs.rm(skill.canonicalPath, { recursive: true, force: true });
            await fs.cp(backup, skill.canonicalPath, { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true, verbatimSymlinks: true });
            if (await digestSkill(skill.canonicalPath) !== beforeDigest) throw new Error('Restored digest differs');
            result = { skillId: item.skillId, status: 'rolled_back', beforeDigest, error: 'Application or verification failed; backup restored.' };
          } catch { result = { skillId: item.skillId, status: 'failed', beforeDigest, error: `Application failed and recovery failed; backup retained at ${backup}` }; }
        }
      }
      if (started) {
        try { await appendOperation(root, event(result.status === 'updated' ? 'updated' : result.status === 'rolled_back' ? 'rolled_back' : 'failed')); }
        catch { result = { ...result, status: 'failed', error: result.status === 'updated' ? 'Content was updated, but recording the outcome failed. Inspect the retained backup and operation log.' : `${result.error ?? 'Update failed.'} Recording the outcome also failed.` }; }
      }
      results.push(result);
    }
    return results;
  } finally {
    for (const installationLock of installationLocks.reverse()) await fs.rmdir(installationLock).catch(() => {});
    await fs.rmdir(lock).catch(() => {});
  }
}
