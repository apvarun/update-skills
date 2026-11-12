import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { createTwoFilesPatch } from 'diff';
import { list, loadConfig, type ListOptions, type SkillInstallation } from './index.js';
import { defaultCacheDir } from './cache.js';
import { resolveCandidate, type FileChange } from './sources.js';

export interface SkillDiff { skillId: string; name: string; commit: string; candidateDigest: string; resolvedAt: string; fromCache: boolean; changes: FileChange[]; patch: string; truncated: boolean }

/** Resolve a name only if it identifies exactly one installation. */
export function selectSkill(skills: SkillInstallation[], idOrName: string): SkillInstallation {
  const byId = skills.find(skill => skill.id === idOrName);
  if (byId) return byId;
  const matches = skills.filter(skill => skill.name === idOrName);
  if (!matches.length) throw new Error(`Skill not found: ${idOrName}`);
  if (matches.length > 1) throw new Error(`Ambiguous skill name ${idOrName}; use a canonical ID: ${matches.map(skill => skill.id).join(', ')}`);
  return matches[0]!;
}

// Keep common token and assignment forms out of rendered patches and JSON.
function redact(text: string): string {
  return text.replace(/\b(gh[pousr]_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, '[REDACTED]')
    .replace(/((?:api[_-]?key|secret|password|token)\s*[:=]\s*["']?)[^\s"']+/gi, '$1[REDACTED]');
}
const digest = (data: Buffer) => createHash('sha256').update(data).digest('hex');
const maxFileBytes = 256_000;
const maxPatchBytes = 1_000_000;

/** Generate bounded text diffs while verifying the inspected files have not changed. */
export async function diffSkill(idOrName: string, options: ListOptions & { stat?: boolean } = {}): Promise<SkillDiff> {
  const { stat, ...discovery } = options;
  const skill = selectSkill(await list(discovery), idOrName);
  const config = await loadConfig({ cwd: discovery.cwd, home: discovery.home });
  const candidate = await resolveCandidate(skill, { offline: discovery.offline ?? config.network?.offline, timeoutMs: config.network?.timeoutMs, cacheDir: discovery.cacheDir ?? defaultCacheDir(discovery.home) });
  const changes: FileChange[] = [];
  const patches: string[] = [];
  let total = 0;
  let truncated = false;
  for (const change of candidate.changedFiles) {
    let before = Buffer.alloc(0);
    const after = candidate.files.get(change.path) ?? Buffer.alloc(0);
    if (change.beforeDigest) {
      before = await fs.readFile(path.join(skill.canonicalPath, ...change.path.split('/')));
      if (digest(before) !== change.beforeDigest) throw new Error('Installed content changed during diff; retry the review.');
    }
    const binary = before.includes(0) || after.includes(0);
    changes.push({ ...change, isBinary: binary });
    if (stat || total > maxPatchBytes) continue;
    if (change.beforeExecutable !== change.afterExecutable) patches.push(`Executable mode: ${change.path} ${change.beforeExecutable ? 'executable' : 'non-executable'} → ${change.afterExecutable ? 'executable' : 'non-executable'}\n`);
    if (binary) { patches.push(`Binary files differ: ${change.path}\n`); continue; }
    if (before.length > maxFileBytes || after.length > maxFileBytes) { patches.push(`Diff omitted (file too large): ${change.path}\n`); truncated = true; continue; }
    const patch = createTwoFilesPatch(`a/${change.path}`, `b/${change.path}`, redact(before.toString('utf8')), redact(after.toString('utf8')), '', '', { context: 3 });
    const length = Buffer.byteLength(patch);
    if (total + length > maxPatchBytes) { patches.push('Further diffs omitted (output limit).\n'); truncated = true; total = maxPatchBytes + 1; continue; }
    patches.push(patch); total += length;
  }
  return { skillId: skill.id, name: skill.name, commit: candidate.commit, candidateDigest: candidate.candidateDigest, resolvedAt: candidate.resolvedAt, fromCache: candidate.fromCache, changes, patch: patches.join(''), truncated };
}
