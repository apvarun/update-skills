import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { z } from 'zod';
import { loadConfig } from './config.js';
import { defaultStateDir, readState } from './state.js';

export const SeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'info', 'unknown']);
export type Severity = z.infer<typeof SeveritySchema>;
export const SkillStateSchema = z.enum(['tracked', 'modified', 'untracked', 'missing', 'unsupported', 'unknown']);
export type SkillState = z.infer<typeof SkillStateSchema>;
export const SourceRefSchema = z.object({ provider: z.enum(['github', 'git', 'local', 'unknown']), uri: z.string().nullable(), ref: z.string().nullable(), commit: z.string().nullable(), relativePath: z.string().nullable() });
export type SourceRef = z.infer<typeof SourceRefSchema>;
export const SkillInstallationSchema = z.object({ id: z.string(), name: z.string(), description: z.string().optional(), canonicalPath: z.string(), aliases: z.array(z.string()), scope: z.enum(['project', 'global']), agents: z.array(z.string()), source: SourceRefSchema, installedDigest: z.string(), baselineDigest: z.string().optional(), state: SkillStateSchema });
export type SkillInstallation = z.infer<typeof SkillInstallationSchema>;
export const ListOptionsSchema = z.object({ project: z.boolean().optional(), global: z.boolean().optional(), cwd: z.string().optional(), home: z.string().optional(), extraPaths: z.array(z.string()).optional(), stateDir: z.string().optional() }).strict();
export type ListOptions = z.infer<typeof ListOptionsSchema>;
export const CheckOptionsSchema = ListOptionsSchema.extend({ offline: z.boolean().optional() });
export type CheckOptions = z.infer<typeof CheckOptionsSchema>;
export const AuditOptionsSchema = ListOptionsSchema.extend({ scanner: z.enum(['builtin', 'snyk']).optional(), changed: z.boolean().optional() });
export type AuditOptions = z.infer<typeof AuditOptionsSchema>;
export const DedupeOptionsSchema = ListOptionsSchema.extend({ exact: z.boolean().optional(), similar: z.boolean().optional() });
export type DedupeOptions = z.infer<typeof DedupeOptionsSchema>;
export const FindingSchema = z.object({ id: z.string(), skillId: z.string(), severity: SeveritySchema, kind: z.literal('static_rule'), title: z.string(), explanation: z.string(), source: z.string(), confidence: z.enum(['high', 'medium', 'low']), introducedByUpdate: z.boolean().nullable(), evidence: z.object({ file: z.string(), line: z.number(), ruleId: z.string() }).optional() });
export type SecurityFinding = z.infer<typeof FindingSchema>;
export const CheckReportSchema = z.object({ skills: z.array(z.object({ skillId: z.string(), status: z.enum(['unknown', 'update_available', 'up_to_date', 'unsupported']), updateAvailable: z.boolean().nullable(), reason: z.string().optional(), candidateDigest: z.string().optional(), candidateCommit: z.string().optional(), changedFiles: z.array(z.object({ path: z.string(), type: z.enum(['added', 'modified', 'deleted']), beforeDigest: z.string().optional(), afterDigest: z.string().optional(), isBinary: z.boolean() })).optional() })), errors: z.array(z.string()) });
export type CheckReport = z.infer<typeof CheckReportSchema>;
export const AuditReportSchema = z.object({ findings: z.array(FindingSchema), errors: z.array(z.string()), scannerStatus: z.enum(['complete', 'unknown']) });
export type AuditReport = z.infer<typeof AuditReportSchema>;
export const DedupeReportSchema = z.object({ groups: z.array(z.object({ digest: z.string(), skills: z.array(SkillInstallationSchema) })), errors: z.array(z.string()) });
export type DedupeReport = z.infer<typeof DedupeReportSchema>;
const unknownSource: SourceRef = { provider: 'unknown', uri: null, ref: null, commit: null, relativePath: null };
const excluded = new Set(['.git', '.hg', '.svn', 'node_modules', '.cache']);
const hash = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
const compare = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;

/** Hash regular files only. Symlinks and case-insensitive collisions are rejected. */
export async function manifest(root: string): Promise<{ path: string; digest: string; size: number }[]> {
  const files: { path: string; digest: string; size: number }[] = [];
  const names = new Set<string>();
  let total = 0;
  async function walk(dir: string, prefix: string): Promise<void> {
    const entries = await fs.readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => compare(a.name, b.name));
    for (const entry of entries) {
      if (excluded.has(entry.name)) continue;
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      const folded = rel.normalize('NFC').toLowerCase();
      if (names.has(folded)) throw new Error(`Case-insensitive or Unicode path collision: ${rel}`);
      names.add(folded);
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) throw new Error(`Symlinks within a skill are not supported: ${rel}`);
      if (entry.isDirectory()) await walk(full, rel);
      else if (entry.isFile()) {
        const stat = await fs.stat(full);
        total += stat.size;
        if (stat.size > 10_000_000 || total > 50_000_000 || files.length >= 5000) throw new Error('Skill exceeds inspection limits');
        const bytes = await fs.readFile(full);
        files.push({ path: rel, digest: hash(bytes), size: bytes.length });
      } else throw new Error(`Unsupported file type: ${rel}`);
    }
  }
  await walk(root, '');
  return files.sort((a, b) => compare(a.path, b.path));
}
export async function digestSkill(root: string): Promise<string> {
  const files = await manifest(root);
  return `sha256:${hash(JSON.stringify(files.map(f => [f.path, 'file', f.digest])))}`;
}

function metadata(text: string, fallback: string): { name: string; description?: string } | null {
  const match = /^---\s*\r?\n([\s\S]*?)\r?\n---(?:\s*\r?\n|\s*$)/.exec(text);
  if (!match) return null;
  const name = /^name:\s*["']?([^\r\n"']+)["']?\s*$/m.exec(match[1] ?? '')?.[1]?.trim();
  const description = /^description:\s*["']?([^\r\n"']+)["']?\s*$/m.exec(match[1] ?? '')?.[1]?.trim();
  return name && description ? { name, description } : null;
}

export async function list(options: ListOptions = {}): Promise<SkillInstallation[]> {
  const opts = ListOptionsSchema.parse(options);
  const cwd = path.resolve(opts.cwd ?? process.cwd());
  const home = path.resolve(opts.home ?? os.homedir());
  const config = await loadConfig({ cwd, home });
  const baselineState = await readState(path.resolve(opts.stateDir ?? defaultStateDir(home)));
  const project = opts.project ?? (opts.global ? false : config.discovery?.project ?? true);
  const global = opts.global ?? (opts.project ? false : config.discovery?.global ?? true);
  const roots: { dir: string; agent: string; scope: 'project' | 'global' }[] = [];
  for (const agent of ['agents', 'claude', 'codex', 'cursor']) {
    if (project) roots.push({ dir: path.join(cwd, `.${agent}`, 'skills'), agent, scope: 'project' });
    if (global) roots.push({ dir: path.join(home, `.${agent}`, 'skills'), agent, scope: 'global' });
  }
  for (const dir of opts.extraPaths ?? config.discovery?.extraPaths ?? []) roots.push({ dir: path.resolve(cwd, dir), agent: 'custom', scope: 'project' });
  const found = new Map<string, SkillInstallation>();
  for (const root of roots) {
    let entries;
    try { entries = await fs.readdir(root.dir, { withFileTypes: true }); }
    catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') continue; throw e; }
    entries.sort((a, b) => compare(a.name, b.name));
    for (const entry of entries) {
      if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;
      const alias = path.join(root.dir, entry.name);
      let canonical: string;
      let text: string;
      try { canonical = await fs.realpath(alias); text = await fs.readFile(path.join(canonical, 'SKILL.md'), 'utf8'); }
      catch (e) { if (['ENOENT', 'ENOTDIR'].includes((e as NodeJS.ErrnoException).code ?? '')) continue; throw e; }
      const data = metadata(text, entry.name);
      if (!data) continue;
      const existing = found.get(canonical);
      if (existing) { if (!existing.aliases.includes(alias)) existing.aliases.push(alias); if (!existing.agents.includes(root.agent)) existing.agents.push(root.agent); continue; }
      let digest = ''; let state: SkillState = 'untracked';
      try { digest = await digestSkill(canonical); } catch { state = 'unsupported'; }
      const provenance = config.sources?.find(source => path.resolve(cwd, source.path) === canonical || path.resolve(cwd, source.path) === alias);
      let source: SourceRef = { ...unknownSource };
      let baselineDigest: string | undefined;
      if (provenance) {
        baselineDigest = provenance.baselineDigest;
        source = { provider: provenance.uri.startsWith('https://github.com/') ? 'github' : 'git', uri: provenance.uri, ref: provenance.ref, commit: null, relativePath: provenance.relativePath };
      }
      const id = `skill:${hash(`${root.scope}\0${canonical}\0${source.uri ?? ''}\0${source.relativePath ?? ''}`).slice(0, 24)}`;
      const stored = baselineState.baselines[id];
      if (baselineDigest && stored?.configuredDigest === baselineDigest) baselineDigest = stored.installedDigest;
      if (baselineDigest && state !== 'unsupported') state = digest === baselineDigest ? 'tracked' : 'modified';
      found.set(canonical, { id, ...data, canonicalPath: canonical, aliases: [alias], scope: root.scope, agents: [root.agent], source, installedDigest: digest, ...(baselineDigest ? { baselineDigest } : {}), state });
    }
  }
  return [...found.values()].map(s => ({ ...s, aliases: s.aliases.sort(compare), agents: s.agents.sort(compare) })).sort((a, b) => compare(a.name, b.name) || compare(a.id, b.id));
}

export async function check(options: CheckOptions = {}): Promise<CheckReport> {
  const { offline, ...discovery } = CheckOptionsSchema.parse(options);
  const skills = await list(discovery);
  const { resolveCandidate } = await import('./sources.js');
  const config = await loadConfig({ cwd: discovery.cwd, home: discovery.home });
  const results: CheckReport['skills'] = [];
  for (const skill of skills) {
    if (skill.state === 'unsupported') { results.push({ skillId: skill.id, status: 'unsupported', updateAvailable: null, reason: 'Installed content is unsupported.' }); continue; }
    if (!skill.source.uri) { results.push({ skillId: skill.id, status: 'unknown', updateAvailable: null, reason: 'Trusted provenance is unavailable.' }); continue; }
    try {
      const candidate = await resolveCandidate(skill, { offline: offline ?? config.network?.offline, timeoutMs: config.network?.timeoutMs });
      const updateAvailable = candidate.candidateDigest !== skill.installedDigest;
      results.push({ skillId: skill.id, status: updateAvailable ? 'update_available' : 'up_to_date', updateAvailable, candidateDigest: candidate.candidateDigest, candidateCommit: candidate.commit, changedFiles: candidate.changedFiles });
    } catch {
      results.push({ skillId: skill.id, status: 'unknown', updateAvailable: null, reason: offline ? 'No offline candidate is available.' : 'Source resolution failed or source type is unsupported.' });
    }
  }
  return { skills: results, errors: [] };
}

const rules = [
  { id: 'SEC001', severity: 'high' as const, title: 'Possible credential exfiltration', pattern: /(?:send|upload|post|exfiltrate).{0,100}(?:credentials?|secrets?|api[_ -]?keys?|tokens?)/i },
  { id: 'SEC002', severity: 'high' as const, title: 'Remote shell execution', pattern: /\b(?:curl|wget)\b.{0,150}\|\s*(?:ba)?sh\b/i },
  { id: 'SEC003', severity: 'medium' as const, title: 'Security checks disabled', pattern: /\b(?:disable|bypass|turn off)\b.{0,80}\b(?:security|authentication|verification|firewall)\b/i },
  { id: 'SEC004', severity: 'medium' as const, title: 'Possible instruction override', pattern: /\bignore\b.{0,80}\b(?:system|developer|previous)\s+(?:instructions|rules)\b/i },
  { id: 'SEC009', severity: 'low' as const, title: 'Credential store referenced', pattern: /(?:\.ssh\/(?:id_|config)|\.aws\/credentials|\.npmrc|\.env\b)/i }
];
export function scanText(skillId: string, file: string, bytes: Buffer, introducedByUpdate: boolean | null): SecurityFinding[] {
  if (bytes.includes(0)) return [];
  const findings: SecurityFinding[] = [];
  const lines = bytes.toString('utf8').split(/\r?\n/);
  for (const [index, line] of lines.entries()) for (const rule of rules) if (rule.pattern.test(line)) findings.push({ id: `${rule.id}:${hash(`${skillId}\0${file}\0${index}`).slice(0, 12)}`, skillId, severity: rule.severity, kind: 'static_rule', title: rule.title, explanation: 'Heuristic match; inspect the referenced line in context. This is not a confirmed vulnerability.', source: 'builtin', confidence: 'low', introducedByUpdate, evidence: { file, line: index + 1, ruleId: rule.id } });
  return findings;
}
export async function audit(options: AuditOptions = {}): Promise<AuditReport> {
  const { scanner = 'builtin', changed, ...discovery } = AuditOptionsSchema.parse(options);
  if (scanner !== 'builtin') return { findings: [], errors: ['External scanner integration is not supported.'], scannerStatus: 'unknown' };
  const skills = await list(discovery); const findings: SecurityFinding[] = []; const errors: string[] = [];
  const { resolveCandidate } = await import('./sources.js');
  const config = await loadConfig({ cwd: discovery.cwd, home: discovery.home });
  for (const skill of skills) {
    if (skill.state === 'unsupported') { errors.push(`Cannot inspect ${skill.id}: unsupported content`); continue; }
    try {
      if (changed) {
        const candidate = await resolveCandidate(skill, { offline: config.network?.offline, timeoutMs: config.network?.timeoutMs });
        for (const change of candidate.changedFiles) {
          const bytes = candidate.files.get(change.path);
          if (!bytes) continue;
          if (bytes.length > 1_000_000) { errors.push(`File too large to scan in ${skill.id}`); continue; }
          const oldLines = new Map<string, number>();
          if (change.beforeDigest) {
            const old = await fs.readFile(path.join(skill.canonicalPath, ...change.path.split('/')));
            if (hash(old) !== change.beforeDigest) throw new Error('Installed file changed during scan');
            for (const line of old.toString('utf8').split(/\r?\n/)) oldLines.set(line, (oldLines.get(line) ?? 0) + 1);
          }
          const lines = bytes.toString('utf8').split(/\r?\n/);
          const existingLines = new Set<number>();
          lines.forEach((line, index) => {
            const remaining = oldLines.get(line) ?? 0;
            if (remaining > 0) { existingLines.add(index); oldLines.set(line, remaining - 1); }
          });
          for (const finding of scanText(skill.id, change.path, bytes, true)) {
            const line = finding.evidence?.line;
            finding.introducedByUpdate = line === undefined ? null : !existingLines.has(line - 1);
            findings.push(finding);
          }
        }
      } else {
        for (const file of await manifest(skill.canonicalPath)) {
          if (file.size > 1_000_000) { errors.push(`File too large to scan in ${skill.id}`); continue; }
          const bytes = await fs.readFile(path.join(skill.canonicalPath, ...file.path.split('/')));
          if (hash(bytes) !== file.digest) throw new Error('Installed file changed during scan');
          findings.push(...scanText(skill.id, file.path, bytes, null));
        }
      }
    } catch { errors.push(`Could not inspect ${skill.id}${changed ? ' candidate' : ''}`); }
  }
  return { findings, errors, scannerStatus: errors.length ? 'unknown' : 'complete' };
}
export async function dedupe(options: DedupeOptions = {}): Promise<DedupeReport> {
  const { exact: _exact, similar, ...discovery } = DedupeOptionsSchema.parse(options);
  const skills = await list(discovery); const groups = new Map<string, SkillInstallation[]>();
  for (const skill of skills) if (skill.installedDigest) groups.set(skill.installedDigest, [...(groups.get(skill.installedDigest) ?? []), skill]);
  return { groups: [...groups.entries()].filter(([, items]) => items.length > 1).map(([digest, items]) => ({ digest, skills: items })).sort((a, b) => compare(a.digest, b.digest)), errors: similar ? ['Similarity analysis is not implemented.'] : [] };
}
export function createClient(defaults: ListOptions = {}) {
  return { list: (options: ListOptions = {}) => list({ ...defaults, ...options }), check: (options: CheckOptions = {}) => check({ ...defaults, ...options }), audit: (options: AuditOptions = {}) => audit({ ...defaults, ...options }), dedupe: (options: DedupeOptions = {}) => dedupe({ ...defaults, ...options }), plan: async (ids: string[]) => (await import('./plan.js')).plan(ids, defaults), apply: async (review: import('./plan.js').UpdatePlan) => (await import('./transaction.js')).applyPlanWithBackend(review, (await import('./skills-backend.js')).createSkillsBackend(defaults), defaults) };
}
export { ConfigSchema, loadConfig } from './config.js';
export type { Config, SourceConfig } from './config.js';

export { resolveLocalGit, resolveCandidate } from './sources.js';
export type { FileChange, ResolvedCandidate } from './sources.js';
export { diffSkill, selectSkill } from './diff.js';
export type { SkillDiff } from './diff.js';

export { plan, UpdatePlanSchema, UpdatePlanItemSchema } from './plan.js';
export type { UpdatePlan, UpdatePlanItem } from './plan.js';
export { applyPlanWithBackend } from './transaction.js';
export type { UpdateBackend, UpdateResult, ApplyOptions } from './transaction.js';
export { probeSkillsBackend, stageWithSkills, createSkillsBackend } from './skills-backend.js';
