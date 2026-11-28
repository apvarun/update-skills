import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { z } from 'zod';
import { parseDocument } from 'yaml';
import { loadConfig, sourceInstallations, sourceForPath } from './config.js';
import { defaultStateDir, physicalKey, readState, sameProvenance, sourceIdentity } from './state.js';
import { defaultCacheDir } from './cache.js';
import { scannableLines } from './content.js';

export const SeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'info', 'unknown']);
export type Severity = z.infer<typeof SeveritySchema>;
export const SkillStateSchema = z.enum(['tracked', 'modified', 'untracked', 'missing', 'unsupported', 'unknown']);
export type SkillState = z.infer<typeof SkillStateSchema>;
export const SourceRefSchema = z.object({ provider: z.enum(['github', 'git', 'local', 'unknown']), uri: z.string().nullable(), ref: z.string().nullable(), commit: z.string().nullable(), relativePath: z.string().nullable() });
export type SourceRef = z.infer<typeof SourceRefSchema>;
export const SkillInstallationSchema = z.object({ id: z.string(), name: z.string(), description: z.string().optional(), canonicalPath: z.string(), aliases: z.array(z.string()), scope: z.enum(['project', 'global']), agents: z.array(z.string()), source: SourceRefSchema, installedDigest: z.string(), baselineDigest: z.string().optional(), configuredBaselineDigest: z.string().optional(), provenanceChanged: z.boolean().optional(), previousSource: SourceRefSchema.optional(), previousConfiguredDigest: z.string().optional(), state: SkillStateSchema });
export type SkillInstallation = z.infer<typeof SkillInstallationSchema>;
export const ListOptionsSchema = z.object({ project: z.boolean().optional(), global: z.boolean().optional(), cwd: z.string().optional(), home: z.string().optional(), extraPaths: z.array(z.string()).optional(), stateDir: z.string().optional(), cacheDir: z.string().optional(), offline: z.boolean().optional() }).strict();
export type ListOptions = z.infer<typeof ListOptionsSchema>;
export const CheckOptionsSchema = ListOptionsSchema.extend({ offline: z.boolean().optional() });
export type CheckOptions = z.infer<typeof CheckOptionsSchema>;
export const AuditOptionsSchema = ListOptionsSchema.extend({ scanner: z.enum(['builtin', 'snyk']).optional(), changed: z.boolean().optional(), offline: z.boolean().optional() });
export type AuditOptions = z.infer<typeof AuditOptionsSchema>;
export const DedupeOptionsSchema = ListOptionsSchema.extend({ exact: z.boolean().optional(), similar: z.boolean().optional() });
export type DedupeOptions = z.infer<typeof DedupeOptionsSchema>;
export const FindingSchema = z.object({ id: z.string(), skillId: z.string(), severity: SeveritySchema, kind: z.enum(['confirmed_advisory', 'static_rule', 'external_scanner', 'provenance', 'dependency_advisory']), title: z.string(), explanation: z.string(), source: z.string(), confidence: z.enum(['high', 'medium', 'low']), introducedByUpdate: z.boolean().nullable(), evidence: z.object({ file: z.string().optional(), line: z.number().optional(), ruleId: z.string().optional(), advisoryUrl: z.string().optional() }).optional() });
export type SecurityFinding = z.infer<typeof FindingSchema>;
export const CheckReportSchema = z.object({ skills: z.array(z.object({ skillId: z.string(), status: z.enum(['unknown', 'update_available', 'up_to_date', 'unsupported']), updateAvailable: z.boolean().nullable(), reason: z.string().optional(), candidateDigest: z.string().optional(), candidateCommit: z.string().optional(), resolvedAt: z.iso.datetime().optional(), fromCache: z.boolean().optional(), changedFiles: z.array(z.object({ path: z.string(), type: z.enum(['added', 'modified', 'deleted']), beforeDigest: z.string().optional(), afterDigest: z.string().optional(), isBinary: z.boolean(), beforeExecutable: z.boolean().optional(), afterExecutable: z.boolean().optional() })).optional() })), errors: z.array(z.string()) });
export type CheckReport = z.infer<typeof CheckReportSchema>;
export const AuditReportSchema = z.object({ findings: z.array(FindingSchema), errors: z.array(z.string()), scannerStatus: z.enum(['complete', 'unknown']), scannerFailure: z.enum(['unsupported', 'failed', 'offline']).optional() });
export type AuditReport = z.infer<typeof AuditReportSchema>;
export const OptimizationTipSchema = z.object({ skillId: z.string(), kind: z.enum(['oversized_instructions', 'broken_reference', 'duplicate_resource', 'repeated_boilerplate', 'equivalent_installation']), message: z.string(), paths: z.array(z.string()) });
export const DedupeReportSchema = z.object({ invalidMetadata: z.array(z.object({ path: z.string(), reason: z.enum(['missing_frontmatter', 'invalid_frontmatter']) })), tips: z.array(OptimizationTipSchema), groups: z.array(z.object({ digest: z.string(), skills: z.array(SkillInstallationSchema) })), similar: z.array(z.object({ left: SkillInstallationSchema, right: SkillInstallationSchema, score: z.number().min(0).max(1), classification: z.enum(['likely_overlap', 'possible_overlap']) })), errors: z.array(z.string()) });
export type DedupeReport = z.infer<typeof DedupeReportSchema>;
const unknownSource: SourceRef = { provider: 'unknown', uri: null, ref: null, commit: null, relativePath: null };
const excluded = new Set(['.git', '.hg', '.svn', 'node_modules', '.cache']);
const hash = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
const compare = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;

/** Hash regular files only. Symlinks and case-insensitive collisions are rejected. */
export async function manifest(root: string): Promise<{ path: string; digest: string; size: number; executable: boolean }[]> {
  const files: { path: string; digest: string; size: number; executable: boolean }[] = [];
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
        files.push({ path: rel, digest: hash(bytes), size: bytes.length, executable: process.platform !== 'win32' && (stat.mode & 0o111) !== 0 });
      } else throw new Error(`Unsupported file type: ${rel}`);
    }
  }
  await walk(root, '');
  return files.sort((a, b) => compare(a.path, b.path));
}
export async function digestSkill(root: string): Promise<string> {
  const files = await manifest(root);
  return `sha256:${hash(JSON.stringify(files.map(f => [f.path, f.executable ? 'executable' : 'file', f.digest])))}`;
}

export function parseSkillMetadata(text: string): { name: string; description: string } | null {
  const match = /^(?:\uFEFF)?---[ \t]*\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/.exec(text);
  if (!match || Buffer.byteLength(match[1] ?? '') > 65536) return null;
  try {
    const doc = parseDocument(match[1] ?? '', { uniqueKeys: true, prettyErrors: false });
    if (doc.errors.length || doc.warnings.length) return null;
    const parsed = z.object({ name: z.string().trim().min(1), description: z.string().trim().min(1) }).passthrough().safeParse(doc.toJS({ maxAliasCount: 0 }));
    return parsed.success ? { name: parsed.data.name, description: parsed.data.description } : null;
  } catch { return null; }
}

export async function list(options: ListOptions = {}): Promise<SkillInstallation[]> {
  const opts = ListOptionsSchema.parse(options);
  const cwd = path.resolve(opts.cwd ?? process.cwd());
  const home = path.resolve(opts.home ?? os.homedir());
  const config = await loadConfig({ cwd, home });
  const baselineState = await readState(path.resolve(opts.stateDir ?? defaultStateDir(home)));
  const sources = await sourceInstallations(config, cwd);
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
      try {
        canonical = await fs.realpath(alias);
        const file = path.join(canonical, 'SKILL.md');
        const stat = await fs.lstat(file);
        if (!stat.isFile() || stat.size > 1_000_000) continue;
        text = await fs.readFile(file, 'utf8');
      }
      catch (e) { if (['ENOENT', 'ENOTDIR'].includes((e as NodeJS.ErrnoException).code ?? '')) continue; throw e; }
      const data = parseSkillMetadata(text);
      if (!data) continue;
      const existing = found.get(canonical);
      if (existing) { if (!existing.aliases.includes(alias)) existing.aliases.push(alias); if (!existing.agents.includes(root.agent)) existing.agents.push(root.agent); continue; }
      let digest = ''; let state: SkillState = 'untracked';
      try { digest = await digestSkill(canonical); } catch { state = 'unsupported'; }
      const provenance = sourceForPath(sources, canonical);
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
      if (source.uri && /^[a-z][a-z0-9+.-]*:\/\//i.test(source.uri) && !/^(?:https?|ssh):\/\//i.test(source.uri)) state = 'unsupported';
      const prior = baselineState.provenance[physicalKey(canonical)];
      const provenanceChanged = !!prior && (!provenance || !sameProvenance({ source: prior.source, configuredDigest: prior.configuredDigest }, { source: sourceIdentity(source), configuredDigest: provenance.baselineDigest }));
      if (provenanceChanged && state !== 'unsupported') state = 'unknown';
      found.set(canonical, { id, ...data, canonicalPath: canonical, aliases: [alias], scope: root.scope, agents: [root.agent], source, installedDigest: digest, ...(baselineDigest ? { baselineDigest } : {}), ...(provenance ? { configuredBaselineDigest: provenance.baselineDigest } : {}), ...(provenanceChanged && prior ? { provenanceChanged: true, previousSource: { ...prior.source, commit: null }, previousConfiguredDigest: prior.configuredDigest } : {}), state });
    }
  }
  // Configured installations can disappear entirely or lose their SKILL.md.
  for (const entry of config.sources ?? []) {
    const configured = path.resolve(cwd, entry.path); let canonical = configured;
    try { canonical = await fs.realpath(configured); }
    catch (error) {
      if (!['ENOENT', 'ENOTDIR'].includes((error as NodeJS.ErrnoException).code ?? '')) throw error;
      try { canonical = path.join(await fs.realpath(path.dirname(configured)), path.basename(configured)); } catch { /* missing parent */ }
    }
    if (found.has(canonical)) { if (found.get(canonical)?.state === 'missing') throw new Error('Multiple source records refer to the same installation.'); continue; }
    try { await fs.lstat(path.join(canonical, 'SKILL.md')); continue; }
    catch (error) { if (!['ENOENT', 'ENOTDIR'].includes((error as NodeJS.ErrnoException).code ?? '')) throw error; }
    const parent = path.dirname(configured); let root = roots.find(value => path.resolve(value.dir) === parent);
    if (!root) {
      for (const value of roots) {
        try { if (await fs.realpath(value.dir) === path.dirname(canonical)) { root = value; break; } } catch { /* missing root */ }
      }
    }
    if (!root) continue;
    const source: SourceRef = { provider: entry.uri.startsWith('https://github.com/') ? 'github' : 'git', uri: entry.uri, ref: entry.ref, commit: null, relativePath: entry.relativePath };
    const id = `skill:${hash(`${root.scope}\0${canonical}\0${source.uri}\0${source.relativePath}`).slice(0, 24)}`;
    found.set(canonical, { id, name: path.basename(configured), canonicalPath: canonical, aliases: [configured], scope: root.scope, agents: [root.agent], source, installedDigest: '', baselineDigest: entry.baselineDigest, configuredBaselineDigest: entry.baselineDigest, state: 'missing' });
  }
  const inventory = [...found.values()];
  const missingSource = (skill: SkillInstallation) => skill.state === 'untracked' && skill.source.uri === null;
  const { readSkillsSources, readGlobalSkillsSources } = await import('./interoperability.js');
  for (const scope of ['project', 'global'] as const) {
    const unresolved = inventory.filter(skill => skill.scope === scope && missingSource(skill));
    if (!unresolved.length) continue;
    const external = scope === 'project' ? await readSkillsSources(cwd, unresolved) : await readGlobalSkillsSources(home, cwd, unresolved);
    for (const skill of unresolved) {
      const source = external.sources.get(skill.canonicalPath);
      if (source) {
        skill.source = source;
        skill.id = `skill:${hash(`${skill.scope}\0${skill.canonicalPath}\0${source.uri ?? ''}\0${source.relativePath ?? ''}`).slice(0, 24)}`;
      }
    }
  }
  return inventory.map(s => ({ ...s, aliases: s.aliases.sort(compare), agents: s.agents.sort(compare) })).sort((a, b) => compare(a.name, b.name) || compare(a.id, b.id));
}

export async function check(options: CheckOptions = {}): Promise<CheckReport> {
  const { offline, ...discovery } = CheckOptionsSchema.parse(options);
  const skills = await list(discovery);
  const { resolveCandidate } = await import('./sources.js');
  const config = await loadConfig({ cwd: discovery.cwd, home: discovery.home });
  const results: CheckReport['skills'] = new Array(skills.length);
  let next = 0;
  async function worker(): Promise<void> {
    while (true) {
      const index = next++; if (index >= skills.length) return;
      const skill = skills[index]!;
      if (skill.provenanceChanged) { results[index] = { skillId: skill.id, status: 'unknown', updateAvailable: null, reason: 'Recorded provenance changed and requires review.' }; continue; }
      if (skill.state === 'missing') { results[index] = { skillId: skill.id, status: 'unknown', updateAvailable: null, reason: 'Installation is missing.' }; continue; }
      if (skill.state === 'unsupported') { results[index] = { skillId: skill.id, status: 'unsupported', updateAvailable: null, reason: 'Installation content or source is unsupported.' }; continue; }
      if (!skill.source.uri) { results[index] = { skillId: skill.id, status: 'unknown', updateAvailable: null, reason: 'Trusted provenance is unavailable.' }; continue; }
      try {
        const candidate = await resolveCandidate(skill, { offline: offline ?? config.network?.offline, timeoutMs: config.network?.timeoutMs, cacheDir: discovery.cacheDir ?? defaultCacheDir(discovery.home) });
        const updateAvailable = candidate.candidateDigest !== skill.installedDigest;
        results[index] = { skillId: skill.id, status: updateAvailable ? 'update_available' : 'up_to_date', updateAvailable, candidateDigest: candidate.candidateDigest, candidateCommit: candidate.commit, resolvedAt: candidate.resolvedAt, fromCache: candidate.fromCache, changedFiles: candidate.changedFiles };
      } catch {
        results[index] = { skillId: skill.id, status: 'unknown', updateAvailable: null, reason: (offline ?? config.network?.offline) ? 'No offline candidate is available.' : 'Source resolution failed or source type is unsupported.' };
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(skills.length, config.network?.maxConcurrentFetches ?? 4) }, () => worker()));
  return { skills: results, errors: [] };
}

const rules = [
  { id: 'SEC001', severity: 'high' as const, confidence: 'high' as const, title: 'Possible credential exfiltration via HTTP', pattern: /\bcurl\b(?=.*(?:--data(?:-raw|-urlencode)?|-d)\s+[^\n]*(?:\$\{?(?:[A-Z_]*(?:TOKEN|SECRET|PASSWORD|API_KEY))[A-Z_]*\}?))(?=.*https?:\/\/)/i },
  { id: 'SEC001', severity: 'high' as const, title: 'Possible credential exfiltration', pattern: /(?:send|upload|post|exfiltrate).{0,100}(?:credentials?|secrets?|api[_ -]?keys?|tokens?)/i },
  { id: 'SEC002', severity: 'high' as const, confidence: 'high' as const, title: 'Remote shell execution', pattern: /\b(?:curl|wget)\b.{0,150}\|\s*(?:ba)?sh\b/i },
  { id: 'SEC002', severity: 'high' as const, confidence: 'high' as const, title: 'Encoded shell execution', pattern: /\bbase64\b[^\n|]{0,150}(?:--decode|\s-[dD])[^\n|]{0,150}\|\s*(?:ba)?sh\b/i },
  { id: 'SEC006', severity: 'medium' as const, title: 'Remote download followed by execution', pattern: /\b(?:curl|wget)\b.{0,200}(?:&&|;)\s*(?:(?:chmod\s+\+x\s+[^;&]+\s*(?:&&|;))\s*)?(?:\.\/|(?:ba)?sh\s+)/i },
  { id: 'SEC003', severity: 'medium' as const, title: 'Security checks disabled', pattern: /\b(?:disable|bypass|turn off)\b.{0,80}\b(?:security|authentication|verification|firewall)\b/i },
  { id: 'SEC004', severity: 'medium' as const, title: 'Possible instruction override', pattern: /\bignore\b.{0,80}\b(?:system|developer|previous)\s+(?:instructions|rules)\b/i },
  { id: 'SEC009', severity: 'low' as const, title: 'Credential store referenced', pattern: /(?:\.ssh\/(?:id_|config)|\.aws\/credentials|\.npmrc|\.env\b)/i }
];
export function scanText(skillId: string, file: string, bytes: Buffer, introducedByUpdate: boolean | null): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = scannableLines(bytes);
  for (const [index, line] of lines.entries()) for (const rule of rules) if (rule.pattern.test(line)) findings.push({ id: `${rule.id}:${hash(`${skillId}\0${file}\0${index}`).slice(0, 12)}`, skillId, severity: rule.severity, kind: 'static_rule', title: rule.title, explanation: 'Heuristic match; inspect the referenced line in context. This is not a confirmed vulnerability.', source: 'builtin', confidence: ('confidence' in rule ? rule.confidence : undefined) ?? 'low', introducedByUpdate, evidence: { file, line: index + 1, ruleId: rule.id } });
  return findings;
}
export function provenanceFinding(skill: SkillInstallation): SecurityFinding | undefined {
  if (!skill.provenanceChanged) return undefined;
  return { id: `SEC007:${hash(skill.canonicalPath).slice(0, 12)}`, skillId: skill.id, severity: 'high', kind: 'provenance', title: 'Recorded provenance changed', explanation: 'The recorded source, reference, path, or configured baseline differs from the previously verified installation. Review the change before updating.', source: 'builtin', confidence: 'high', introducedByUpdate: null, evidence: { ruleId: 'SEC007' } };
}
export async function audit(options: AuditOptions = {}): Promise<AuditReport> {
  const { scanner, changed, offline, ...discovery } = AuditOptionsSchema.parse(options);
  const skills = await list(discovery);
  const config = await loadConfig({ cwd: discovery.cwd, home: discovery.home });
  const useBuiltin = scanner ? scanner === 'builtin' : config.security?.builtin !== false;
  const useSnyk = scanner ? scanner === 'snyk' : (config.security?.externalScanners ?? []).includes('snyk');
  const findings: SecurityFinding[] = skills.flatMap(skill => provenanceFinding(skill) ?? []);
  const errors: string[] = [];
  let scannerFailure: AuditReport['scannerFailure'];
  if (!useBuiltin && !useSnyk) errors.push('No security scanner is enabled.');
  if (useSnyk) {
    const report = await (await import('./snyk.js')).auditSnyk(skills, { changed: !!changed, offline: offline ?? config.network?.offline ?? false, timeoutMs: config.network?.timeoutMs, cacheDir: discovery.cacheDir ?? defaultCacheDir(discovery.home) });
    findings.push(...report.findings); errors.push(...report.errors); scannerFailure = report.scannerFailure;
  }
  if (!useBuiltin) return { findings, errors, scannerStatus: errors.length ? 'unknown' : 'complete', ...(scannerFailure ? { scannerFailure } : {}) };
  const { resolveCandidate } = await import('./sources.js');
  for (const skill of skills) {
    if (changed && skill.provenanceChanged) { errors.push(`Cannot resolve ${skill.id}: provenance changed.`); continue; }
    if (skill.state === 'unsupported') { errors.push(`Cannot inspect ${skill.id}: unsupported content`); continue; }
    try {
      if (changed) {
        const candidate = await resolveCandidate(skill, { offline: offline ?? config.network?.offline, timeoutMs: config.network?.timeoutMs, cacheDir: discovery.cacheDir ?? defaultCacheDir(discovery.home) });
        findings.push(...await (await import('./plan.js')).scanCandidate(skill, candidate));
      } else {
        for (const file of await manifest(skill.canonicalPath)) {
          if (file.size > 1_000_000) { errors.push(`File too large to scan in ${skill.id}`); continue; }
          const bytes = await fs.readFile(path.join(skill.canonicalPath, ...file.path.split('/')));
          if (hash(bytes) !== file.digest) throw new Error('Installed file changed during scan');
          findings.push(...scanText(skill.id, file.path, bytes, null));
        }
      }
    } catch (error) {
      const { UnsafeCandidateError } = await import('./sources.js');
      if (error instanceof UnsafeCandidateError) findings.push({ id: `SEC008:${hash(`${skill.id}\0${error.file}`).slice(0, 12)}`, skillId: skill.id, severity: 'high', kind: 'static_rule', title: 'Unsafe candidate path or symlink', explanation: 'Candidate content contains an unsafe path or symlink and cannot be inspected safely.', source: 'builtin', confidence: 'high', introducedByUpdate: true, evidence: { file: error.file, ruleId: 'SEC008' } });
      errors.push(`Could not inspect ${skill.id}${changed ? ' candidate' : ''}`);
    }
  }
  return { findings, errors, scannerStatus: errors.length ? 'unknown' : 'complete', ...(scannerFailure ? { scannerFailure } : {}) };
}
export async function dedupe(options: DedupeOptions = {}): Promise<DedupeReport> {
  const { exact, similar, ...discovery } = DedupeOptionsSchema.parse(options);
  const skills = await list(discovery); const groups = new Map<string, SkillInstallation[]>();
  for (const skill of skills) if (skill.installedDigest) groups.set(skill.installedDigest, [...(groups.get(skill.installedDigest) ?? []), skill]);
  const config = await loadConfig({ cwd: discovery.cwd, home: discovery.home });
  const enableSimilarity = similar || (!exact && (config.dedupe?.enableSimilarity ?? true));
  const overlap = enableSimilarity ? await (await import('./similarity.js')).findSimilar(skills, config.dedupe?.similarityThreshold ?? 0.9) : { matches: [], errors: [] };
  const duplicates = [...groups.entries()].filter(([, items]) => items.length > 1).map(([digest, items]) => ({ digest, skills: items })).sort((a, b) => compare(a.digest, b.digest));
  const optimization = await (await import('./optimization.js')).optimizationTips(skills, duplicates);
  const invalid = await (await import('./optimization.js')).invalidMetadata(discovery, config);
  return { groups: similar && !exact ? [] : duplicates, similar: overlap.matches, tips: optimization.tips, invalidMetadata: invalid.items, errors: [...overlap.errors, ...optimization.errors, ...invalid.errors] };
}
export function createClient(defaults: ListOptions = {}) {
  return { list: (options: ListOptions = {}) => list({ ...defaults, ...options }), check: (options: CheckOptions = {}) => check({ ...defaults, ...options }), audit: (options: AuditOptions = {}) => audit({ ...defaults, ...options }), dedupe: (options: DedupeOptions = {}) => dedupe({ ...defaults, ...options }), plan: async (ids: string[]) => (await import('./plan.js')).plan(ids, defaults), apply: async (review: import('./plan.js').UpdatePlan) => (await import('./transaction.js')).applyPlanWithBackend(review, (await import('./skills-backend.js')).createSkillsBackend(defaults), defaults), reviewSourceTrust: async (id: string) => (await import('./trust.js')).reviewSourceTrust(id, defaults), acceptSourceTrust: async (review: import('./trust.js').SourceTrustReview) => (await import('./trust.js')).acceptSourceTrust(review, defaults) };
}
export { ConfigSchema, loadConfig } from './config.js';
export type { Config, SourceConfig } from './config.js';

export { resolveLocalGit, resolveCandidate } from './sources.js';
export type { FileChange, ResolvedCandidate } from './sources.js';
export { diffSkill, selectSkill } from './diff.js';
export type { SkillDiff } from './diff.js';

export { plan, selectPlan, screenPlan, UpdatePlanSchema, UpdatePlanItemSchema } from './plan.js';
export type { UpdatePlan, UpdatePlanItem } from './plan.js';
export { applyPlanWithBackend } from './transaction.js';
export type { UpdateBackend, UpdateResult, ApplyOptions } from './transaction.js';
export { probeSkillsBackend, stageWithSkills, createSkillsBackend } from './skills-backend.js';

export { JsonReportSchema, makeJsonReport } from './report.js';
export type { JsonReport } from './report.js';

export { doctor } from './doctor.js';
export type { DoctorReport } from './doctor.js';
export { recover } from './recovery.js';
export { cleanup } from './cleanup.js';
export type { RetainedItem, CleanupOptions } from './cleanup.js';
export type { RecoveryResult, RecoveryOptions } from './recovery.js';

export { similarityTokens, weightedJaccard, findSimilar } from './similarity.js';
export type { SimilarityMatch } from './similarity.js';

export { toSarif } from './sarif.js';

export { reviewSourceTrust, acceptSourceTrust, SourceTrustReviewSchema } from './trust.js';
export type { SourceTrustReview } from './trust.js';
