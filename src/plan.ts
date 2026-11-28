import { createHash, randomUUID } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { list, loadConfig, scanText, provenanceFinding, FindingSchema, SourceRefSchema, type ListOptions, type SecurityFinding } from './index.js';
import { selectSkill } from './diff.js';
import { defaultCacheDir } from './cache.js';
import { scannableLines } from './content.js';
import { resolveCandidate, UnsafeCandidateError, type ResolvedCandidate } from './sources.js';

export const UpdatePlanItemSchema = z.object({ skillId: z.string(), installedDigest: z.string(), candidateDigest: z.string(), resolvedAt: z.iso.datetime().optional(), fromCache: z.boolean().optional(), source: z.lazy(() => SourceRefSchema), decision: z.enum(['selected', 'skipped', 'blocked']), reasons: z.array(z.string()) }).strict();
export const UpdatePlanSchema = z.object({ schemaVersion: z.literal(1), planId: z.uuid(), createdAt: z.string(), items: z.array(UpdatePlanItemSchema), findings: z.array(z.lazy(() => FindingSchema)), policyHash: z.string() }).strict();
export type UpdatePlan = z.infer<typeof UpdatePlanSchema>;
export type UpdatePlanItem = z.infer<typeof UpdatePlanItemSchema>;
const hash = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
function deepFreeze<T>(value: T): T {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const item of Object.values(value)) deepFreeze(item);
    Object.freeze(value);
  }
  return value;
}

/** Inspect precisely the candidate represented by the supplied immutable commit. */
export async function scanCandidate(skill: Awaited<ReturnType<typeof list>>[number], candidate: ResolvedCandidate): Promise<SecurityFinding[]> {
  const findings: SecurityFinding[] = [];
  for (const change of candidate.changedFiles) {
    if (change.afterExecutable && !change.beforeExecutable) findings.push({
      id: `SEC005:${hash(`${skill.id}\0${change.path}`).slice(0, 12)}`, skillId: skill.id, severity: 'medium', kind: 'static_rule',
      title: 'New executable file', explanation: 'A file was added or changed to executable. Review its purpose and contents.',
      source: 'builtin', confidence: 'high', introducedByUpdate: true, evidence: { file: change.path, ruleId: 'SEC005' }
    });
    const bytes = candidate.files.get(change.path);
    if (!bytes) continue;
    if (bytes.length > 1_000_000) throw new Error('Candidate file exceeds scanning limit');
    const counts = new Map<string, number>();
    if (change.beforeDigest) {
      const old = await fs.readFile(path.join(skill.canonicalPath, ...change.path.split('/')));
      if (hash(old) !== change.beforeDigest) throw new Error('Installation changed during scan');
      if (old.length > 1_000_000) throw new Error('Installed file exceeds scanning limit');
      for (const line of scannableLines(old)) counts.set(line, (counts.get(line) ?? 0) + 1);
    }
    const lines = scannableLines(bytes);
    const hosts = (line: string) => [...line.matchAll(/https?:\/\/[^\s'"<>`)]+/gi)].flatMap(match => { try { return [new URL(match[0]).hostname.toLowerCase()]; } catch { return []; } });
    const oldHosts = new Set([...counts.keys()].flatMap(hosts));
    const reported = new Set<string>();
    lines.forEach((line, index) => {
      for (const host of hosts(line)) {
        if (oldHosts.has(host) || reported.has(host)) continue;
        reported.add(host);
        findings.push({ id: `SEC010:${hash(`${skill.id}\0${change.path}\0${index}\0${host}`).slice(0, 12)}`, skillId: skill.id, severity: 'low', kind: 'static_rule', title: 'New network destination', explanation: 'A changed file references a new network host. Review the destination in context.', source: 'builtin', confidence: 'medium', introducedByUpdate: true, evidence: { file: change.path, line: index + 1, ruleId: 'SEC010' } });
      }
    });
    const existing = new Set<number>();
    lines.forEach((line, index) => { const count = counts.get(line) ?? 0; if (count) { existing.add(index); counts.set(line, count - 1); } });
    for (const finding of scanText(skill.id, change.path, bytes, true)) {
      const line = finding.evidence?.line;
      finding.introducedByUpdate = line === undefined ? null : !existing.has(line - 1);
      findings.push(finding);
    }
  }
  return findings;
}

/** Evaluate unresolved findings; heuristic severity is not an advisory. */
export function findingPolicyReasons(findings: SecurityFinding[], blockNewHighConfidenceHigh: boolean): string[] {
  const reasons: string[] = [];
  if (findings.some(f => f.kind === 'confirmed_advisory' && f.severity === 'critical')) reasons.push('Unresolved confirmed critical advisory.');
  if (blockNewHighConfidenceHigh && findings.some(f => f.introducedByUpdate && f.confidence === 'high' && ['high', 'critical'].includes(f.severity))) reasons.push('New high-confidence, high-severity finding.');
  return reasons;
}

/** Create a frozen review plan. Blocked items cannot be authorized by selection alone. */
export async function plan(ids: string[], options: ListOptions = {}): Promise<UpdatePlan> {
  if (!ids.length) throw new Error('Select at least one skill');
  const inventory = await list(options);
  const selected = ids.map(id => selectSkill(inventory, id));
  if (new Set(selected.map(skill => skill.id)).size !== selected.length) throw new Error('A skill was selected more than once');
  const config = await loadConfig({ cwd: options.cwd, home: options.home });
  const policy = { protectModified: config.updates?.protectModified ?? true, blockNewHighConfidenceHigh: config.security?.blockNewHighConfidenceHigh ?? true, blockUnknownProvenance: config.security?.blockUnknownProvenance ?? true, builtin: config.security?.builtin ?? true, externalScanners: config.security?.externalScanners ?? [] };
  const items: UpdatePlanItem[] = []; const findings: SecurityFinding[] = [];
  for (const skill of selected) {
    const reasons: string[] = [];
    const provenance = provenanceFinding(skill); if (provenance) { findings.push(provenance); reasons.push('Recorded provenance changed and requires review.'); }
    if (skill.state !== 'tracked') reasons.push(`Installation state is ${skill.state}; a verified clean baseline is required.`);
    let candidate: ResolvedCandidate | undefined;
    let candidateFindings: SecurityFinding[] = [];
    if (skill.state === 'tracked') {
      try {
        candidate = await resolveCandidate(skill, { offline: options.offline ?? config.network?.offline, timeoutMs: config.network?.timeoutMs, cacheDir: options.cacheDir ?? defaultCacheDir(options.home) });
        if (policy.builtin) candidateFindings.push(...await scanCandidate(skill, candidate));
        if (!policy.builtin && !policy.externalScanners.length) reasons.push('No security scanner is enabled; security status is unknown.');
        if (policy.externalScanners.includes('snyk')) {
          try { candidateFindings.push(...await (await import('./snyk.js')).scanSnykCandidate(skill, candidate, options.offline ?? config.network?.offline ?? false)); }
          catch { reasons.push('Configured Snyk scanner did not complete; security status is unknown.'); }
        }
        findings.push(...candidateFindings);
      } catch (error) {
        if (error instanceof UnsafeCandidateError) findings.push({ id: `SEC008:${hash(`${skill.id}\0${error.file}`).slice(0, 12)}`, skillId: skill.id, severity: 'high', kind: 'static_rule', title: 'Unsafe candidate path or symlink', explanation: 'Candidate content contains an unsafe path or symlink and cannot be inspected safely.', source: 'builtin', confidence: 'high', introducedByUpdate: true, evidence: { file: error.file, ruleId: 'SEC008' } });
        reasons.push('Candidate resolution or security scan failed.');
      }
    }
    if (candidate && candidate.candidateDigest === skill.installedDigest) reasons.push('Candidate matches installed content.');
    reasons.push(...findingPolicyReasons(candidateFindings, policy.blockNewHighConfidenceHigh));
    items.push({ skillId: skill.id, installedDigest: skill.installedDigest, candidateDigest: candidate?.candidateDigest ?? '', ...(candidate ? { resolvedAt: candidate.resolvedAt, fromCache: candidate.fromCache } : {}), source: { ...skill.source, commit: candidate?.commit ?? null }, decision: reasons.length ? 'blocked' : 'selected', reasons });
  }
  return deepFreeze(UpdatePlanSchema.parse({ schemaVersion: 1, planId: randomUUID(), createdAt: new Date().toISOString(), items, findings, policyHash: `sha256:${hash(JSON.stringify(policy))}` }));
}

/** Retain the exact reviewed candidates and findings for the selected subset. */
export function selectPlan(review: UpdatePlan, ids: string[]): UpdatePlan {
  const selected = new Set(ids);
  if (!ids.length || selected.size !== ids.length) throw new Error('Select distinct eligible skills.');
  const items = review.items.filter(item => selected.has(item.skillId));
  if (items.length !== ids.length || items.some(item => item.decision !== 'selected')) throw new Error('Selection contains an ineligible skill.');
  return deepFreeze(UpdatePlanSchema.parse({ ...review, items, findings: review.findings.filter(finding => selected.has(finding.skillId)) }));
}

/** Check backend compatibility before presenting selectable or dry-run items. */
export async function screenPlan(review: UpdatePlan, inventory: Awaited<ReturnType<typeof list>>, backend: import('./transaction.js').UpdateBackend): Promise<UpdatePlan> {
  const items: UpdatePlanItem[] = [];
  for (const item of review.items) {
    if (item.decision !== 'selected') { items.push(item); continue; }
    const skill = inventory.find(value => value.id === item.skillId);
    let support: { supported: boolean; reason?: string };
    try { support = skill ? await backend.supports(item, skill) : { supported: false, reason: 'Installation no longer exists.' }; }
    catch { support = { supported: false, reason: 'Backend compatibility could not be verified.' }; }
    items.push(support.supported ? item : { ...item, decision: 'blocked', reasons: [...item.reasons, support.reason ?? 'Backend does not support this installation.'] });
  }
  return deepFreeze(UpdatePlanSchema.parse({ ...review, items }));
}
