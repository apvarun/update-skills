import { z } from 'zod';
import { toolVersion } from './version.js';
import type { SkillInstallation, Severity } from './index.js';

const SeverityCountsSchema = z.object({ critical: z.number().int().nonnegative(), high: z.number().int().nonnegative(), medium: z.number().int().nonnegative(), low: z.number().int().nonnegative(), info: z.number().int().nonnegative(), unknown: z.number().int().nonnegative() });
export const JsonReportSchema = z.looseObject({
  schemaVersion: z.literal(1), generatedAt: z.iso.datetime(),
  tool: z.object({ name: z.literal('update-skills'), version: z.string() }),
  command: z.string(), status: z.enum(['success', 'findings', 'unknown', 'error']),
  summary: z.object({ installed: z.number().int().nonnegative(), updatesAvailable: z.number().int().nonnegative(), modified: z.number().int().nonnegative(), blocked: z.number().int().nonnegative(), findingsBySeverity: SeverityCountsSchema }),
  skills: z.array(z.looseObject({ id: z.string(), name: z.string(), state: z.string(), updateStatus: z.enum(['update_available', 'up_to_date', 'unknown', 'unsupported']).nullable(), installedDigest: z.string(), candidateDigest: z.string().nullable(), candidateCommit: z.string().nullable(), resolvedAt: z.iso.datetime().nullable(), fromCache: z.boolean().nullable(), policyDecision: z.enum(['allow', 'block', 'unknown']).nullable(), findings: z.array(z.unknown()) })),
  errors: z.array(z.object({ code: z.string(), message: z.string() })), data: z.unknown()
});
export type JsonReport = z.infer<typeof JsonReportSchema>;
interface Candidate { skillId: string; status: 'update_available' | 'up_to_date' | 'unknown' | 'unsupported'; candidateDigest?: string; candidateCommit?: string; resolvedAt?: string; fromCache?: boolean; reason?: string }
interface Finding { skillId: string; severity: Severity }
interface Detail { skillId: string; decision?: 'selected' | 'blocked' | 'skipped'; status?: string }

const knownToken = /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b/g;
// Only a literal-looking value is hidden. Spaces, URLs and shell syntax end the
// match, and `name= command` is not matched, so redaction cannot conceal a command.
const assignedSecret = /((?:api[_-]?key|secret|password|token)["']?(?::[ \t]*["']?|[ \t]*=(?:[ \t]*["'])?))[A-Za-z0-9_+/=.-]{8,}/gi;
export function redactText(text: string): string {
  return text.replace(knownToken, '[REDACTED]').replace(assignedSecret, '$1[REDACTED]');
}
function clean(value: unknown): unknown {
  if (typeof value === 'string') return redactText(value);
  if (Array.isArray(value)) return value.map(clean);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, clean(item)]));
  return value;
}
function codeFor(command: string, message: string): string {
  if (/requires review|verified clean baseline|high-severity finding|critical advisory/i.test(message)) return 'POLICY_BLOCKED';
  if (/ambiguous|invalid|require|choose|duplicate|not found|unknown option|missing argument/i.test(message)) return 'INVALID_ARGUMENT';
  if (/unknown|source|provenance|resolution|offline|fetch|timed out/i.test(message)) return 'SOURCE_UNAVAILABLE';
  if (/blocked|modified|policy/i.test(message)) return 'POLICY_BLOCKED';
  if (/backend|scanner|unsupported/i.test(message)) return 'UNSUPPORTED';
  return command === 'update' ? 'UPDATE_FAILED' : 'INSPECTION_FAILED';
}
/** Construct a versioned report. Content is redacted before serialization. */
export function makeJsonReport(command: string, data: unknown, errors: string[] = [], inventory: SkillInstallation[] = []): JsonReport {
  const object = data && !Array.isArray(data) && typeof data === 'object' ? data as Record<string, unknown> : {};
  const candidates = (command === 'check' && Array.isArray(object.skills) ? object.skills : []) as Candidate[];
  const findings = (Array.isArray(object.findings) ? object.findings : (object.plan && typeof object.plan === 'object' && Array.isArray((object.plan as Record<string, unknown>).findings) ? (object.plan as Record<string, unknown>).findings : [])) as Finding[];
  const details = (Array.isArray(object.details) ? object.details : Array.isArray(object.results) ? object.results : []) as Detail[];
  const installations = command === 'list' && Array.isArray(data) ? data as SkillInstallation[] : inventory;
  const unknown = candidates.filter(candidate => candidate.status === 'unknown' || candidate.status === 'unsupported');
  const errorMessages = [...errors, ...unknown.filter(candidate => !errors.some(error => error.includes(candidate.skillId))).map(candidate => `${candidate.skillId}: ${candidate.reason ?? 'Source unavailable.'}`)];
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
  for (const finding of findings) if (finding.severity in counts) counts[finding.severity]++;
  const skills = installations.map(skill => {
    const candidate = candidates.find(item => item.skillId === skill.id);
    const detail = details.find(item => item.skillId === skill.id);
    const decision = detail?.decision === 'selected' || detail?.status === 'updated' ? 'allow' as const : detail?.decision === 'blocked' || detail?.status === 'blocked' ? 'block' as const : null;
    return { id: skill.id, name: skill.name, state: skill.state, updateStatus: candidate?.status ?? null, installedDigest: skill.installedDigest, candidateDigest: candidate?.candidateDigest ?? null, candidateCommit: candidate?.candidateCommit ?? null, resolvedAt: candidate?.resolvedAt ?? null, fromCache: candidate?.fromCache ?? null, policyDecision: decision, findings: findings.filter(item => item.skillId === skill.id) };
  }).sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  // An operation that was refused or failed is an error; `unknown` means a result could not be determined.
  const failed = command === 'error' || (data === null && errorMessages.length > 0) || details.some(detail => detail.status === 'failed' || detail.status === 'rolled_back' || detail.status === 'blocked');
  const report = { schemaVersion: 1 as const, generatedAt: new Date().toISOString(), tool: { name: 'update-skills' as const, version: toolVersion }, command,
    status: failed ? 'error' as const : errorMessages.length ? 'unknown' as const : findings.length || candidates.some(item => item.status === 'update_available') || (command === 'dedupe' && ((Array.isArray(object.groups) && object.groups.length > 0) || (Array.isArray(object.similar) && object.similar.length > 0) || (Array.isArray(object.tips) && object.tips.length > 0) || (Array.isArray(object.invalidMetadata) && object.invalidMetadata.length > 0))) ? 'findings' as const : 'success' as const,
    summary: { installed: installations.length, updatesAvailable: candidates.filter(item => item.status === 'update_available').length, modified: installations.filter(item => item.state === 'modified').length, blocked: details.filter(item => item.decision === 'blocked' || item.status === 'blocked').length, findingsBySeverity: counts },
    skills, errors: errorMessages.map(message => ({ code: codeFor(command, message), message })), data };
  return JsonReportSchema.parse(clean(report));
}
