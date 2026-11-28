import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { Log, Result, ReportingDescriptor, Notification } from 'sarif';
import type { AuditReport, SecurityFinding, SkillInstallation } from './index.js';
import { redactText } from './report.js';
import { toolVersion } from './version.js';

const schema = 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json';
function ruleId(finding: SecurityFinding): string { return finding.kind === 'external_scanner' ? `SNYK-${finding.evidence?.ruleId ?? 'UNKNOWN'}` : finding.evidence?.ruleId ?? finding.id; }
function severity(finding: SecurityFinding): 'error' | 'warning' | 'note' {
  if (finding.kind === 'confirmed_advisory' && finding.severity === 'critical') return 'error';
  return ['critical', 'high', 'medium'].includes(finding.severity) ? 'warning' : 'note';
}
function location(finding: SecurityFinding, skill: SkillInstallation | undefined, changed: boolean): Result['locations'] {
  const file = finding.evidence?.file;
  if (!skill || !file || file.includes('\\') || file.startsWith('/') || file.split('/').some(part => !part || part === '.' || part === '..')) return undefined;
  const cleanFile = redactText(file); let uri: string;
  if (changed) uri = `update-skills-candidate://${encodeURIComponent(skill.id.replace(/^skill:/, ''))}/${cleanFile.split('/').map(encodeURIComponent).join('/')}`;
  else {
    const root = path.resolve(skill.canonicalPath); const resolved = path.resolve(root, ...cleanFile.split('/')); const relative = path.relative(root, resolved);
    if (!relative || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return undefined;
    uri = pathToFileURL(redactText(resolved)).href;
  }
  const line = finding.evidence?.line;
  return [{ physicalLocation: { artifactLocation: { uri }, ...(line && Number.isInteger(line) && line > 0 ? { region: { startLine: line } } : {}) } }];
}
/** Translate audit results to SARIF without including skill contents or claiming heuristics are advisories. */
export function toSarif(report: AuditReport, skills: SkillInstallation[], options: { changed?: boolean } = {}): Log {
  const compare = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
  const ordered = [...report.findings].sort((a, b) => compare(ruleId(a), ruleId(b)) || compare(a.skillId, b.skillId) || compare(a.id, b.id));
  const ruleMap = new Map<string, ReportingDescriptor>();
  const results: Result[] = ordered.map(finding => {
    const id = ruleId(finding);
    if (!ruleMap.has(id)) ruleMap.set(id, { id, shortDescription: { text: redactText(finding.title) }, fullDescription: { text: redactText(finding.explanation) }, defaultConfiguration: { level: severity(finding) } });
    const locations = location(finding, skills.find(skill => skill.id === finding.skillId), !!options.changed);
    return { ruleId: id, level: severity(finding), message: { text: redactText(finding.explanation) }, ...(locations ? { locations } : {}), partialFingerprints: { 'update-skills/v1': finding.id }, properties: { skillId: finding.skillId, severity: finding.severity, kind: finding.kind, confidence: finding.confidence, source: finding.source, introducedByUpdate: finding.introducedByUpdate } };
  });
  const notifications: Notification[] = report.errors.map(error => ({ level: 'error', message: { text: redactText(error) } }));
  return { $schema: schema, version: '2.1.0', runs: [{ tool: { driver: { name: 'update-skills', version: toolVersion, rules: [...ruleMap.values()] } }, results, invocations: [{ executionSuccessful: report.scannerStatus === 'complete', ...(notifications.length ? { toolExecutionNotifications: notifications } : {}) }] }], properties: { status: report.scannerStatus === 'unknown' ? 'unknown' : results.length ? 'findings' : 'success', errors: report.errors.map(redactText), schemaVersion: 1, candidateLocations: !!options.changed } };
}
