import { promises as fs, constants } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';
import { digestSkill, manifest, type SkillInstallation, type SecurityFinding } from './index.js';

const exec = promisify(execFile);
const version = '0.5.17';
export class ScannerUnsupportedError extends Error {}
const hash = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
function childEnvironment(home?: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of ['PATH', 'PATHEXT', 'SYSTEMROOT', 'SystemRoot', 'WINDIR', 'LANG', 'LC_ALL', 'TZ', 'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'https_proxy', 'http_proxy', 'no_proxy', 'SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE']) if (process.env[key] !== undefined) env[key] = process.env[key];
  if (home) { env.HOME = home; env.USERPROFILE = home; env.XDG_CONFIG_HOME = path.join(home, 'config'); env.XDG_CACHE_HOME = path.join(home, 'cache'); env.TMPDIR = home; env.TMP = home; env.TEMP = home; if (process.env.SNYK_TOKEN) env.SNYK_TOKEN = process.env.SNYK_TOKEN; }
  env.PYTHONDONTWRITEBYTECODE = '1';
  return env;
}

async function locateScanner(): Promise<string> {
  const requested = process.env.UPDATE_SKILLS_SNYK_AGENT_SCAN;
  if (requested) { if (!path.isAbsolute(requested)) throw new ScannerUnsupportedError('Scanner path must be absolute.'); return fs.realpath(requested); }
  const extensions = process.platform === 'win32' ? (process.env.PATHEXT ?? '.EXE;.CMD;.BAT').split(';') : [''];
  for (const dir of (process.env.PATH ?? '').split(path.delimiter)) for (const ext of extensions) {
    const file = path.resolve(dir, `snyk-agent-scan${ext}`);
    try { await fs.access(file, constants.X_OK); return await fs.realpath(file); } catch { /* continue */ }
  }
  throw new ScannerUnsupportedError('Snyk Agent Scan is not installed.');
}
/** The 0.5.17 executable lacks --version, so verify its Python distribution and launcher. */
export async function probeSnykScanner(): Promise<{ executable: string; version: string }> {
  const executable = await locateScanner(); let python: string;
  if (process.platform === 'win32') python = path.join(path.dirname(executable), 'python.exe');
  else {
    const handle = await fs.open(executable, 'r'); const buffer = Buffer.alloc(512); let count: number;
    try { ({ bytesRead: count } = await handle.read(buffer, 0, buffer.length, 0)); } finally { await handle.close(); }
    const line = buffer.subarray(0, count).toString('utf8').split(/\r?\n/, 1)[0] ?? '';
    const match = /^#!\s*(\/[^\s]+python(?:\d+(?:\.\d+)?)?)\s*$/.exec(line);
    if (!match) throw new ScannerUnsupportedError('Scanner launcher does not expose a verifiable Python interpreter.');
    python = match[1]!;
  }
  const script = `import importlib.metadata as m, json, pathlib\nd=m.distribution('snyk-agent-scan')\nprint(json.dumps({'version':d.version,'launchers':[str(pathlib.Path(d.locate_file(p)).resolve()) for p in (d.files or []) if pathlib.PurePath(str(p)).name.lower() in ('snyk-agent-scan','snyk-agent-scan.exe')]}))`;
  try {
    const { stdout } = await exec(python, ['-I', '-c', script], { timeout: 5000, maxBuffer: 100_000, env: childEnvironment() });
    const info = z.object({ version: z.string(), launchers: z.array(z.string()) }).parse(JSON.parse(stdout));
    const normalized = (value: string) => process.platform === 'win32' ? value.toLowerCase() : value;
    if (info.version !== version || !info.launchers.some(file => normalized(path.resolve(file)) === normalized(path.resolve(executable)))) throw new Error('version');
    return { executable, version };
  } catch { throw new ScannerUnsupportedError(`Snyk Agent Scan ${version} with verifiable Python metadata is required.`); }
}

const Issue = z.object({ code: z.string().regex(/^[EWX]\d{3}$/), reference: z.tuple([z.number().int().nonnegative().nullable(), z.number().int().nonnegative().nullable()]).nullable().optional() }).passthrough();
const Server = z.object({ server: z.object({ type: z.literal('skill'), path: z.string() }).passthrough(), error: z.null().optional(), signature: z.object({ prompts: z.array(z.object({ name: z.string() }).passthrough()).optional() }).passthrough().nullable().optional() }).passthrough();
const ScanPath = z.object({ error: z.null().optional(), servers: z.array(Server).length(1), issues: z.array(Issue) }).passthrough();
/** Parse only the documented v0.5.17 envelope; never retain scanner-provided content. */
export async function parseSnykResponse(raw: string, skill: SkillInstallation, stagedDir: string, allowedFiles: Set<string>): Promise<SecurityFinding[]> {
  const parsed = z.record(z.string(), ScanPath).parse(JSON.parse(raw)); const paths = Object.values(parsed);
  if (paths.length !== 1) throw new Error('Unexpected scanner result count.');
  const entry = paths[0]!; const server = entry.servers[0]!;
  if (await fs.realpath(server.server.path) !== await fs.realpath(stagedDir)) throw new Error('Scanner returned an unexpected target.');
  const findings: SecurityFinding[] = [];
  for (const [index, issue] of entry.issues.entries()) {
    if (issue.code.startsWith('X')) throw new Error('Scanner reported an operational failure.');
    if (issue.reference?.[0] !== null && issue.reference?.[0] !== undefined && issue.reference[0] !== 0) throw new Error('Scanner reported an invalid reference.');
    const entityIndex = issue.reference?.[1]; const file = entityIndex === null || entityIndex === undefined ? undefined : server.signature?.prompts?.[entityIndex]?.name;
    if (file !== undefined && !allowedFiles.has(file)) throw new Error('Scanner reported an unexpected file.');
    findings.push({ id: `SNYK:${hash(`${skill.id}\0${issue.code}\0${file ?? ''}\0${index}`).slice(0, 16)}`, skillId: skill.id, severity: issue.code.startsWith('E') ? 'high' : 'medium', kind: 'external_scanner', title: `Snyk Agent Scan ${issue.code}`, explanation: 'The opt-in scanner reported a heuristic issue. Review the referenced skill in context; this is not a confirmed advisory.', source: `snyk-agent-scan@${version}`, confidence: 'medium', introducedByUpdate: null, evidence: { ...(file ? { file } : {}), ruleId: issue.code } });
  }
  return findings;
}

export async function installedFiles(skill: SkillInstallation): Promise<Map<string, Buffer>> {
  const files = new Map<string, Buffer>();
  for (const file of await manifest(skill.canonicalPath)) {
    const bytes = await fs.readFile(path.join(skill.canonicalPath, ...file.path.split('/')));
    if (hash(bytes) !== file.digest) throw new Error('Installation changed during scanner preparation.');
    files.set(file.path, bytes);
  }
  if (await digestSkill(skill.canonicalPath) !== skill.installedDigest) throw new Error('Installation changed during scanner preparation.');
  return files;
}
/** Scan only a disposable copy of a skill. The optional analysis URL is used by integration tests. */
export async function scanSnykFiles(scanner: { executable: string }, skill: SkillInstallation, files: Map<string, Buffer>, options: { analysisUrl?: string } = {}): Promise<SecurityFinding[]> {
  if (!files.has('SKILL.md')) throw new Error('Skill has no SKILL.md.');
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'update-skills-snyk-')); const staged = path.join(tmp, 'skill');
  try {
    await fs.mkdir(staged);
    for (const [name, bytes] of files) {
      const parts = name.split('/'); if (parts.some(part => !part || part === '.' || part === '..' || part.includes('\\'))) throw new Error('Unsafe scanner input path.');
      const file = path.join(staged, ...parts); await fs.mkdir(path.dirname(file), { recursive: true }); await fs.writeFile(file, bytes, { flag: 'wx', mode: 0o600 });
    }
    const args = ['scan', '--json', path.join(staged, 'SKILL.md'), '--storage-file', path.join(tmp, 'state.json'), ...(options.analysisUrl ? ['--analysis-url', options.analysisUrl] : [])];
    const env = childEnvironment(tmp);
    const result = await exec(scanner.executable, args, { cwd: tmp, env, timeout: 120000, maxBuffer: 5_000_000 });
    return await parseSnykResponse(result.stdout, skill, staged, new Set(files.keys()));
  } finally { await fs.rm(tmp, { recursive: true, force: true }); }
}

/** Scan the exact resolved candidate and compare it with the verified installation. */
export async function scanSnykCandidate(skill: SkillInstallation, candidate: import('./sources.js').ResolvedCandidate, offline: boolean): Promise<SecurityFinding[]> {
  if (offline) throw new Error('Snyk analysis is unavailable in offline mode.');
  const scanner = await probeSnykScanner();
  if (!process.env.SNYK_TOKEN) throw new Error('SNYK_TOKEN is required for the opt-in scanner.');
  const previous = await scanSnykFiles(scanner, skill, await installedFiles(skill));
  const findings = await scanSnykFiles(scanner, skill, candidate.files);
  const keys = new Set(previous.map(f => `${f.evidence?.ruleId ?? ''}\0${f.evidence?.file ?? ''}`));
  for (const finding of findings) finding.introducedByUpdate = keys.has(`${finding.evidence?.ruleId ?? ''}\0${finding.evidence?.file ?? ''}`) ? null : true;
  return findings;
}

export async function auditSnyk(skills: SkillInstallation[], options: { changed: boolean; offline: boolean; timeoutMs?: number; cacheDir?: string }): Promise<import('./index.js').AuditReport> {
  if (options.offline) return { findings: [], errors: ['Snyk analysis is unavailable in offline mode.'], scannerStatus: 'unknown', scannerFailure: 'offline' };
  const blocked = options.changed ? skills.filter(skill => skill.provenanceChanged) : [];
  const eligible = options.changed ? skills.filter(skill => !skill.provenanceChanged) : skills;
  const provenanceErrors = blocked.map(skill => `Cannot resolve ${skill.id}: provenance changed.`);
  if (blocked.length && !eligible.length) return { findings: [], errors: provenanceErrors, scannerStatus: 'unknown', scannerFailure: 'failed' };
  let scanner: Awaited<ReturnType<typeof probeSnykScanner>>;
  try { scanner = await probeSnykScanner(); }
  catch (error) { return { findings: [], errors: [error instanceof ScannerUnsupportedError ? error.message : 'Snyk scanner version could not be verified.'], scannerStatus: 'unknown', scannerFailure: 'unsupported' }; }
  if (!process.env.SNYK_TOKEN) return { findings: [], errors: ['SNYK_TOKEN is required for the opt-in scanner.'], scannerStatus: 'unknown', scannerFailure: 'failed' };
  const findings: SecurityFinding[] = []; const errors: string[] = [...provenanceErrors];
  for (const skill of eligible) {
    try {
      if (skill.state === 'unsupported') throw new Error('Unsupported content.');
      const current = await installedFiles(skill);
      if (!options.changed) findings.push(...await scanSnykFiles(scanner, skill, current));
      else {
        const { resolveCandidate } = await import('./sources.js');
        const candidate = await resolveCandidate(skill, { offline: false, timeoutMs: options.timeoutMs, cacheDir: options.cacheDir });
        if (!candidate.changedFiles.length) continue;
        const previous = await scanSnykFiles(scanner, skill, current);
        const candidateFindings = await scanSnykFiles(scanner, skill, candidate.files);
        const keys = new Set(previous.map(finding => `${finding.evidence?.ruleId ?? ''}\0${finding.evidence?.file ?? ''}`));
        for (const finding of candidateFindings) {
          finding.introducedByUpdate = keys.has(`${finding.evidence?.ruleId ?? ''}\0${finding.evidence?.file ?? ''}`) ? null : true;
          findings.push(finding);
        }
      }
    } catch { errors.push(`Snyk scan could not be completed for ${skill.id}.`); }
  }
  return { findings, errors, scannerStatus: errors.length ? 'unknown' : 'complete', ...(errors.length ? { scannerFailure: 'failed' as const } : {}) };
}
