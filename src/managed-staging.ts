import { promises as fs } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';
import { digestSkill, manifest, type SkillInstallation } from './index.js';
import type { UpdatePlanItem } from './plan.js';

const SourceResult = z.object({ source: z.object({ commit: z.string().optional() }).passthrough(), installed: z.array(z.object({ path: z.string(), canonicalPath: z.string().optional() }).passthrough()), skipped: z.array(z.unknown()), failed: z.array(z.unknown()) }).passthrough();
function skillEntryPath(value: unknown, name: string): string[] {
  const matches: string[][] = []; let visited = 0;
  function visit(node: unknown, current: string[]): void {
    if (++visited > 100_000 || current.length > 50) throw new Error('Project lockfile exceeds structural limits.');
    if (!node || typeof node !== 'object' || Array.isArray(node)) return;
    for (const [key, child] of Object.entries(node as Record<string, unknown>)) {
      const next = [...current, key];
      if (key === name && next.length >= 2 && child && typeof child === 'object' && !Array.isArray(child)) matches.push(next);
      visit(child, next);
    }
  }
  visit(value, []);
  if (matches.length !== 1) throw new Error('Could not uniquely identify the skill lock entry.');
  return matches[0]!;
}
function unrelatedChange(before: unknown, after: unknown, entryPath: string[], current: string[] = []): boolean {
  if (JSON.stringify(before) === JSON.stringify(after)) return false;
  if (current.length >= entryPath.length && entryPath.every((part, index) => current[index] === part)) return false;
  if (!before || !after || typeof before !== 'object' || typeof after !== 'object' || Array.isArray(before) || Array.isArray(after)) return true;
  const a = before as Record<string, unknown>; const b = after as Record<string, unknown>;
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].some(key => unrelatedChange(a[key], b[key], entryPath, [...current, key]));
}
async function totalBytes(dir: string): Promise<number> {
  let total = 0;
  try {
    for (const item of await fs.readdir(dir, { withFileTypes: true })) {
      const file = path.join(dir, item.name);
      try { if (item.isDirectory()) total += await totalBytes(file); else if (item.isFile()) total += (await fs.stat(file)).size; }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
      if (total > 100_000_000) break;
    }
  } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
  return total;
}
/** Run the public, pinned skills API in a disposable project and inspect its lock output. */
export async function stageManagedProject(skill: SkillInstallation, item: UpdatePlanItem, lockData: Buffer, mode: 'copy' | 'symlink'): Promise<{ files: Map<string, Buffer>; lockData: Buffer }> {
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(skill.name) || !item.source.uri || !item.source.ref || !item.source.commit || lockData.length > 10_000_000) throw new Error('Unsupported managed installation.');
  if (!/^https?:\/\//i.test(item.source.uri) && !/^ssh:\/\//i.test(item.source.uri) && !/^git@[A-Za-z0-9.-]+:/.test(item.source.uri)) throw new Error('Managed staging requires a Git remote.');
  let previous: unknown; try { previous = JSON.parse(lockData.toString('utf8')); } catch { throw new Error('Invalid project lockfile.'); }
  const entryPath = skillEntryPath(previous, skill.name);
  const require = createRequire(import.meta.url); const sdkUrl = pathToFileURL(require.resolve('skills')).href;
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'update-skills-managed-'));
  const project = path.join(tmp, 'project'); const home = path.join(tmp, 'home'); const scratch = path.join(tmp, 'scratch');
  const controller = new AbortController(); let scanning: Promise<void> | undefined; let exceeded = false;
  try {
    await Promise.all([fs.mkdir(project), fs.mkdir(home), fs.mkdir(scratch)]);
    await fs.writeFile(path.join(project, 'skills-lock.json'), lockData, { flag: 'wx', mode: 0o600 });
    const script = `const sdk = await import(process.argv[1]); if (sdk.version !== '1.8.1') throw new Error('version'); const result = await sdk.installSkills(process.argv[2], {cwd: process.argv[3], ref: process.argv[4], skills: [process.argv[5]], agents: ['claude-code'], scope: 'project', mode: process.argv[6], telemetry: false, duplicates: 'error', symlinks: 'reject', fullDepth: true}); process.stdout.write(JSON.stringify(result));`;
    const env = { ...process.env, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), XDG_CACHE_HOME: path.join(home, '.cache'), TMPDIR: scratch, TMP: scratch, TEMP: scratch, DISABLE_TELEMETRY: '1', DO_NOT_TRACK: '1', GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null' };
    const monitor = setInterval(() => { if (scanning) return; scanning = totalBytes(tmp).then(size => { if (size > 100_000_000) { exceeded = true; controller.abort(); } }).catch(() => controller.abort()).finally(() => { scanning = undefined; }); }, 100);
    let stdout: string;
    try { ({ stdout } = await promisify(execFile)(process.execPath, ['--input-type=module', '-e', script, sdkUrl, item.source.uri, project, item.source.ref, skill.name, mode], { env, timeout: 30000, maxBuffer: 1_000_000, signal: controller.signal })); }
    catch { throw new Error(exceeded ? 'Managed staging exceeded its size limit.' : 'Managed staging failed or timed out.'); }
    finally { clearInterval(monitor); await scanning; }
    if (await totalBytes(tmp) > 100_000_000) throw new Error('Managed staging exceeded its size limit.');
    const result = SourceResult.parse(JSON.parse(stdout));
    if (result.source.commit !== item.source.commit || result.failed.length || result.skipped.length || result.installed.length !== 1) throw new Error('Managed backend did not install exactly the reviewed commit.');
    const staged = path.resolve(result.installed[0]!.canonicalPath ?? result.installed[0]!.path);
    const relative = path.relative(project, staged);
    if (!relative || relative.startsWith(`..${path.sep}`) || relative === '..' || path.isAbsolute(relative)) throw new Error('Managed backend returned a path outside staging.');
    if (await digestSkill(staged) !== item.candidateDigest) throw new Error('Managed backend content differs from the reviewed candidate.');
    const outputLock = await fs.readFile(path.join(project, 'skills-lock.json'));
    if (outputLock.length > 10_000_000 || unrelatedChange(previous, JSON.parse(outputLock.toString('utf8')), entryPath)) throw new Error('Managed backend changed unrelated lock metadata.');
    const files = new Map<string, Buffer>(); for (const file of await manifest(staged)) files.set(file.path, await fs.readFile(path.join(staged, ...file.path.split('/'))));
    return { files, lockData: outputLock };
  } finally { await fs.rm(tmp, { recursive: true, force: true }); }
}
