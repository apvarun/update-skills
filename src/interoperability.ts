import { promises as fs } from 'node:fs';
import { execFile } from 'node:child_process';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';
import type { SkillInstallation, SourceRef } from './index.js';

const PublicEntry = z.object({ name: z.string(), path: z.string(), scope: z.enum(['project', 'global']), source: z.string().optional() }).passthrough();
interface SourcesResult { sources: Map<string, SourceRef>; managedPaths: Set<string>; ambiguousNames: Set<string>; status: 'absent' | 'available' | 'unknown' }
const empty = (status: SourcesResult['status']): SourcesResult => ({ sources: new Map(), managedPaths: new Set(), ambiguousNames: new Set(), status });
function sourceRef(value: string, cwd: string): SourceRef | null {
  if (path.isAbsolute(value) || value.startsWith('./') || value.startsWith('../')) return { provider: 'local', uri: path.resolve(cwd, value), ref: null, commit: null, relativePath: null };
  if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(value)) return { provider: 'github', uri: `https://github.com/${value.replace(/\.git$/, '')}.git`, ref: null, commit: null, relativePath: null };
  if (/^git@[A-Za-z0-9.-]+:[A-Za-z0-9_./-]+$/.test(value)) return { provider: 'git', uri: value, ref: null, commit: null, relativePath: null };
  try {
    const url = new URL(value);
    if (!['https:', 'http:', 'ssh:'].includes(url.protocol) || (url.protocol !== 'ssh:' && url.username) || url.password || url.search || url.hash) return null;
    return { provider: url.hostname.toLowerCase() === 'github.com' ? 'github' : 'git', uri: value, ref: null, commit: null, relativePath: null };
  } catch { return null; }
}
async function mapEntries(data: unknown, cwd: string, inventory: SkillInstallation[]): Promise<SourcesResult> {
  const parsed = z.array(PublicEntry).safeParse(data); if (!parsed.success) return empty('unknown');
  const result = empty('available'); const observations = new Map<string, SourceRef[]>(); const pathsByName = new Map<string, Set<string>>();
  for (const entry of parsed.data) {
    let canonical: string; try { canonical = await fs.realpath(entry.path); } catch { continue; }
    const paths = pathsByName.get(entry.name) ?? new Set<string>(); paths.add(canonical); pathsByName.set(entry.name, paths);
    if (entry.source === undefined) continue;
    const matches = inventory.filter(skill => skill.canonicalPath === canonical && skill.name === entry.name);
    if (matches.length !== 1) continue;
    // Even an unsupported or ambiguous source means the lock may own the path.
    result.managedPaths.add(canonical);
    if (inventory.filter(skill => skill.name === entry.name).length !== 1) continue;
    const source = sourceRef(entry.source, cwd); if (!source) continue;
    observations.set(canonical, [...(observations.get(canonical) ?? []), source]);
  }
  for (const [name, paths] of pathsByName) if (paths.size > 1) result.ambiguousNames.add(name);
  for (const [canonical, values] of observations) if (new Set(values.map(value => JSON.stringify(value))).size === 1) result.sources.set(canonical, values[0]!);
  return result;
}
/** The pinned public skills SDK reports source strings, but not baseline or subtree. */
export async function readSkillsSources(cwd: string, inventory: SkillInstallation[]): Promise<SourcesResult> {
  let lockPresent = false;
  try {
    const lock = await fs.lstat(path.join(cwd, 'skills-lock.json')); lockPresent = true;
    if (!lock.isFile() || lock.size > 10_000_000) return empty('unknown');
    const sdk = await import('skills'); if (sdk.version !== '1.8.1') return empty('unknown');
    const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), 5000);
    let listed; let warned = false;
    try { listed = await sdk.listSkills({ cwd, scope: 'project', signal: controller.signal, config: { telemetry: false }, onWarning: () => { warned = true; } }); }
    finally { clearTimeout(timer); }
    return warned ? empty('unknown') : mapEntries(listed.skills, cwd, inventory);
  } catch (error) { return empty(!lockPresent && (error as NodeJS.ErrnoException).code === 'ENOENT' ? 'absent' : 'unknown'); }
}

/** The pinned backend uses XDG_STATE_HOME for the current user's global lock. */
export function globalSkillsLockPath(home: string): string {
  const customHome = path.resolve(home) !== path.resolve(os.homedir());
  return !customHome && process.env.XDG_STATE_HOME ? path.join(path.resolve(process.env.XDG_STATE_HOME), 'skills', '.skill-lock.json') : path.join(home, '.agents', '.skill-lock.json');
}
/** Query global inventory in a subprocess so an explicit home never reads another user's paths. */
export async function readGlobalSkillsSources(home: string, cwd: string, inventory: SkillInstallation[]): Promise<SourcesResult> {
  try {
    let lockedNames = new Set<string>();
    try {
      const file = globalSkillsLockPath(home); const stat = await fs.lstat(file);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 10_000_000) return empty('unknown');
      const content = await fs.readFile(file);
      if (content.length > 10_000_000) return empty('unknown');
      const lock = z.object({ version: z.literal(3), skills: z.record(z.string(), z.unknown()) }).passthrough().safeParse(JSON.parse(content.toString('utf8')));
      if (!lock.success) return empty('unknown');
      lockedNames = new Set(Object.keys(lock.data.skills));
    } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') return empty('unknown'); }
    const require = createRequire(import.meta.url); const sdkUrl = pathToFileURL(require.resolve('skills')).href;
    const script = `const sdk = await import(process.argv[1]); let warned = false; if (sdk.version !== '1.8.1') throw new Error('version'); const result = await sdk.listSkills({cwd: process.argv[2], scope: 'global', config: {telemetry: false}, onWarning: () => { warned = true; }}); process.stdout.write(JSON.stringify({warned, skills: result.skills}));`;
    const customHome = path.resolve(home) !== path.resolve(os.homedir());
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: home, USERPROFILE: home, DISABLE_TELEMETRY: '1', DO_NOT_TRACK: '1', ...(customHome ? { XDG_CONFIG_HOME: path.join(home, '.config'), XDG_CACHE_HOME: path.join(home, '.cache') } : {}) };
    if (customHome) delete env.XDG_STATE_HOME;
    const output = await promisify(execFile)(process.execPath, ['--input-type=module', '-e', script, sdkUrl, cwd], { env, timeout: 5000, maxBuffer: 5_000_000 });
    const parsed = z.object({ warned: z.boolean(), skills: z.unknown() }).parse(JSON.parse(output.stdout));
    if (parsed.warned) return empty('unknown');
    const result = await mapEntries(parsed.skills, cwd, inventory);
    // A malformed or unsupported source must not turn a locked installation into an unmanaged one.
    for (const skill of inventory) if (skill.scope === 'global' && lockedNames.has(skill.name)) result.managedPaths.add(skill.canonicalPath);
    return result;
  } catch { return empty('unknown'); }
}
