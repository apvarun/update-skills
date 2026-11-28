import { promises as fs, constants } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { loadConfig } from './config.js';
import { probeSkillsBackend } from './skills-backend.js';
import { defaultStateDir, unfinishedUpdates } from './state.js';
import type { ListOptions } from './index.js';

const exec = promisify(execFile);
export interface DoctorReport {
  node: { version: string; supported: boolean };
  git: { version: string | null; available: boolean };
  backend: { version: string | null; supported: boolean };
  scanners: { builtin: 'available'; snyk: 'available' | 'unavailable'; snykVersion: string | null };
  paths: { path: string; scope: 'project' | 'global' | 'custom'; status: 'writable' | 'not_writable' | 'missing' | 'broken_symlink' | 'not_directory' | 'unknown'; resolvedPath: string | null }[];
  unfinishedUpdates: { operationId: string; skillId: string; canonicalPath: string }[];
  errors: string[];
}
export async function doctor(options: ListOptions = {}): Promise<DoctorReport> {
  const cwd = path.resolve(options.cwd ?? process.cwd()); const home = path.resolve(options.home ?? os.homedir());
  const config = await loadConfig({ cwd, home });
  const project = options.project ?? (options.global ? false : config.discovery?.project ?? true);
  const global = options.global ?? (options.project ? false : config.discovery?.global ?? true);
  const roots: { path: string; scope: 'project' | 'global' | 'custom' }[] = [];
  for (const agent of ['agents', 'claude', 'codex', 'cursor']) {
    if (project) roots.push({ path: path.join(cwd, `.${agent}`, 'skills'), scope: 'project' });
    if (global) roots.push({ path: path.join(home, `.${agent}`, 'skills'), scope: 'global' });
  }
  for (const extra of options.extraPaths ?? config.discovery?.extraPaths ?? []) roots.push({ path: path.resolve(cwd, extra), scope: 'custom' });
  const paths: DoctorReport['paths'] = [];
  for (const root of roots) {
    try {
      const entry = await fs.lstat(root.path);
      let real: string;
      try { real = await fs.realpath(root.path); }
      catch (error) { if (entry.isSymbolicLink() && (error as NodeJS.ErrnoException).code === 'ENOENT') { paths.push({ ...root, status: 'broken_symlink', resolvedPath: null }); continue; } throw error; }
      if (!(await fs.stat(real)).isDirectory()) { paths.push({ ...root, status: 'not_directory', resolvedPath: real }); continue; }
      try { await fs.access(real, constants.R_OK | constants.W_OK | constants.X_OK); paths.push({ ...root, status: 'writable', resolvedPath: real }); }
      catch (error) { if (['EACCES', 'EPERM'].includes((error as NodeJS.ErrnoException).code ?? '')) paths.push({ ...root, status: 'not_writable', resolvedPath: real }); else throw error; }
    } catch (error) { paths.push({ ...root, status: (error as NodeJS.ErrnoException).code === 'ENOENT' ? 'missing' : 'unknown', resolvedPath: null }); }
  }
  const runVersion = async (command: string): Promise<string | null> => {
    try { return (await exec(command, ['--version'], { timeout: 3000, maxBuffer: 100_000, env: { ...process.env, DISABLE_TELEMETRY: '1', DO_NOT_TRACK: '1' } })).stdout.trim().split(/\r?\n/)[0] || null; }
    catch { return null; }
  };
  const findSnyk = async () => {
    const extensions = process.platform === 'win32' ? (process.env.PATHEXT ?? '.EXE;.CMD;.BAT').split(';') : [''];
    for (const dir of (process.env.PATH ?? '').split(path.delimiter)) for (const extension of extensions) {
      try { await fs.access(path.join(dir, `snyk-agent-scan${extension}`), constants.X_OK); return true; } catch { /* keep looking */ }
    }
    return false;
  };
  // Doctor discovers the optional scanner without invoking it; scanning remains opt-in.
  const [gitVersion, snykAvailable, backend] = await Promise.all([runVersion('git'), findSnyk(), probeSkillsBackend().then(result => result.version).catch(() => null)]);
  const parts = process.versions.node.split('.').map(Number); const supported = (parts[0] ?? 0) > 22 || ((parts[0] ?? 0) === 22 && ((parts[1] ?? 0) > 20 || ((parts[1] ?? 0) === 20 && (parts[2] ?? 0) >= 0)));
  let unfinished: DoctorReport['unfinishedUpdates'] = []; let logError: string | null = null;
  try { unfinished = (await unfinishedUpdates(path.resolve(options.stateDir ?? defaultStateDir(home)))).map(({ operationId, skillId, canonicalPath }) => ({ operationId, skillId, canonicalPath })); }
  catch (error) { logError = error instanceof Error ? error.message : 'Operation log could not be read.'; }
  const errors = [logError, ...unfinished.map(item => `An update of ${item.canonicalPath} did not finish. Run: update-skills recover ${item.operationId} ${item.skillId}`), !supported ? 'Node.js 22.20.0 or newer is required.' : null, !gitVersion ? 'Git is unavailable.' : null, !backend ? 'Pinned skills backend is unavailable or incompatible.' : null, ...paths.filter(item => ['not_writable', 'broken_symlink', 'not_directory', 'unknown'].includes(item.status)).map(item => `Discovery path ${item.path}: ${item.status}.`)].filter((item): item is string => item !== null);
  return { node: { version: process.version, supported }, git: { version: gitVersion, available: !!gitVersion }, backend: { version: backend, supported: !!backend }, scanners: { builtin: 'available', snyk: snykAvailable ? 'available' : 'unavailable', snykVersion: null }, paths, unfinishedUpdates: unfinished, errors };
}
