import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createRequire } from 'node:module';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { digestSkill, manifest, type SkillInstallation } from './index.js';
import type { ResolvedCandidate } from './sources.js';

const exec = promisify(execFile);
const require = createRequire(import.meta.url);
const supportedVersion = '1.8.1';

/** Resolve and version-check only the bundled, pinned CLI. Never download at runtime. */
export async function probeSkillsBackend(): Promise<{ version: string; cli: string }> {
  const pkg = require('skills/package.json') as { version?: unknown };
  if (pkg.version !== supportedVersion) throw new Error(`Unsupported skills CLI version; expected ${supportedVersion}.`);
  const cli = require.resolve('skills/bin/cli.mjs');
  const output = await exec(process.execPath, [cli, '--version'], { timeout: 5000, maxBuffer: 100_000, env: { ...process.env, DISABLE_TELEMETRY: '1', DO_NOT_TRACK: '1' } });
  if (output.stdout.trim() !== supportedVersion) throw new Error('The skills CLI reported an incompatible version.');
  return { version: supportedVersion, cli };
}

/**
 * Exercise the documented add command entirely in temporary storage and verify
 * the staged output before it can be considered for installation.
 */
export async function stageWithSkills(skill: SkillInstallation, candidate: ResolvedCandidate): Promise<Map<string, Buffer>> {
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(skill.name)) throw new Error('Skill name is not supported by the skills backend.');
  const { cli } = await probeSkillsBackend();
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'update-skills-backend-'));
  try {
    const source = path.join(tmp, 'source'); const project = path.join(tmp, 'project'); const home = path.join(tmp, 'home');
    await Promise.all([fs.mkdir(source), fs.mkdir(project), fs.mkdir(home)]);
    for (const [name, content] of candidate.files) {
      const parts = name.split('/');
      if (parts.some(part => !part || part === '.' || part === '..' || part.includes('\\'))) throw new Error('Unsafe candidate path');
      const destination = path.join(source, ...parts);
      await fs.mkdir(path.dirname(destination), { recursive: true });
      const executable = candidate.executableFiles.includes(name);
      await fs.writeFile(destination, content, { flag: 'wx', mode: executable ? 0o755 : 0o644 });
      if (executable && process.platform !== 'win32') await fs.chmod(destination, 0o755);
    }
    await exec(process.execPath, [cli, 'add', source, '--agent', 'claude-code', '--skill', skill.name, '--copy', '--yes', '--json'], {
      cwd: project, timeout: 30000, maxBuffer: 1_000_000,
      env: { ...process.env, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, 'config'), XDG_CACHE_HOME: path.join(home, 'cache'), DISABLE_TELEMETRY: '1', DO_NOT_TRACK: '1', GIT_TERMINAL_PROMPT: '0' }
    });
    const staged = path.join(project, '.claude', 'skills', skill.name);
    if (await digestSkill(staged) !== candidate.candidateDigest) throw new Error('Backend output differs from reviewed candidate.');
    const files = new Map<string, Buffer>();
    for (const file of await manifest(staged)) files.set(file.path, await fs.readFile(path.join(staged, ...file.path.split('/'))));
    return files;
  } finally { await fs.rm(tmp, { recursive: true, force: true }); }
}

/** Create the verified backend used by the SDK and CLI transaction runner. */
export function createSkillsBackend(options: import('./index.js').ListOptions = {}): import('./transaction.js').UpdateBackend {
  return {
    id: `skills-cli@${supportedVersion}`,
    async supports(item, skill) {
      if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(skill.name)) return { supported: false, reason: 'Skill name is unsupported by the backend.' };
      const home = path.resolve(options.home ?? os.homedir());
      const globalRoots = ['agents', 'claude', 'codex', 'cursor'].map(agent => path.join(home, `.${agent}`, 'skills'));
      const under = (file: string, root: string) => { const relative = path.relative(root, file); return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative)); };
      const globalRelevant = skill.scope === 'global' || [skill.canonicalPath, ...skill.aliases].some(file => globalRoots.some(root => under(file, root)));
      try {
        const { readSkillsSources, readGlobalSkillsSources } = await import('./interoperability.js');
        const upstream = await readSkillsSources(path.resolve(options.cwd ?? process.cwd()), [skill]);
        if (upstream.status === 'unknown') return { supported: false, reason: 'Skills lockfile status could not be verified.' };
        if (upstream.managedPaths.has(skill.canonicalPath)) return { supported: false, reason: 'This installation is managed by a skills lockfile; updating that metadata is not yet supported.' };
        if (globalRelevant) {
          const global = await readGlobalSkillsSources(home, path.resolve(options.cwd ?? process.cwd()), [skill]);
          if (global.status === 'unknown') return { supported: false, reason: 'Global skills lockfile status could not be verified.' };
          if (global.managedPaths.has(skill.canonicalPath)) return { supported: false, reason: 'This installation is managed by a global skills lockfile; updating that metadata is not yet supported.' };
        }
        await probeSkillsBackend();
        if (!item.source.commit) return { supported: false, reason: 'A reviewed commit is required.' };
        const { resolveCandidate } = await import('./sources.js');
        const { loadConfig } = await import('./config.js');
        const config = await loadConfig({ cwd: options.cwd, home: options.home });
        const candidate = await resolveCandidate({ ...skill, source: { ...item.source, ref: item.source.commit } }, { offline: config.network?.offline, timeoutMs: config.network?.timeoutMs });
        if (candidate.commit !== item.source.commit || candidate.candidateDigest !== item.candidateDigest) return { supported: false, reason: 'The approved candidate is unavailable or changed.' };
        if (process.platform === 'win32' && candidate.executableFiles.length) return { supported: false, reason: 'Executable candidate modes cannot be verified on Windows.' };
        return { supported: true };
      } catch { return { supported: false, reason: 'The pinned skills backend is unavailable or incompatible.' }; }
    },
    async apply(item, skill) {
      const { resolveCandidate } = await import('./sources.js');
      const { loadConfig } = await import('./config.js');
      const config = await loadConfig({ cwd: options.cwd, home: options.home });
      if (!item.source.commit) throw new Error('A reviewed commit is required');
      const candidate = await resolveCandidate({ ...skill, source: { ...item.source, ref: item.source.commit } }, { offline: config.network?.offline, timeoutMs: config.network?.timeoutMs });
      if (candidate.commit !== item.source.commit || candidate.candidateDigest !== item.candidateDigest) throw new Error('Candidate differs from the approved plan');
      if (process.platform === 'win32' && candidate.executableFiles.length) throw new Error('Executable candidate modes cannot be verified on Windows');
      const staged = await stageWithSkills(skill, candidate);
      if (await digestSkill(skill.canonicalPath) !== item.installedDigest) throw new Error('Installation changed before application');
      const old = await manifest(skill.canonicalPath);
      for (const file of old) await fs.unlink(path.join(skill.canonicalPath, ...file.path.split('/')));
      const directories = new Set<string>();
      for (const file of old) {
        let dir = path.posix.dirname(file.path);
        while (dir !== '.') { directories.add(dir); dir = path.posix.dirname(dir); }
      }
      for (const dir of [...directories].sort((a, b) => b.length - a.length)) {
        try { await fs.rmdir(path.join(skill.canonicalPath, ...dir.split('/'))); }
        catch (error) { if (!['ENOENT', 'ENOTEMPTY'].includes((error as NodeJS.ErrnoException).code ?? '')) throw error; }
      }
      for (const [name, content] of staged) {
        const file = path.join(skill.canonicalPath, ...name.split('/'));
        await fs.mkdir(path.dirname(file), { recursive: true });
        const executable = candidate.executableFiles.includes(name);
        await fs.writeFile(file, content, { flag: 'wx', mode: executable ? 0o755 : 0o644 });
        if (executable && process.platform !== 'win32') await fs.chmod(file, 0o755);
      }
    }
  };
}
