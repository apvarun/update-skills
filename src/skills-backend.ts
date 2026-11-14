import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createRequire } from 'node:module';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { digestSkill, manifest, type SkillInstallation } from './index.js';
import { defaultCacheDir } from './cache.js';
import { metadataDigest, readMetadata } from './metadata.js';
import { globalSkillsLockPath } from './interoperability.js';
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
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const home = path.resolve(options.home ?? os.homedir());
  const lockFile = path.join(cwd, 'skills-lock.json');
  const globalLock = globalSkillsLockPath(home);
  const under = (file: string, root: string) => { const relative = path.relative(root, file); return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative)); };
  async function verifyAliases(skill: SkillInstallation): Promise<void> {
    for (const alias of skill.aliases) if (await fs.realpath(alias) !== skill.canonicalPath) throw new Error('Installation aliases changed during review.');
  }
  async function ownership(item: import('./plan.js').UpdatePlanItem, skill: SkillInstallation): Promise<{ managed: boolean; mode: 'copy' | 'symlink'; scope?: 'project' | 'global'; lockFile?: string }> {
    await verifyAliases(skill);
    const globalRoots = ['agents', 'claude', 'codex', 'cursor'].map(agent => path.join(home, `.${agent}`, 'skills'));
    const globalRelevant = skill.scope === 'global' || [skill.canonicalPath, ...skill.aliases].some(file => globalRoots.some(root => under(file, root)));
    const { readSkillsSources, readGlobalSkillsSources } = await import('./interoperability.js');
    const upstream = await readSkillsSources(cwd, [skill]);
    if (upstream.status === 'unknown') throw new Error('Skills lockfile status could not be verified.');
    const global = globalRelevant ? await readGlobalSkillsSources(home, cwd, [skill]) : undefined;
    if (global?.status === 'unknown') throw new Error('Global skills lockfile status could not be verified.');
    const projectManaged = upstream.managedPaths.has(skill.canonicalPath);
    const globalManaged = global?.managedPaths.has(skill.canonicalPath) ?? false;
    if (projectManaged && globalManaged) throw new Error('Installation is managed by both project and global lockfiles.');
    if (!projectManaged && !globalManaged) return { managed: false, mode: 'copy' };
    const scope = globalManaged ? 'global' : 'project';
    const records = globalManaged ? global! : upstream;
    const metadataFile = globalManaged ? globalLock : lockFile;
    const source = records.sources.get(skill.canonicalPath);
    if (!source?.uri || source.uri !== item.source.uri || records.ambiguousNames.has(skill.name)) throw new Error('Managed source identity is ambiguous or does not match the reviewed source.');
    const root = scope === 'global' ? home : cwd; const rootReal = await fs.realpath(root);
    if (skill.scope !== scope || !under(skill.canonicalPath, rootReal) || skill.aliases.some(alias => !under(alias, root))) throw new Error('Managed installation extends outside its scope.');
    if (!/^https?:\/\//i.test(source.uri) && !/^ssh:\/\//i.test(source.uri) && !/^git@[A-Za-z0-9.-]+:/.test(source.uri)) throw new Error('Managed updates require a supported Git remote.');
    await readMetadata(metadataFile);
    let symlink = false;
    for (const alias of skill.aliases) if ((await fs.lstat(alias)).isSymbolicLink()) symlink = true;
    return { managed: true, mode: symlink ? 'symlink' : 'copy', scope, lockFile: metadataFile };
  }
  async function resolve(item: import('./plan.js').UpdatePlanItem, skill: SkillInstallation) {
    const { resolveCandidate } = await import('./sources.js'); const { loadConfig } = await import('./config.js');
    const config = await loadConfig({ cwd: options.cwd, home: options.home });
    if (!item.source.commit) throw new Error('A reviewed commit is required.');
    const candidate = await resolveCandidate({ ...skill, source: { ...item.source, ref: item.source.commit } }, { offline: options.offline ?? config.network?.offline, timeoutMs: config.network?.timeoutMs, cacheDir: options.cacheDir ?? defaultCacheDir(options.home) });
    if (candidate.commit !== item.source.commit || candidate.candidateDigest !== item.candidateDigest) throw new Error('The approved candidate is unavailable or changed.');
    if (process.platform === 'win32' && candidate.executableFiles.length) throw new Error('Executable candidate modes cannot be verified on Windows.');
    return candidate;
  }
  return {
    id: `skills-cli@${supportedVersion}`,
    async supports(item, skill) {
      if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(skill.name)) return { supported: false, reason: 'Skill name is unsupported by the backend.' };
      try { await probeSkillsBackend(); const owner = await ownership(item, skill); const config = await (await import('./config.js')).loadConfig({ cwd: options.cwd, home: options.home }); if (owner.managed && (options.offline ?? config.network?.offline)) throw new Error('Managed lockfile updates cannot run offline.'); await resolve(item, skill); return { supported: true, metadataPaths: owner.managed ? [owner.lockFile!] : [] }; }
      catch (error) { return { supported: false, reason: error instanceof Error ? error.message : 'The pinned skills backend is unavailable or incompatible.' }; }
    },
    async apply() { throw new Error('The verified backend requires preparation.'); },
    async prepare(item, skill) {
      const owner = await ownership(item, skill); const config = await (await import('./config.js')).loadConfig({ cwd: options.cwd, home: options.home });
      if (owner.managed && (options.offline ?? config.network?.offline)) throw new Error('Managed lockfile updates cannot run offline.');
      const candidate = await resolve(item, skill);
      let files: Map<string, Buffer>; let metadata: import('./transaction.js').PreparedUpdate['metadata'] = [];
      if (owner.managed) {
        const metadataFile = owner.lockFile!; const before = await readMetadata(metadataFile);
        const verified = await ownership(item, skill);
        if (!verified.managed || verified.mode !== owner.mode || verified.lockFile !== metadataFile || verified.scope !== owner.scope || metadataDigest((await readMetadata(metadataFile)).content) !== metadataDigest(before.content)) throw new Error('Managed metadata changed during preparation.');
        const staged = await (await import('./managed-staging.js')).stageManagedProject(skill, item, before.content, owner.mode, owner.scope);
        files = staged.files; metadata = [{ path: metadataFile, beforeDigest: metadataDigest(before.content), after: staged.lockData }];
      } else files = await stageWithSkills(skill, candidate);
      let retainedPath: string | undefined;
      return { metadata, get retainedPath() { return retainedPath; }, async apply() {
        await verifyAliases(skill);
        if (await digestSkill(skill.canonicalPath) !== item.installedDigest) throw new Error('Installation changed before application.');
        const holder = await fs.mkdtemp(path.join(path.dirname(skill.canonicalPath), '.update-skills-original-'));
        const staged = path.join(holder, 'candidate'); const original = path.join(holder, 'installation');
        let moved = false;
        try {
          await fs.cp(skill.canonicalPath, staged, { recursive: true, errorOnExist: true, force: false, verbatimSymlinks: true });
          if (await digestSkill(staged) !== item.installedDigest) throw new Error('Installation changed during staging.');
          const old = await manifest(staged);
          for (const file of old) await fs.unlink(path.join(staged, ...file.path.split('/')));
          const directories = new Set<string>();
          for (const file of old) { let dir = path.posix.dirname(file.path); while (dir !== '.') { directories.add(dir); dir = path.posix.dirname(dir); } }
          for (const dir of [...directories].sort((a, b) => b.length - a.length)) {
            try { await fs.rmdir(path.join(staged, ...dir.split('/'))); }
            catch (error) { if (!['ENOENT', 'ENOTEMPTY'].includes((error as NodeJS.ErrnoException).code ?? '')) throw error; }
          }
          for (const [name, content] of files) {
            const file = path.join(staged, ...name.split('/')); await fs.mkdir(path.dirname(file), { recursive: true });
            const executable = candidate.executableFiles.includes(name); await fs.writeFile(file, content, { flag: 'wx', mode: executable ? 0o755 : 0o644 });
            if (executable && process.platform !== 'win32') await fs.chmod(file, 0o755);
          }
          if (await digestSkill(staged) !== item.candidateDigest) throw new Error('Staged content differs from the approved candidate.');
          await verifyAliases(skill);
          await fs.rename(skill.canonicalPath, original); moved = true; retainedPath = original;
          if (await digestSkill(original) !== item.installedDigest) throw new Error('Installation changed during application.');
          // Exclusive creation prevents replacing a path created by another process.
          await fs.mkdir(skill.canonicalPath, { mode: (await fs.stat(original)).mode & 0o777 });
          for (const entry of await fs.readdir(staged)) await fs.cp(path.join(staged, entry), path.join(skill.canonicalPath, entry), { recursive: true, errorOnExist: true, force: false, verbatimSymlinks: true });
        } finally {
          if (moved) await fs.rm(staged, { recursive: true, force: true }).catch(() => {});
          else await fs.rm(holder, { recursive: true, force: true }).catch(() => {});
        }
      } };
    }
  };
}
