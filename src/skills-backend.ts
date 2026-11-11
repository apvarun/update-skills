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
      await fs.writeFile(destination, content, { flag: 'wx' });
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
