import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { digestSkill, list } from '../dist/index.js';

const root = await mkdtemp(path.join(os.tmpdir(), 'update-skills-benchmark-'));
try {
  const cwd = path.join(root, 'project'); const home = path.join(root, 'home'); await mkdir(home);
  process.env.XDG_CONFIG_HOME = path.join(root, 'config');
  delete process.env.UPDATE_SKILLS_OFFLINE; delete process.env.UPDATE_SKILLS_PROJECT; delete process.env.UPDATE_SKILLS_GLOBAL;
  const sources = [];
  for (let i = 0; i < 100; i++) {
    const name = `skill-${i}`; const dir = path.join(cwd, '.agents', 'skills', name); await mkdir(dir, { recursive: true });
    await writeFile(path.join(dir, 'SKILL.md'), `---\nname: ${name}\ndescription: Benchmark skill\n---\nInstructions.\n`);
    sources.push({ path: `.agents/skills/${name}`, uri: path.join(root, 'repo'), ref: 'HEAD', relativePath: name, baselineDigest: await digestSkill(dir) });
  }
  await writeFile(path.join(cwd, '.update-skills.json'), JSON.stringify({ schemaVersion: 1, sources }));
  const start = performance.now(); const skills = await list({ cwd, home, project: true, stateDir: path.join(root, 'state') }); const elapsedMs = performance.now() - start;
  if (skills.length !== 100 || skills.some(skill => skill.state !== 'tracked')) throw new Error('Benchmark inventory was incomplete.');
  console.log(`100 tracked skills: ${elapsedMs.toFixed(1)} ms (target: under 2000 ms)`);
  if (elapsedMs >= 2000) process.exitCode = 1;
} finally { await rm(root, { recursive: true, force: true }); }
