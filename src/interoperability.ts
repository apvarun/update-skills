import { promises as fs } from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import type { SkillInstallation, SourceRef } from './index.js';

const PublicEntry = z.object({ name: z.string(), path: z.string(), scope: z.literal('project'), source: z.string().optional() }).passthrough();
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

/** The pinned public skills SDK reports source strings, but not baseline or subtree. */
export async function readSkillsSources(cwd: string, inventory: SkillInstallation[]): Promise<{ sources: Map<string, SourceRef>; status: 'absent' | 'available' | 'unknown' }> {
  const sources = new Map<string, SourceRef>();
  let lockPresent = false;
  try {
    const lock = await fs.lstat(path.join(cwd, 'skills-lock.json'));
    lockPresent = true;
    if (!lock.isFile() || lock.size > 10_000_000) return { sources, status: 'unknown' };
    const sdk = await import('skills');
    if (sdk.version !== '1.8.1') return { sources, status: 'unknown' };
    const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), 5000);
    let listed; let warned = false;
    try { listed = await sdk.listSkills({ cwd, scope: 'project', signal: controller.signal, config: { telemetry: false }, onWarning: () => { warned = true; } }); }
    finally { clearTimeout(timer); }
    const parsed = z.array(PublicEntry).safeParse(listed.skills); if (!parsed.success || warned) return { sources, status: 'unknown' };
    const observations = new Map<string, SourceRef[]>();
    for (const entry of parsed.data) {
      if (!entry.source) continue;
      const source = sourceRef(entry.source, cwd); if (!source) continue;
      let canonical: string; try { canonical = await fs.realpath(entry.path); } catch { continue; }
      const matches = inventory.filter(skill => skill.scope === 'project' && skill.canonicalPath === canonical && skill.name === entry.name);
      if (matches.length !== 1 || inventory.filter(skill => skill.name === entry.name).length !== 1) continue;
      observations.set(canonical, [...(observations.get(canonical) ?? []), source]);
    }
    for (const [canonical, values] of observations) if (new Set(values.map(value => JSON.stringify(value))).size === 1) sources.set(canonical, values[0]!);
  } catch (error) { return { sources, status: !lockPresent && (error as NodeJS.ErrnoException).code === 'ENOENT' ? 'absent' : 'unknown' }; }
  return { sources, status: 'available' };
}
