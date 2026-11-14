import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { manifest, parseSkillMetadata, type ListOptions, type SkillInstallation } from './index.js';

export interface OptimizationTip {
  skillId: string;
  kind: 'oversized_instructions' | 'broken_reference' | 'duplicate_resource' | 'repeated_boilerplate' | 'equivalent_installation';
  message: string;
  paths: string[];
}

/** Report actionable observations without exposing instruction content or modifying files. */
export async function optimizationTips(skills: SkillInstallation[], groups: { skills: SkillInstallation[] }[]): Promise<{ tips: OptimizationTip[]; errors: string[] }> {
  const tips: OptimizationTip[] = []; const errors: string[] = [];
  const paragraphs = new Map<string, Set<string>>();
  for (const group of groups) for (const skill of group.skills) tips.push({ skillId: skill.id, kind: 'equivalent_installation', message: 'Identical content exists in another installation; review whether both locations are needed.', paths: group.skills.filter(other => other.id !== skill.id).map(other => other.canonicalPath).sort() });
  for (const skill of skills) {
    try {
      const files = await manifest(skill.canonicalPath);
      const names = new Set(files.map(file => file.path));
      const markdown = await fs.readFile(path.join(skill.canonicalPath, 'SKILL.md'), 'utf8');
      if (Buffer.byteLength(markdown) > 32_000) tips.push({ skillId: skill.id, kind: 'oversized_instructions', message: 'Instructions exceed 32 KB; consider moving supporting details into referenced files.', paths: ['SKILL.md'] });
      const body = markdown.replace(/^(?:\uFEFF)?---[ \t]*\r?\n[\s\S]*?\r?\n---[ \t]*(?:\r?\n|$)/, '').replace(/```[\s\S]*?```/g, '');
      for (const paragraph of new Set(body.split(/\r?\n\s*\r?\n/).map(value => value.replace(/\s+/g, ' ').trim()).filter(value => value.length >= 100 && value.length <= 4000))) {
        const owners = paragraphs.get(paragraph) ?? new Set<string>(); owners.add(skill.id); paragraphs.set(paragraph, owners);
      }
      const missing = new Set<string>();
      for (const match of body.matchAll(/!?\[[^\]\n]*\]\((?:<([^>\n]+)>|([^\s)]+))(?:\s+[^)]*)?\)/g)) {
        const raw = match[1] ?? match[2] ?? ''; if (!raw || raw.startsWith('#') || raw.startsWith('/') || raw.startsWith('//') || /^[a-z][a-z0-9+.-]*:/i.test(raw)) continue;
        let link: string; try { link = decodeURIComponent(raw.split(/[?#]/, 1)[0]!); } catch { continue; }
        const normalized = path.posix.normalize(link.replace(/\\/g, '/'));
        if (!normalized || normalized === '.' || normalized === '..' || normalized.startsWith('../') || normalized.startsWith('/')) continue;
        if (!names.has(normalized) && ![...names].some(name => name.startsWith(`${normalized}/`))) missing.add(normalized);
      }
      for (const file of [...missing].sort().slice(0, 100)) tips.push({ skillId: skill.id, kind: 'broken_reference', message: 'A relative Markdown reference does not resolve within this skill.', paths: ['SKILL.md', file] });
      const resources = new Map<string, string[]>();
      for (const file of files) if (file.path !== 'SKILL.md') resources.set(file.digest, [...(resources.get(file.digest) ?? []), file.path]);
      for (const paths of resources.values()) if (paths.length > 1) tips.push({ skillId: skill.id, kind: 'duplicate_resource', message: 'Multiple resources have identical contents; review whether each copy is needed.', paths: paths.sort() });
    } catch { errors.push(`Could not inspect optimization tips for ${skill.id}`); }
  }
  const repeated = new Set([...paragraphs.values()].filter(owners => owners.size > 1).flatMap(owners => [...owners]));
  for (const skillId of repeated) tips.push({ skillId, kind: 'repeated_boilerplate', message: 'A substantial paragraph also appears in another skill; review whether it can be maintained in one place.', paths: ['SKILL.md'] });
  tips.sort((a, b) => a.skillId.localeCompare(b.skillId, 'en') || a.kind.localeCompare(b.kind, 'en') || a.paths.join('\0').localeCompare(b.paths.join('\0'), 'en'));
  return { tips, errors };
}

/** Diagnose excluded SKILL.md files without adding invalid skills to the inventory. */
export async function invalidMetadata(options: ListOptions, config: import('./config.js').Config): Promise<{ items: { path: string; reason: 'missing_frontmatter' | 'invalid_frontmatter' }[]; errors: string[] }> {
  const cwd = path.resolve(options.cwd ?? process.cwd()); const home = path.resolve(options.home ?? os.homedir());
  const project = options.project ?? (options.global ? false : config.discovery?.project ?? true);
  const global = options.global ?? (options.project ? false : config.discovery?.global ?? true);
  const roots: string[] = [];
  for (const agent of ['agents', 'claude', 'codex', 'cursor']) { if (project) roots.push(path.join(cwd, `.${agent}`, 'skills')); if (global) roots.push(path.join(home, `.${agent}`, 'skills')); }
  for (const extra of options.extraPaths ?? config.discovery?.extraPaths ?? []) roots.push(path.resolve(cwd, extra));
  const items: { path: string; reason: 'missing_frontmatter' | 'invalid_frontmatter' }[] = []; const errors: string[] = []; const seen = new Set<string>();
  for (const root of roots) {
    let entries; try { entries = await fs.readdir(root, { withFileTypes: true }); } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') errors.push(`Could not inspect ${root}`); continue; }
    for (const entry of entries) {
      if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;
      try {
        const canonical = await fs.realpath(path.join(root, entry.name)); if (seen.has(canonical)) continue; seen.add(canonical);
        const file = path.join(canonical, 'SKILL.md'); const stat = await fs.lstat(file); if (!stat.isFile() || stat.size > 1_000_000) continue;
        const text = await fs.readFile(file, 'utf8'); if (parseSkillMetadata(text)) continue;
        items.push({ path: file, reason: /^(?:\uFEFF)?---[ \t]*\r?\n/.test(text) ? 'invalid_frontmatter' : 'missing_frontmatter' });
      } catch (error) { if (!['ENOENT', 'ENOTDIR'].includes((error as NodeJS.ErrnoException).code ?? '')) errors.push(`Could not inspect ${path.join(root, entry.name)}`); }
    }
  }
  items.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0); return { items, errors };
}
