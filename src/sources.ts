import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { manifest, type SkillInstallation } from './index.js';

const exec = promisify(execFile);
const sha = (data: string | Buffer) => createHash('sha256').update(data).digest('hex');
const cmp = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
export interface FileChange { path: string; type: 'added' | 'modified' | 'deleted'; beforeDigest?: string; afterDigest?: string; isBinary: boolean }
export interface ResolvedCandidate { skillId: string; commit: string; candidateDigest: string; changedFiles: FileChange[]; files: Map<string, Buffer> }

/** Resolve a local Git repository using only immutable objects; no checkout or scripts. */
export async function resolveLocalGit(skill: SkillInstallation, timeout = 15000): Promise<ResolvedCandidate> {
  const { uri, ref, relativePath } = skill.source;
  if (!uri || !ref || !relativePath) throw new Error('Source URI, ref and relative path are required');
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(uri) || /^[^/]+@[^:]+:/.test(uri)) throw new Error('Remote Git resolution is not implemented');
  if (relativePath.startsWith('/') || relativePath.split(/[\\/]/).some(p => !p || p === '.' || p === '..') || relativePath.includes('\\')) throw new Error('Unsafe source path');
  const git = async (args: string[], maxBuffer = 50_000_000) => (await exec('git', ['-C', path.resolve(uri), ...args], { encoding: 'buffer', timeout, maxBuffer, env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1' } })).stdout;
  const commit = (await git(['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`], 1024)).toString().trim();
  if (!/^[a-f0-9]{40,64}$/.test(commit)) throw new Error('Invalid resolved commit');
  const tree = (await git(['ls-tree', '-rz', '--full-tree', commit, '--', relativePath], 5_000_000)).toString('utf8');
  const entries = tree.split('\0').filter(Boolean);
  if (entries.length > 5000) throw new Error('Candidate exceeds file count limit');
  const files = new Map<string, Buffer>(); const folded = new Set<string>(); let total = 0;
  for (const entry of entries) {
    const match = /^(\d+) (\w+) ([a-f0-9]+)\t([\s\S]+)$/.exec(entry);
    if (!match || match[2] !== 'blob' || !['100644', '100755'].includes(match[1] ?? '')) throw new Error('Unsupported Git tree entry');
    const sourcePath = match[4] ?? '';
    if (!sourcePath.startsWith(`${relativePath}/`)) throw new Error('Candidate path is outside skill subtree');
    const name = sourcePath.slice(relativePath.length + 1);
    if (!name || name.split('/').some(p => !p || p === '.' || p === '..' || p === '.git' || p.includes('\\'))) throw new Error('Unsafe candidate path');
    if (name.split('/').some(part => ['.git', '.hg', '.svn', 'node_modules', '.cache'].includes(part))) continue;
    const normalized = name.normalize('NFC').toLowerCase(); if (folded.has(normalized)) throw new Error('Candidate path collision'); folded.add(normalized);
    const data = await git(['cat-file', 'blob', match[3] ?? ''], 10_000_001);
    total += data.length; if (data.length > 10_000_000 || total > 50_000_000) throw new Error('Candidate exceeds size limit');
    files.set(name, data);
  }
  if (!files.has('SKILL.md')) throw new Error('Candidate is missing SKILL.md');
  const candidateEntries = [...files].sort(([a], [b]) => cmp(a, b)).map(([name, data]) => [name, 'file', sha(data)]);
  const candidateDigest = `sha256:${sha(JSON.stringify(candidateEntries))}`;
  const installed = new Map((await manifest(skill.canonicalPath)).map(f => [f.path, f.digest]));
  const changedFiles: FileChange[] = [];
  for (const name of [...new Set([...installed.keys(), ...files.keys()])].sort(cmp)) {
    const before = installed.get(name); const data = files.get(name); const after = data ? sha(data) : undefined;
    if (before === after) continue;
    changedFiles.push({ path: name, type: before ? after ? 'modified' : 'deleted' : 'added', ...(before ? { beforeDigest: before } : {}), ...(after ? { afterDigest: after } : {}), isBinary: data?.includes(0) ?? false });
  }
  return { skillId: skill.id, commit, candidateDigest, changedFiles, files };
}
