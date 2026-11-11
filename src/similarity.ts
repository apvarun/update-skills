import { promises as fs } from 'node:fs';
import path from 'node:path';
import type { SkillInstallation } from './index.js';

const stopWords = new Set('a an and are as at be by can do for from how in into is it its of on or that the their then these this to use using when which with you your skill skills instructions assistant agent'.split(' '));
function words(text: string): string[] {
  return (text.toLowerCase().match(/[\p{L}\p{N}][\p{L}\p{N}_-]{2,}/gu) ?? []).filter(word => !stopWords.has(word));
}
export function similarityTokens(description: string, markdown: string): Map<string, number> {
  const body = markdown.replace(/^(?:\uFEFF)?---[ \t]*\r?\n[\s\S]*?\r?\n---[ \t]*(?:\r?\n|$)/, '');
  const tokens = new Map<string, number>();
  const add = (text: string, weight: number) => { for (const token of new Set(words(text))) tokens.set(token, (tokens.get(token) ?? 0) + weight); };
  add(description, 3);
  const headings = [...body.matchAll(/^\s{0,3}#{1,6}\s+(.+)$/gm)].map(match => match[1]).join(' ');
  add(headings, 2);
  add(body.replace(/```[\s\S]*?```/g, ' ').replace(/https?:\/\/\S+/g, ' ').replace(/[`*_#[\]()]/g, ' '), 1);
  return tokens;
}
export function weightedJaccard(left: Map<string, number>, right: Map<string, number>): number {
  let intersection = 0; let union = 0;
  for (const key of new Set([...left.keys(), ...right.keys()])) { const a = left.get(key) ?? 0; const b = right.get(key) ?? 0; intersection += Math.min(a, b); union += Math.max(a, b); }
  return union ? intersection / union : 0;
}
export interface SimilarityMatch { left: SkillInstallation; right: SkillInstallation; score: number; classification: 'likely_overlap' | 'possible_overlap' }
/** Heuristic similarity indicates overlap, never functional equivalence. */
export async function findSimilar(skills: SkillInstallation[], threshold: number): Promise<{ matches: SimilarityMatch[]; errors: string[] }> {
  const vectors: { skill: SkillInstallation; tokens: Map<string, number> }[] = []; const errors: string[] = [];
  for (const skill of skills) {
    try {
      const file = path.join(skill.canonicalPath, 'SKILL.md'); const stat = await fs.stat(file);
      if (stat.size > 1_000_000) throw new Error('size limit');
      vectors.push({ skill, tokens: similarityTokens(skill.description ?? '', await fs.readFile(file, 'utf8')) });
    } catch { errors.push(`Could not compare ${skill.id}`); }
  }
  const matches: SimilarityMatch[] = [];
  for (let i = 0; i < vectors.length; i++) for (let j = i + 1; j < vectors.length; j++) {
    const left = vectors[i]!; const right = vectors[j]!;
    if (left.skill.installedDigest && left.skill.installedDigest === right.skill.installedDigest) continue;
    const score = weightedJaccard(left.tokens, right.tokens);
    if (score >= threshold) matches.push({ left: left.skill, right: right.skill, score: Math.round(score * 10000) / 10000, classification: score >= 0.9 ? 'likely_overlap' : 'possible_overlap' });
  }
  matches.sort((a, b) => b.score - a.score || (a.left.id < b.left.id ? -1 : a.left.id > b.left.id ? 1 : 0) || (a.right.id < b.right.id ? -1 : a.right.id > b.right.id ? 1 : 0));
  return { matches, errors };
}
