# update-skills

An early, read-only foundation for reviewing installed agent skills. Requires Node.js 22.20 or later.

```sh
npm ci
npm test
npm run build
node dist/cli.js list --project
node dist/cli.js audit --project --json
node dist/cli.js dedupe --project
```

`list` discovers valid frontmatter-bearing skills in `.agents/skills`, `.claude/skills`, `.codex/skills`, and `.cursor/skills` under the current directory and home directory. Symlinked installations are grouped. The library also accepts `cwd`, `home`, and `extraPaths` discovery options. `audit` runs a small set of heuristics locally, with file and line evidence; matches are not confirmed vulnerabilities. `dedupe` compares deterministic content digests and never removes files.

```ts
import { createClient } from 'update-skills';
const client = createClient({ project: true });
const skills = await client.list();
```

This is **not a V1 release**. Provenance, Git candidate resolution, diffing, interactive review, update application and recovery, configuration, and the optional scanner and similarity adapters are not implemented. `check` returns unknown and exits 3 when skills exist; `update` and `diff` fail closed. No skill code is executed, no content is uploaded, and no installed files are changed. Internal symlinks and oversized skills are marked unsupported. The audit rules are incomplete and cannot establish that a skill is safe.

The CLI emits a versioned JSON envelope with `status` and `errors`; its current shape is provisional and is not yet the PRD's published report schema. Do not use this early implementation as a security or CI release gate.
