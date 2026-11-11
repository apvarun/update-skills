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

`list` discovers valid frontmatter-bearing skills in `.agents/skills`, `.claude/skills`, `.codex/skills`, and `.cursor/skills` under the current directory and home directory. Symlinked installations are grouped. The library also accepts `cwd`, `home`, and `extraPaths` discovery options. `audit` runs a small set of heuristics locally, with file and line evidence; matches are not confirmed vulnerabilities. `audit --changed` compares candidate instructions with the installed files. `dedupe` compares deterministic content digests and never removes files.

```ts
import { createClient } from 'update-skills';
const client = createClient({ project: true });
const skills = await client.list();
```

Git repositories can be reviewed using an explicit source record in `.update-skills.json`. The baseline digest must come from a trusted installation record; the tool does not infer it from a name. Obtain a digest with `list --json` and record it only after verifying the installed content:

```json
{
  "schemaVersion": 1,
  "sources": [{
    "path": ".agents/skills/example",
    "uri": "/path/to/local/repository",
    "ref": "main",
    "relativePath": "skills/example",
    "baselineDigest": "sha256:<64 lowercase hex digits>"
  }]
}
```

`check` compares the resolved Git subtree against installed content; `diff example` displays a bounded unified diff. HTTPS, HTTP, SSH and local Git sources are supported. Remote fetches use temporary repositories and a time and approximate disk limit. Offline mode does not fetch remote sources; no persistent candidate cache is available yet. Unresolvable or untracked sources report unknown, and `check` exits 3 if any source is unknown.

This is **not a V1 release**. Remote Git resolution, interactive review, update application and recovery, and the optional scanner and similarity adapters are not implemented. `update` fails closed. No skill code is executed, no content is uploaded, and no installed files are changed. Internal symlinks and oversized skills are marked unsupported. The audit rules are incomplete and cannot establish that a skill is safe.

The CLI emits a versioned JSON envelope with `status` and `errors`; its current shape is provisional and is not yet the PRD's published report schema. Do not use this early implementation as a security or CI release gate.
