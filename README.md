# update-skills

An early CLI and TypeScript library for reviewing and selectively updating installed agent skills. Requires Node.js 22.20 or later.

```sh
npm ci
npm test
npm run build
npm run benchmark
node dist/cli.js list --project
node dist/cli.js audit --project --json
node dist/cli.js dedupe --project
```

`list` discovers valid frontmatter-bearing skills in `.agents/skills`, `.claude/skills`, `.codex/skills`, and `.cursor/skills` under the current directory and home directory. Symlinked installations are grouped. Configured installations whose directory or `SKILL.md` is missing appear as `missing` and cannot be updated. The library also accepts `cwd`, `home`, and `extraPaths` discovery options. `audit` runs a small set of heuristics locally, with file and line evidence; matches are not confirmed vulnerabilities. `audit --scanner snyk` explicitly opts in to sending a temporary copy of each skill to Snyk for analysis. It requires an independently installed Python-based `snyk-agent-scan` 0.5.17 and `SNYK_TOKEN`; the CLI never installs a scanner. Set `UPDATE_SKILLS_SNYK_AGENT_SCAN` to an absolute launcher path if it is not on PATH. `--offline` prevents that scan and reports an unknown result. Setting `security.externalScanners` to `["snyk"]` in the user configuration also opts in to uploading temporary copies during audits and update planning; failed or offline configured scans block updates and report unknown status. Setting `security.builtin` to `false` there disables built-in scanning; without another enabled scanner the status is unknown and updates are blocked. An explicit `--scanner` selects that scanner for an audit. Scanner output is experimental; see the [Snyk JSON output reference](https://github.com/snyk/agent-scan/blob/main/docs/json-output.md). Standalone binaries and other versions are rejected when their version cannot be verified. `audit --changed` compares candidate instructions with the installed files. Use `audit --format sarif` for SARIF 2.1.0 output; candidate locations use a separate URI scheme and are not presented as installed files. `dedupe` reports exact digest matches, heuristic text overlap, and read-only tips for repeated instructions, large instructions, broken local links, duplicate resources, and equivalent installations without removing files. `--exact` and `--similar` select either view; similarity is not proof of functional equivalence.

```ts
import { createClient } from 'update-skills';
const client = createClient({ project: true });
const skills = await client.list();
```

For project and global installs, inventory can display an unambiguous source reported by the pinned `skills` public SDK. That public inventory does not provide a verified subtree and baseline, so those installs remain untracked until complete provenance is supplied. Git repositories can be reviewed using an explicit source record in a configuration file. The baseline digest must come from a trusted installation record; the tool does not infer it from a name. Obtain a digest with `list --json` and record it only after verifying the installed content. The pre-release digest format includes executable mode; baselines from earlier builds need to be reverified and recorded again:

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

`check` compares the resolved Git subtree against installed content; `diff example` displays a bounded unified diff. HTTPS, HTTP, SSH and local Git sources are supported. Remote fetches use temporary repositories and a time and approximate disk limit. Successful remote resolutions are cached locally for offline review. Cached candidates report their resolution time and can be stale; a missing or invalid cache reports unknown. Offline mode makes no remote fetches, and managed project lockfile updates are blocked offline because the pinned backend needs to resolve the source again. Unresolvable or untracked sources report unknown, and `check` exits 3 if any source is unknown.

## Configuration

Settings are read from the user file (`~/.config/update-skills/config.json`, or under `XDG_CONFIG_HOME`, or `APPDATA` on Windows) and then from `.update-skills.json` in the current directory. The project file arrives with the repository, so it is treated as untrusted:

- Its `sources` and `discovery.extraPaths` must stay inside the project. Put records for global skills in the user file.
- It can tighten policy, but cannot disable the built-in scanner or finding-based blocking, enable an external scanner, turn offline mode off, or turn global discovery on.

A project file that breaks these rules is rejected with an error. A relative local repository `uri` is resolved against the directory of the file that names it.

Modified-file protection, candidate verification, backups, and provenance checks are required; configuration that attempts to disable them is rejected.

After a successful verified update, the recorded source and configured baseline are checked for unexpected changes. If `audit` reports `SEC007`, inspect the old and new values with `trust-source example --dry-run`, then explicitly accept an intentional change with `trust-source example --yes`. Acceptance is refused if the installation has local modifications. State created by older versions cannot identify source changes that occurred before an identity was first recorded.

## Updating

Use `update --only example --dry-run` to inspect a plan, then `update --only example` to apply it. In an interactive terminal, use arrow keys and Space to select eligible updates, D for a diff, S for security findings, and Enter to review the exact plan before confirming. For unattended updates, provide `--only` or `--all`, plus `--yes`; the output includes the findings. A newly introduced high-severity, high-confidence finding, such as piping a download into a shell, blocks the update. After reviewing it, you can turn that block off with `security.blockNewHighConfidenceHigh: false` in the user file. Application checks the installation and candidate again, stages via the pinned skills CLI, backs up the installation, verifies the resulting digest, and attempts recovery if application fails. Successful updates retain the original directory beside the installation and report its path. Run `update-skills cleanup` to list retained folders, and `cleanup --yes` to remove those that are unchanged; folders with any other content are kept. Baselines, a local operation log, and retained backups live in the local state directory. To restore a verified backup, run `update-skills recover <plan-id> <skill-id>`; recovery refuses to overwrite later local edits or a later update and retains the displaced directory for inspection. 

Only one update session can write at a time. Ctrl+C and other termination signals are deferred until the current step finishes, and remaining updates are skipped (exit code 130). If a process is killed outright, the next run reports the lock directory to delete, and `doctor` lists the unfinished update with its `recover` command. A missing installation is restored directly; a partial one needs `--replace-incomplete`, which moves it aside first.

## Limitations

This is **not a V1 release**. The backend preserves executable modes on POSIX systems; executable candidates are unsupported on Windows where their mode cannot be verified. Project installations managed by a `skills` lockfile can be updated when their Git source, subtree, baseline, and installation topology are verified; the lockfile is backed up and checked alongside the skill. Global installations managed by the pinned `skills` lockfile receive the same staged metadata verification, backup, and recovery when their source and topology are supported. Other global installations with explicit provenance can be updated after checking the public global inventory. Scanner coverage, provenance interoperability, reporting, and other PRD features remain incomplete. Recovery is best effort. Updates and recovery retain displaced lockfiles beside the original path and report their locations. A failed application retains the displaced installation beside the original path for inspection. Concurrent edits during application are retained for inspection; editors holding open files may continue writing to the retained directory. The built-in scanner cannot establish that a skill is safe. Inspection never executes skill code; skill content is uploaded only when an external scanner is explicitly selected. Internal symlinks and oversized skills are marked unsupported.

The CLI emits versioned JSON reports with per-skill status, a summary, and coded errors. The schema is included at `schemas/report-v1.schema.json`; regenerate it with `npm run schema:generate`. Common credential formats are redacted from diffs and reports without hiding that a line changed, but redaction cannot guarantee removal of every secret. Control and bidirectional characters from skill content are shown as escapes in terminal output. Do not use this early implementation as a security release gate.

After the repository is created, the manually triggered **Prepare release** workflow runs the CI matrix and uploads an npm package artifact for review. It does not publish the package.

## License

[MIT](LICENSE)
