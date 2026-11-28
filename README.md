# update-skills

A CLI and TypeScript library to examine, audit, and update installed agent skills.

> [!WARNING]
> This is an early release. Do not use it as a security release gate.

## Install

You must have Node.js 22.20.0 or later, and Git.

```sh
npm install -g update-skills@beta
```

## Commands

| Command | Function |
| --- | --- |
| `update-skills list` | Show the installed skills. |
| `update-skills check` | Look for upstream changes. |
| `update-skills diff <skill>` | Show the changes in an update. |
| `update-skills audit` | Look for security problems. |
| `update-skills update` | Select and apply updates. |
| `update-skills dedupe` | Show duplicate and similar skills. |
| `update-skills doctor` | Examine the setup and find incomplete updates. |
| `update-skills trust-source <skill>` | Accept a change to the source of a skill. |
| `update-skills recover <plan-id> <skill-id>` | Restore a backup. |
| `update-skills cleanup` | Show the folders that earlier updates kept. |

To see all options of a command, add `--help`.

Common options:

- `--project`: use only project skills.
- `--global`: use only global skills.
- `--json`: show JSON output.

`cleanup` accepts only `--json` and `--yes`.

The tool looks for skills in `.agents/skills`, `.claude/skills`, `.codex/skills`, and `.cursor/skills`. It looks in the current directory and in your home directory.

## Add a source

`check`, `diff`, and `update` must know the source of each skill. Without this data, the status is `unknown` or the skill is untracked.

1. Make sure that the installed skill is correct.
2. Run `update-skills list --json`.
3. Copy the `installedDigest` value of the skill.
4. Add a record to a configuration file:

```json
{
  "schemaVersion": 1,
  "sources": [
    {
      "path": ".agents/skills/example",
      "uri": "https://github.com/owner/repository.git",
      "ref": "main",
      "relativePath": "skills/example",
      "baselineDigest": "sha256:<64 lowercase hex digits>"
    }
  ]
}
```

The `uri` can be an HTTPS, HTTP, SSH, or local Git repository.

## Configuration

The tool reads two files:

| File | Location |
| --- | --- |
| User | `~/.config/update-skills/config.json`. `XDG_CONFIG_HOME` changes this location. On Windows, the tool uses `APPDATA`. |
| Project | `.update-skills.json` in the current directory. |

The tool does not trust the project file:

- Its `sources` and `discovery.extraPaths` must stay in the project. Put records for global skills in the user file.
- It cannot disable the built-in scanner or the blocks for findings.
- It cannot enable an external scanner or global discovery.
- It cannot set offline mode to off.

No file can disable backups, verification, or the protection of local changes.

## Update skills

```sh
update-skills update --only example --dry-run   # show the plan
update-skills update --only example             # apply the plan
update-skills update --all --yes                # apply without questions
```

- In a terminal, `update-skills update` shows a list. Use the arrow keys and Space to select. Push D for the changes, S for the findings, and Enter to continue.
- In a script, use `--only` or `--all`, and also `--yes`.
- The tool does not update a skill that has local changes.
- A new finding with high severity and high confidence blocks the update. After you examine it, you can remove this block. Set `security.blockNewHighConfidenceHigh` to `false` in the user file.
- If `audit` shows `SEC007`, the source record changed. Run `trust-source <skill> --dry-run` to see the change. Then run `trust-source <skill> --yes` to accept it.

## Recover

The tool keeps a backup of each updated skill.

- To restore a backup, run `update-skills recover <plan-id> <skill-id>`. The tool does not overwrite later changes.
- If an update stopped before the end, run `update-skills doctor`. It shows the `recover` command.
- If the installation is incomplete, add `--replace-incomplete`. The tool moves the incomplete folder, then restores the backup.
- If a stopped process left a lock, the tool shows the directory to delete.
- To delete unchanged folders from earlier updates, run `update-skills cleanup --yes`.

## Audit

The built-in scanner uses simple rules. A finding is not a confirmed vulnerability. No finding does not mean that a skill is safe. The tool does not run skill code.

```sh
update-skills audit --changed          # examine the new changes
update-skills audit --format sarif     # SARIF 2.1.0 output
update-skills audit --fail-on high     # exit with code 1 for high or critical findings
```

### Snyk scanner (optional)

> [!CAUTION]
> This scanner sends a copy of each skill to Snyk.

1. Install `snyk-agent-scan` 0.5.17. The tool does not install it.
2. Set `SNYK_TOKEN`.
3. Run `update-skills audit --scanner snyk`.

If `snyk-agent-scan` is not on `PATH`, set `UPDATE_SKILLS_SNYK_AGENT_SCAN` to its absolute path.

To use Snyk for all audits and updates, set `security.externalScanners` to `["snyk"]` in the user file. If this scan fails, the tool blocks the update.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | A finding is at or above the `--fail-on` level |
| 2 | Incorrect command or other error |
| 3 | Unknown result |
| 4 | An update or a recovery failed |
| 5 | The tool blocked the operation |
| 6 | Not supported |
| 130 | Interrupted |

## Library

```ts
import { createClient } from 'update-skills';

const client = createClient({ project: true });
const skills = await client.list();
```

The JSON report schema is in [`schemas/report-v1.schema.json`](schemas/report-v1.schema.json).

## Limitations

- You can update a skill only if the tool can verify its source, baseline, and installation layout.
- Offline mode uses cached data, which can be old. It cannot update project skills that a `skills` lockfile controls.
- On Windows, updates with executable files are not supported.
- Skills that are too large, or that contain symbolic links, are not supported.
- The tool hides common secret formats in its output. It cannot find all secrets.
- Recovery can fail. If an update or a recovery keeps a folder or a file, the output shows its location.
- Do not edit a skill while an update runs.

## Development

```sh
npm ci
npm test
```

## License

[MIT](LICENSE)
