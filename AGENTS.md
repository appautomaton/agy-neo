# Working on agy-neo

Start at the repository root. Read the live result before relying on a version number in a note.

```sh
git status --short --branch
python3 probe_agy.py doctor -v
```

The doctor compares the installed bytes against sites resolved from the matching clean
backup. It also verifies signatures and checks the wrapper and status line script.
The group names and links to `agy_patch/registry.py` are the entry points. The labels in
`patch_agy.py --status -v` are display categories and can span several groups.
Resolvers target only the current `agy` release without backward-compatibility branches
(older releases live in Git history).

## Find the relevant code

| Symptom | Start here | Check |
| --- | --- | --- |
| Context or truncation | `agy_patch/cortex.py`, `hub-wrapper.sh` | Separate raw capacity, effective auto-compaction and single-input truncation. |
| Shared executable leaf cave | `agy_patch/caves.py`, `agy_patch/pending.py` | Six zero-call leaves live in dead `halloween.renderLogoWith` with `halloween.init.1` neutralized and `abi.FuncFlagAsm \| abi.FuncFlagTopFrame` (`0x05`) set in `pclntab`. |
| Prompt or missing skills | `prompt_templates.py`, `templates/v<version>/`, `capture_prompt.py` | Compare rendered stock and patched prompts, including workspace customizations. |
| Gateway or ACP model | `hub-wrapper.sh`, `consult_gemini/` | Check the outgoing model ID and effort. A successful request can use the wrong model. |
| Cache or countdown | `agy_patch/keepalive.py`, `statusline.sh` | Check session ID, refresh timestamp, remaining touches and state. The short live probe only checks registration. |
| Colors, text or selection | `agy_patch/tui_styles.py`, `inspect_agy.py --styles` | Trust current Go metadata over historical offsets. |
| Spinner, thoughts or layout | `agy_patch/pending.py`, `agy_patch/thoughts.py` | Compare PTY frames at the affected width. Check light/dark and folded/expanded output. |
| Installation or rollback | `agy_patch/ops.py`, `agy_patch/paths.py` | The executable is `~/.local/bin/agy-bin`. Keep only the current version's `.orig` for rebuilds or stock fallback, and remove older `.orig` files after upgrading. |

## First pass on a release

1. Run `python3 check_agy_update.py`. Exit 0 means current, 1 means newer, 2 means error.
   For a new release, use `--fetch DIR` with an empty directory. Keep the installed version
   until rehearsal finishes so `probe_agy.py rehearse` has a baseline to diff against.
2. Run `python3 probe_agy.py doctor --stock DIR/unpacked/antigravity -v`. Read the
   candidate's `changelog` and the previous release notes. Fix root failures before dependent
   groups. A missing versioned prompt package is expected on first inspection.
3. Follow [the upgrade procedure](README.md#upgrading-to-a-new-agy-release). Use
   `inspect_agy.py --binary FILE --match SYMBOL --calls --strings` to inspect moved code.
   Review instructions, branch destinations and stack maps before accepting new shapes.
4. Run `python3 -m unittest discover -s tests -v` and the full loopback rehearsal.
   Treat same-build runs as smoke tests. Keep a record of every skipped or unverified path.
5. Upgrade directly once rehearsal passes. Stage the new `agy-bin` and its matching
   `agy-bin.v<version>.orig` in `~/.local/bin/`, rename them atomically so active `agy`
   sessions keep running cleanly, and delete the previous version's `.orig` right away.
   Upstream releases are already tested by Google, so if a patch fails, switch to the newer
   stock binary instead of rolling back to an older version. Run `patch_agy.py --apply`,
   `probe_agy.py doctor`, and `probe_agy.py live`, then let the user restart `agy` and
   `/resume` to verify live before committing and pushing.
6. Verify a release ZIP against its commit when cutting a release. Keep downloaded binaries
   and captures out of Git.
