# Synchronizing GENXT main

JAN's `main` branch is the development source for `genxnetwork/confido:main`.
Keep development in JAN; independent commits in GENXT `main` can prevent
synchronization. GENXT's default `legacy` branch preserves its original prototype.

The [sync workflow](../.github/workflows/sync-genxt-main.yml) runs in JAN after
each push to `main`, hourly at minute 17 UTC as a fallback, and on manual runs
from **Actions → Sync GENXT main → Run workflow**. Run it against JAN `main`.
GitHub can delay scheduled runs. The copy in GENXT `main` skips its job.

Updates are fast-forwards to the exact JAN commit, with no merge commits.
Equal revisions are a successful no-op. Divergent histories fail without
changing either branch. The workflow transfers only `main`; it does not copy
JAN tags or releases and does not change GENXT `legacy`.

## Authentication and releases

JAN's repository secret `JAN_MAIN_SYNC_SSH_KEY` holds a dedicated write deploy
key registered only on `genxnetwork/confido`, titled `JAN main synchronization`.
This allows synchronization of workflow files without storing a personal access
token. The runner reads both repositories over public HTTPS, never executes
source-repository code during the sync, and removes its temporary private-key
file after pushing.

An SSH push triggers the workflows present in GENXT `main`, including their
existing build and version-based publication rules. These workflows need their
own working runners and publication configuration in GENXT. Sync success does
not establish build or release success.

To rotate the credential, generate a new Ed25519 key pair, register its public
key as a write deploy key on GENXT Confido, replace `JAN_MAIN_SYNC_SSH_KEY` in
JAN, run the workflow, and remove the previous deploy key. Never commit the
private key. The pinned GitHub SSH host key must be updated if GitHub rotates it.

## Decision

Run the sync in JAN, where development pushes can trigger it immediately and
`main` is the default branch required for scheduled runs. The initial workflow
on GENXT `legacy` could not start on 2026-11-28 because GitHub reported an
account billing lock. This source-side workflow supersedes that arrangement
and also avoids depending on GENXT Actions availability for synchronization.

A write deploy key is scoped to the destination repository and can transfer
workflow changes; the standard JAN `GITHUB_TOKEN` cannot write to GENXT.
Stop on divergence rather than overwriting independent work.
