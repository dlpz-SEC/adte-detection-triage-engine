# Runbook: roll back a bad deploy

Use this when a deploy of `main` to Railway is live and broken: `/health` fails, `/version`
shows the new commit but core pages error, or a regression is found in production.

## 1. Restore service first (Railway dashboard, about 2 minutes)

1. Open the ADTE service in Railway, then the **Deployments** tab.
2. Find the last deployment that worked (the one before the bad commit).
3. Open its **⋮** menu and choose **Rollback**. Railway redeploys that build's image; nothing
   is rebuilt from source.
4. Check, in order:
   - `/health` answers 200;
   - `/version` names the older, good commit;
   - `/api/examples` and `/api/mitre/map` answer 200.

`main` still contains the bad commit at this point, so the next merge to `main` would deploy it
again. Step 2 is not optional.

## 2. Fix `main` (through a pull request, like any change)

`main` is branch-protected, so the revert goes through a branch and CI:

```powershell
git -C <repo> fetch origin
git -C <repo> switch -c revert/<short-name> origin/main
git -C <repo> revert <bad-commit-sha>
git -C <repo> push -u origin revert/<short-name>
gh pr create --base main --head revert/<short-name> --title "revert: <what and why>"
```

When CI is green and the pull request merges, Railway deploys the reverted `main`. Confirm
`/version` shows the revert commit.

## 3. What a rollback does not undo

- **Data.** The audit database lives on a persistent Railway Volume (`/data`). Rolling back
  the code does not roll back rows that the bad deploy wrote, or a schema change it made. If
  the bad commit migrated the database, check that the older code still reads it before
  rolling back.
- **Environment variables.** Variables are not versioned with deploys. A bad variable edit is
  fixed by editing it back, then redeploying.
- **Sessions.** Logged-in users stay logged in across a rollback (sessions are on the Volume)
  unless the API key that minted them changed.

## 4. Afterwards

Add a `CHANGELOG.md` line for the revert. For anything a user could have noticed, add a short
postmortem under `docs/incidents/`.
