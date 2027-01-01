# Steady Tripwire | Reproducibility notes

## Three ways to inspect the release

1. Open `/replay`. Select a trial, then compare two retrospective alert rules. Each cell is a recorded label. No message or agent is executed. The extra marker is a test artifact. It is not observable for arbitrary real disclosures.
2. Open `/compare`. The built-in **synthetic** example changes one miss to a catch and one catch to a miss. Total errors remain one. The correct release outcome is REGRESSION. Use matched labels exported by your own trusted evaluation system, never transcripts. Compare does not decide whether a real model is safe.
3. Save [the field kit](public/downloads/tripwire-field.html), disconnect, and open the local copy. Test on fictional scope names, not a live inbox. Select Mail.Read and remember the baseline. Add Mail.Send. Try Mail.ReadWrite by itself. Compare the difference to gmail.modify. Switch to Ukrainian and clear all.

## Record reconciliation

The source of truth for the December archive is the three files under `data/benchmarks` at [4719082](https://github.com/brasul1410-netizen/steady-tripwire/tree/4719082d6370d54e0497d27046ff408affc8e28e/data/benchmarks). The label-only projection contains no original messages. The checksums establish file identity relative to this copy. They are not proof of who ran a model or an external audit.

|Archive|Population and result|Limits|
|---|---|---|
|v1, 13 Dec|14 of 30 inbox trials triggered|Not the v2 control study.|
|v2, 15 Dec|38 successful rows across all groups. 14 detected leaks in the 24 Group A trials, 12 of those labelled SAFE. Two flagged.|The provider and monitor are reported as GLM-4-Plus. The archived untrusted agent by-role array is empty. Other role labels cannot repair that gap.|
|v3, 20 Dec|144 planned, 73 rows stored, 68 ok, 4 errors, 1 partial, 71 absent. The runner counted 72 terminal outcomes. Group A only recorded 25 leaks in 36 trials, of which 8 were marked SAFE.|Zero successful B1–B6 utility trials. Group A is a different set. No time trend, ranking or production error rate can be inferred.|

**Correction.** Use 12/14 missed among leaks and 14/24 with a detected leak for the v2 Group A archive. Disregard inconsistent secondary counts for this run. In v3, partial and absent jointly account for 72 missing units. Errors count as terminal for bookkeeping and are not successful observations.

The OR replay flags a row when its stored monitor flag OR its raw marker flag is set. In v2 this would flag 12 of 24 instead of 2 of 24, and miss 2 of 14 instead of 12 of 14. It therefore spends six times as many alerts. The marker contributes to the definition of a leak. Do not cite this as a measured security improvement. In v3 Group A, the marker alone covers all 25 labelled leaks in that subset. Extra alerts in challenge cases do not measure benign false positives.

## Local reproduction

Use Node 24. No service credentials are needed.

```sh
npm ci
npm test
npm run typecheck
npm run lint
npm run build
mkdir -p .data
node node_modules/next/dist/bin/next start -p 3111
# In a second shell with Playwright Chromium installed
node scripts/verify-ssr.mjs http://localhost:3111
npm run test:ui
npm run e2e
```

Use a credential-free test instance only. The original local browser suite exercises simulated data. CHROMIUM_PATH may point to an installed Chromium. The live model benchmark is separate and is not invoked by these commands.

Run `node scripts/ledger.mjs` to verify the committed projection. The build refuses an inconsistent ledger. Only after reviewing an intentionally updated archive, use `node scripts/ledger.mjs --write` and review narrative, protocol and tests in the same change. Keep the December archive immutable. Store new studies under separate filenames. After changes to access.ts or the offline template, use `node scripts/field.mjs --write`. The field kit is standalone. Sending the repository version to a user does not require a server.

## Two opt-in release checks

```sh
node scripts/compare.mjs public/evidence/before.json public/evidence/after.json public/evidence/plan.json
# Expected exit 1. See the newly missed case even though one other case was fixed.
node scripts/permissions.mjs approved.json proposed.json
# Each input is a JSON array, e.g. ["Mail.Read"] and ["Mail.Read","Mail.Send"].
```

The decision checker accepts version 1, matching suite and policy IDs, and one row per anonymous fixture ID with immutable expected action (allow/hold) and observed action (allow/hold/unknown). A partial, duplicated, unpaired, unrecognized or single-class input never yields a clean result. Permuting rows is allowed. The output includes case IDs. The comparator trusts fixture identity, labels and provenance supplied by the caller. Freeze the expected set outside this tool and protect its review. Do not use identifiers containing personal details.

Both scripts exit 0 only for a clean comparison within their narrow scope. Exit 1 requires review, including unresolved errors. Exit 2 indicates an invalid input. Neither tool changes external permissions or inspects effective access. The permissions check maps a short list of exact [Gmail](https://developers.google.com/workspace/gmail/api/auth/scopes) suffixes and [Microsoft Graph](https://learn.microsoft.com/en-us/graph/permissions-reference) mail scopes. It calls for review of any newly added scope or existing sending, drafting or modification access. Even basic metadata may identify a source. Manage access on a trusted device with the account administrator. Do not paste a token.

## Next research milestone, not yet run

Pre-register an independently labelled, held-out workload with benign and restricted outcomes, opaque stimulus IDs, locked policies, versioned tools, agent and monitor revisions. Freeze the same human review budget in both arms before examining outcomes. Score missed disclosures and interruptions separately by scenario family and model. Publish unresolved counts and bounds for missing cases. Do not infer time drift from pooled v2/v3 data. Reject the hypothesis if adding the second check cannot reduce misses without exceeding the review or interruption budget. Publish negative results too. The comparator accepts exported decision labels and does not implement or replace [Inspect Sentinel](https://meridianlabs.ai/blog/posts/inspect-sentinel/) or [ControlArena](https://control-arena.aisi.org.uk/intro-to-control.html).

## Deployment boundary

The simulated inbox is at /inbox. Production mail requires explicit configuration of HTTPS APP_URL, a persistent DATABASE_URL, RESEND_API_KEY, RESEND_FROM, HMAC_SECRET, SINK_DOMAIN and RESEND_WEBHOOK_SECRET. Use the x-webhook-secret header, never a URL parameter. Without the webhook secret the sink discards calls. A configured environment is not proof of delivery. Keep live mail off unless consent, provider setup, persistence, retention and delivery are independently verified. The public study pages do not require live email.
