# Annex: elections (use with `gov-critical`)

Results transmission and collation systems (RTS/RTCS), voter registration, candidate nomination, results portals.

## Legal chain to confirm with the client
Ask for the applicable Elections Act and the electoral body's directions. Map, for every hop from the polling-station count to publication: who produces the figure, who signs, who transmits, who compiles, who alone may declare, and how long records must be kept for petitions. Typical features to check against the law (do not assume them):
- counting at the polling station in the presence of agents and observers;
- the presiding officer's signed result sheet as the authoritative source;
- only the electoral commission may declare results;
- secrecy of the vote (no link between a voter and a vote);
- petition periods during which records are evidence.

## Additional invariants
- No result is visible publicly or to unauthorised roles before the commission releases it; "provisional" figures are legally sensitive.
- Every published total can be traced to signed station sheets, and the photo or scan of each sheet is bound to the submitted figures by hash.
- Reconciliation rules (e.g. ballots received = issued + unused; cast = valid + invalid; sum of candidates = valid) send mismatches to quarantine, never silently accept or reject.
- The system never blocks the paper process.

## Additional mandatory coverage
- [ ] Station-to-device-to-officer binding enforced server-side
- [ ] Submissions before close of polls flagged
- [ ] Evidence image hash bound to the signed submission; storage write-once
- [ ] Statistical screening of results (turnout above registered voters, impossible reconciliations, digit patterns with stated caveats, timing anomalies)
- [ ] Observer and agent access model reviewed
- [ ] Retention and evidence preservation through the petition period

## Communication rule
After an election, findings are politically sensitive. Every statement about past results must say whether evidence of manipulation was found, not found, or could not be determined, with its limits. Weaknesses alone are never presented as proof that results were affected.
