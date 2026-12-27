# Operations guide

## Rollout plan

1. **Inventory.** Describe your assets in `inventory.toml`: dependencies, criticality, software versions,
   allowed ports, certificates and the attributes used by intel checks.
2. **Dry run (1–2 weeks).** Set `dry_run = true`. AIPS detects, evaluates and decides; every decision appears in
   the audit log and the API, and nothing is executed. Review false positives, tune thresholds, and add
   maintenance windows and suppressions.
3. **Notify-only autonomy.** Set `max_autonomous_risk = "LOW"` and enable only the `CommandAdapter` templates for
   restart, scale-out and throttle.
4. **Widen gradually.** Raise the ceiling to MEDIUM for drift restore, port blocking and identity freeze. Keep
   HIGH risk behind approvals with the two-person rule.
5. **Drills.** `aips run` does a restore drill every `drill_interval_s` (7 days by default) and notifies you if it
   fails; `aips backup drill` does one now. Old snapshots are removed only when you run `aips backup prune`. Review
   `aips bench` results after each upgrade.

## Baselines

Capture the known-good configuration explicitly after a reviewed change:

```bash
curl -X POST -H "Authorization: Bearer $AIPS_API_TOKEN" -d '{"approved_by":"alice"}' \
     http://127.0.0.1:8780/baselines/web
```

## API reference

All endpoints except `/health` require `Authorization: Bearer <token>`.

| Method | Path | Body | Purpose |
|---|---|---|---|
| GET | `/health` | | liveness |
| GET | `/status` | | overview: incidents, valves, identity, backup, audit, detectors |
| GET | `/metrics` | | Prometheus metrics |
| GET | `/incidents?status=open` | | list incidents |
| GET | `/incidents/{id}` | | full incident with timeline |
| POST | `/incidents/{id}/close` | `by, resolution, false_positive` | human close |
| GET | `/approvals` | | pending approvals |
| POST | `/approvals/{id}/approve` | `approver, note` | approve (HIGH risk needs two distinct approvers) |
| POST | `/approvals/{id}/reject` | `approver, note` | reject; a note starting with "false positive" teaches the system |
| GET | `/valves` | | valve positions and modes |
| POST | `/killswitch` | `engaged, by, reason` | suspend or resume autonomy |
| POST | `/access-events` | `identity_id, action, resource, source_ip, success, session_id` | evaluate an access event (returns allow/deny + risk) |
| POST | `/findings` | `asset, title, severity, category, signal, confidence, source` | inject an external alert |
| POST | `/appeals` | `identity_id, submitted_by, reason` | appeal a freeze |
| POST | `/appeals/{id}/review` | `reviewer, grant, note, allow_action, allow_resource` | decide an appeal; optionally amend the boundary |
| POST | `/baselines/{asset}` | `approved_by` | record current config as known-good |
| GET | `/mesh` | | layer capabilities, call statistics, recent inter-layer calls |
| POST | `/mesh/call` | `target, capability, payload` | call a read-only capability (e.g. `L1.rescan`) |
| GET | `/experience?signal=&asset=` | | history summary, per-strategy track record, similar past episodes |
| POST | `/agents/check` | `agent, tool, args, session, cwd, call_id` | judge an AI agent's tool call before it runs ([AGENTS.md](AGENTS.md)) |
| POST | `/agents/result` | `call_id, success, output` | report what the call returned (scanned for prompt injection) |
| GET | `/agents?agent=&limit=` | | agent guard status and recent calls |
| POST | `/agents/{agent}/release` | `by, reason` | a human unfreezes an agent (URL-encode ids containing `/`) |
| GET | `/audit?limit=100&prefix=action.` | | audit records |
| GET | `/audit/verify` | | verify the hash chain |

## Integrations

* **Identity events.** Forward IdP sign-ins, cloud audit logs (CloudTrail, Azure Activity, GCP Audit) or
  reverse-proxy logs to `POST /access-events`. If the gateway enforces the `allowed` result, AIPS acts as an
  inline policy decision point.
* **Telemetry.** Write JSON lines (`{"type":"metric","asset":"api","metric":"error_rate","value":0.02}`) from
  any exporter and add the file under `[telemetry] jsonl`.
* **Actions.** Map action kinds to commands in `[adapter.commands]`. Each value is validated before substitution.
* **Valves.** Implement `apply_valve(asset, kind, position)` on your adapter to push rate limits to Envoy
  (`local_ratelimit`), NGINX (`limit_req`), an API gateway, or queue-consumer concurrency.
* **Notifications.** HTTPS webhooks in `[notify] webhooks` (Slack, Teams or PagerDuty bridges).

The API answers bad input with 400: text fields must be text, `grant`, `engaged` and `success` must be `true` or
`false`, `confidence` is 0 to 1, and a key may appear only once.

### Who may decide: personal tokens

The token in `AIPS_API_TOKEN` is *shared*: it is for programs. Give every human who decides something their own:

```toml
[api.people]
alice = "AIPS_TOKEN_ALICE"     # the environment variable that holds Alice's token (16+ characters)
bob = "AIPS_TOKEN_BOB"
```

* Approving, rejecting, closing incidents, reviewing appeals, setting baselines, releasing agents and *releasing* the
  kill switch then need a personal token. The audit log gets the token's owner, whatever name the body says.
* The shared token can still read, report events and findings, ask about agent calls, and *engage* the kill switch.
* Without `[api.people]` everybody looks the same, so the shared token counts as one person: it can't give both
  approvals of a HIGH-risk action. Alone? Set `two_person_rule_for_high = false` if you accept that.

### Restarts

`aips run` saves what it must not forget in `state.json` in the data folder, after every cycle and every human decision:
incidents, approvals, account freezes, appeals, learned account behaviour, the kill switch, throttled valves and rate
limits. It continues from there after a restart or a crash. An approved action that was interrupted is not run twice.

* The file is signed with the audit key (`AIPS_AUDIT_KEY`). Set one: without it, changes made on purpose go unnoticed.
* If the file is damaged, or gone although there was one, AIPS starts with the **kill switch engaged** and tells you.
  Check what was frozen or waiting (the audit log has it), then release the switch. The same happens after you change
  the audit key.
* After switching from `dry_run = true` to `false`, old incidents and approvals are dropped: nothing of them was real.
* Still forgotten: Level 2's evidence on cases that are not incidents yet, and statistical baselines. Both build up
  again within minutes. Run only one `aips run` per data folder.

## AIPS web (1.5)

The hub has its own HTTP surface: `POST /web/heartbeat|poll|result|status|storage/put|storage/get|sandbox/run|`
`approval/request`. Each needs a signed envelope from a member node with the right role. `GET /web/approvals`
and `POST /web/approve` are accepted on the hub machine only and need a token made with the human passphrase.

* Run the hub as its own user or on its own machine, with TLS (`--tls-cert/--tls-key`) on any real network.
* Back up `~/.aips-web/domain.json` offline. Anyone holding it can mint node keys.
* Lost or stolen machine: `aips web revoke NODE`. Its key stops working at once.
* Forgotten passphrase: `aips web reset-passphrase` with the recovery code.
* A quarantined node stays out until a human re-issues its credential (`aips web issue NODE`).

See [WEB.md](WEB.md).

## Runbook: common situations

| Situation | What to do |
|---|---|
| AIPS is doing something unexpected | `POST /killswitch {"engaged":true}`. All autonomy stops; approvals still work. |
| An incident is `failed` | Automation stopped after bounded attempts and rolled back reversible actions. See its timeline (`GET /incidents/{id}`). |
| A user was wrongly frozen | The user files `POST /appeals`; a different person reviews it with `grant=true`, optionally amending the boundary. |
| The mass change was legitimate (a migration, a big rename) | `aips backup resume --accept-changes --config ...`. Without `--accept-changes` replication resumes, but later snapshots are flagged again. |
| The main copy of the backups is lost | `aips backup restore --from-vault --target DIR --config ...` |
| Ransomware alert | Vault replication is already held. Approve `host.isolate` and `backup.restore` (two people). The vault is untouched. |
| Audit verification fails | Keep `audit.jsonl` and `audit.jsonl.head` together when you copy or rotate the log: without its head file a log counts as cut short. Otherwise: Treat it as a security incident. The first bad sequence number shows where tampering began. |
