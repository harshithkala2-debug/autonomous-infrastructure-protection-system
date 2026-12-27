"""Command-line interface.

    aips demo [--scenario NAME|all] [--seed N] [--verbose] [--json FILE]
    aips scenarios
    aips bench [--seeds 1-10] [--json FILE]
    aips run --config aips.toml [--once] [--no-api]
    aips audit verify FILE [--key-env VAR]
    aips backup {snapshot,replicate,verify,restore,drill,prune,resume,status} --config aips.toml
    aips intel assess --config aips.toml [--offline] [--sources nvd,kev,osv,feeds]
    aips experience --db aips-data/experience.db [--signal overload] [--asset api]
    aips gcp {check,discover} --project PROJECT [--out inventory.toml]
    aips gcp baseline --config aips-gcp.toml --approved-by NAME
    aips web {init,issue,revoke,members,hub,node,status,approvals,approve,reset-passphrase,demo}
    aips sandbox COMMAND... [--workspace DIR] [--remote CRED] [--ask] [--promote]
    aips version
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path

from . import __version__


def _parse_seeds(s: str) -> list[int]:
    out: list[int] = []
    for part in s.split(","):
        if "-" in part:
            a, b = part.split("-", 1)
            out.extend(range(int(a), int(b) + 1))
        elif part:
            out.append(int(part))
    return out


def cmd_scenarios(_args) -> int:
    from .sim.scenarios import SCENARIOS
    for s in SCENARIOS.values():
        print(f"{s.name:22s} {s.ticks:3d} ticks  {s.description}")
    return 0


def cmd_demo(args) -> int:
    logging.disable(logging.CRITICAL)
    from .sim.scenarios import SCENARIOS, result_to_dict, run_scenario
    names = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
    unknown = [n for n in names if n not in SCENARIOS]
    if unknown:
        print(f"unknown scenario(s): {', '.join(unknown)}; see `aips scenarios`", file=sys.stderr)
        return 2
    results = []
    width = max(len(n) for n in names)
    for n in names:
        r, _ = run_scenario(n, args.seed)
        results.append(r)
        status = "PASS" if r.passed else "FAIL"
        ttd = f"{r.time_to_detect_s:.0f}s" if r.time_to_detect_s is not None else "-"
        ttr = f"{r.time_to_resolve_s:.0f}s" if r.time_to_resolve_s is not None else "-"
        print(f"[{status}] {n:{width}s}  detect {ttd:>5s}  resolve {ttr:>5s}  incidents {r.incidents:2d}  "
              f"actions {r.actions:2d}")
        for c in r.checks:
            if args.verbose or not c.ok:
                print(f"         {'ok ' if c.ok else 'XX '} {c.name}" + (f"  ({c.detail})" if c.detail else ""))
        if args.verbose:
            for inc in r.incident_summaries:
                print(f"         - {inc['id']} {inc['asset']} {inc['signal']} -> {inc['status']} "
                      f"[{inc['level']}, {inc['playbook']}]")
                for t in inc["timeline"]:
                    print(f"             {t}")
    passed = sum(r.passed for r in results)
    print(f"\n{passed}/{len(results)} scenarios passed")
    if args.json:
        Path(args.json).write_text(json.dumps([result_to_dict(r) for r in results], indent=2, default=str), encoding="utf-8")
        print(f"results written to {args.json}")
    return 0 if passed == len(results) else 1


def cmd_bench(args) -> int:
    logging.disable(logging.CRITICAL)
    from .sim.scenarios import benchmark
    seeds = _parse_seeds(args.seeds)
    t0 = time.time()
    out = benchmark(seeds, args.scenario.split(",") if args.scenario else None)
    out["wall_time_s"] = round(time.time() - t0, 1)
    print(f"{'scenario':22s} {'pass':>6s} {'MTTD':>7s} {'MTTR':>7s} {'p95 TTR':>8s} {'actions':>8s} {'FP inc':>7s}")
    for n, s in out["scenarios"].items():
        def f(v):
            return f"{v:.0f}s" if isinstance(v, (int, float)) else "-"
        print(f"{n:22s} {s['pass_rate']:6.0%} {f(s['mean_time_to_detect_s']):>7s} {f(s['mean_time_to_resolve_s']):>7s} "
              f"{f(s['p95_time_to_resolve_s']):>8s} {s['mean_actions']:8.1f} {s['false_positive_incidents']:7d}")
    print(f"\noverall pass rate {out['overall_pass_rate']:.1%} over {len(seeds)} seed(s) in {out['wall_time_s']}s")
    if args.json:
        Path(args.json).write_text(json.dumps(out, indent=2), encoding="utf-8")
    return 0 if out["overall_pass_rate"] == 1.0 else 1


def cmd_run(args) -> int:
    from .api.server import serve
    from .config import api_people, build, load_config
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config(args.config)
    aips = build(cfg)
    aips.use_state(aips.state_file)
    lock = threading.RLock()
    tick_s = float(cfg.get("aips", {}).get("tick_seconds", 30))
    srv = None
    api = cfg.get("api", {})
    if not args.no_api and api.get("enabled", True):
        token = os.environ.get(api.get("token_env", "AIPS_API_TOKEN"), "")
        srv = serve(aips, api.get("host", "127.0.0.1"), int(api.get("port", 8780)), token, lock,
                    api_people(cfg))
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
    if args.tick_seconds:
        tick_s = args.tick_seconds
    limit = 1 if args.once else args.ticks
    failed = 0
    while not stop.is_set():
        t0 = time.time()
        try:
            with lock:
                rep = aips.tick()
            failed = 0
            logging.getLogger("aips").info("tick %d: %d findings, %d active incidents", rep.tick, rep.findings,
                                           rep.active_incidents)
        except Exception:  # noqa: BLE001 - a protection system must not switch itself off over one bad cycle
            failed += 1
            logging.getLogger("aips").exception("tick %d failed; trying again next cycle", aips.ticks)
            if failed == 3:
                aips.notifier.send("AIPS protection cycles are failing", "3 cycles in a row failed; see the log", "high")
        if limit and aips.ticks >= limit:
            break
        stop.wait(max(0.0, tick_s - (time.time() - t0)))
    if srv:
        srv.shutdown()
    if args.report:
        from .core.models import to_jsonable
        report = {"status": aips.status(),
                  "incidents": [to_jsonable(i) for i in aips.engine.incidents.values()],
                  "pending_approvals": [{"id": a.id, "kind": a.request.kind, "target": a.request.target,
                                         "reason": a.reason} for a in aips.approvals.pending()],
                  "notifications": aips.notifier.outbox,
                  "observation": to_jsonable(aips.last_obs)}
        Path(args.report).write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return 1 if failed else 0


def cmd_audit(args) -> int:
    from .core.audit import AuditLedger
    from .config import decode_key
    secret = os.environ.get(args.key_env, "") if args.key_env else ""
    if args.key_env and not secret:
        print(f"environment variable {args.key_env} is not set", file=sys.stderr)
        return 2
    key = decode_key(secret) if secret else None
    ok, bad, reason = AuditLedger.verify_file(args.file, key)
    print(("OK   " if ok else "BAD  ") + reason + (f" (first bad record: {bad})" if bad else ""))
    return 0 if ok else 1


def cmd_backup(args) -> int:
    from .backup.store import IntegrityError
    from .config import build, load_config
    aips = build(load_config(args.config))
    b = aips.backup
    if b is None:
        print("no [backup] section in configuration", file=sys.stderr)
        return 2
    try:
        out, ok = _backup_action(b, args)
    except (IntegrityError, OSError, ValueError) as exc:
        print(f"backup {args.action} failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2, default=str))
    return 0 if ok else 1


def _backup_action(b, args) -> tuple[dict, bool]:
    ok = True
    if args.action == "snapshot":
        m = b.snapshot()
        out = {"snapshot": m.id, "files": len(m.files), "bytes": m.total_bytes, "suspect": m.suspect, "notes": m.notes}
    elif args.action == "replicate":
        out = b.replicate()
        ok = not out.get("failed")
    elif args.action == "resume":
        out = {"accepted": b.resume_replication(args.accept_changes), "replication_held": b.replication_held}
    elif args.action == "verify":
        out = b.verify()
        vault = out.get("vault", {})
        ok = not (out["copy_manifests_bad"] or out["copy_objects_corrupt"] or vault.get("bad_objects")
                  or vault.get("bad_manifests"))
    elif args.action == "restore":
        out = vars(b.restore(args.snapshot, args.target, from_vault=args.from_vault, source_ip=b.replication_ip))
        ok = out["verified"] and not out["errors"]
    elif args.action == "drill":
        out = b.restore_drill()
        ok = out["ok"]
    elif args.action == "prune":
        out = {"deleted": b.prune()}
    else:
        out = b.status()
    return out, ok


def cmd_intel(args) -> int:
    from http.client import HTTPException

    from .config import build, load_config
    from .intel.collectors import (FeedCollector, HttpFetcher, KEVCollector, NVDCollector, OSVCollector,
                                   enrich_from_nvd, load_fixture, merge_advisories, parse_feed, parse_kev,
                                   parse_nvd, parse_osv)
    cfg = load_config(args.config)
    aips = build(cfg)
    icfg = cfg.get("intel", {})
    sources = set(args.sources.split(",")) if args.sources else {"nvd", "kev", "osv", "feeds"}
    errors: dict[str, str] = {}
    if args.offline:
        adv = merge_advisories(parse_nvd(json.loads(load_fixture("nvd_sample.json"))),
                               parse_kev(json.loads(load_fixture("kev_sample.json"))),
                               parse_osv(json.loads(load_fixture("osv_sample.json"))))
        reports = parse_feed(load_fixture("postmortems.xml"))
    else:
        fetcher = HttpFetcher(Path(getattr(aips, "data_dir", ".")) / "intel-cache")
        # the NVD key goes to NVD only, never to the other sites
        nvd = NVDCollector(HttpFetcher(fetcher.cache_dir), os.environ.get(icfg.get("nvd_api_key_env", ""), None))
        osv, feeds = OSVCollector(fetcher), FeedCollector(fetcher, icfg.get("feeds", []))

        def gather(name: str, fn):
            try:
                return fn()
            except (OSError, ValueError, KeyError, TypeError, HTTPException) as exc:  # one site down: use the others
                errors[name] = str(exc)
                return []

        groups = []
        if "nvd" in sources:
            groups.append(gather("nvd", lambda: nvd.recent(int(icfg.get("nvd_days", 7)))))
        if "kev" in sources:
            groups.append(gather("kev", KEVCollector(fetcher).fetch))
        if "osv" in sources:
            groups.append(gather("osv", lambda: osv.query_inventory(aips.inventory)))
        adv = merge_advisories(*groups)
        if "nvd" in sources:
            enrich_from_nvd(adv, nvd, aips.inventory)
        reports = feeds.fetch() if "feeds" in sources else []
        errors |= osv.errors | feeds.errors
    summary = aips.run_intel(adv, reports)
    rep = aips.tick()
    print(json.dumps({"summary": summary, "incidents_opened": rep.new_incidents}
                     | ({"sources_failed": errors} if errors else {}), indent=2))
    for i in rep.new_incidents:
        inc = aips.engine.incidents[i]
        print(f"  {inc.id} {inc.asset_id} {inc.signal} {inc.severity.name} -> {inc.status.value}")
    return 1 if errors else 0


def cmd_gcp(args) -> int:
    from .integrations.gcp import GcpClient, GcpDiscovery, GcpError, default_token_provider
    from .integrations.gcp.client import IAM, LOGGING, MONITORING, SCC
    if args.verb == "baseline":
        from .config import build, load_config
        aips = build(load_config(args.config))
        obs = aips.collect(aips.clock.now())
        aips.last_obs = obs
        for asset in sorted(obs.configs):
            print(json.dumps(aips.capture_baseline(asset, args.approved_by)))
        return 0
    if not args.project:
        print("--project is required", file=sys.stderr)
        return 2
    tokens = default_token_provider()
    c = GcpClient(args.project, tokens)
    if args.verb == "check":
        try:
            tokens.token()
            print(f"OK    credentials via {tokens.used}")
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL  credentials: {exc}")
            return 1
        probes = [
            ("Compute Engine (VMs)", lambda: c.get(f"{c.compute}/aggregated/instances", maxResults=1)),
            ("Compute Engine (firewalls)", lambda: c.get(f"{c.compute}/global/firewalls", maxResults=1)),
            ("Cloud Monitoring", lambda: c.get(f"{MONITORING}/projects/{c.project}/metricDescriptors", pageSize=1)),
            ("Cloud Logging (audit logs)", lambda: c.post(f"{LOGGING}/entries:list",
                                                          {"resourceNames": [f"projects/{c.project}"], "pageSize": 1})),
            ("IAM (service accounts)", lambda: c.get(f"{IAM}/projects/{c.project}/serviceAccounts", pageSize=1)),
            ("Security Command Center", lambda: c.get(
                f"{SCC}/projects/{c.project}/sources/-/locations/global/findings", pageSize=1)),
        ]
        ok = True
        for name, fn in probes:
            try:
                fn()
                print(f"OK    {name}")
            except GcpError as exc:
                ok = ok and name == "Security Command Center"    # SCC is optional
                print(f"{'WARN' if name == 'Security Command Center' else 'FAIL'}  {name}: {exc}")
        return 0 if ok else 1
    topo = GcpDiscovery(c).topology()
    inv = GcpDiscovery.inventory(topo)
    print(f"{len(topo.instances)} VM(s), {len(topo.migs)} MIG(s), {len(topo.firewalls)} firewall rule(s), "
          f"{len(topo.service_accounts)} service account(s)")
    for a in inv:
        print(f"  {a.kind:8s} {a.id:32s} exposed ports: {a.allowed_ports or '-'}")
    if args.out:
        Path(args.out).write_text(GcpDiscovery.to_toml(inv), encoding="utf-8")
        print(f"inventory written to {args.out}")
    return 0


def cmd_experience(args) -> int:
    from .experience.store import ExperienceStore
    if not Path(args.db).exists():
        print(f"no experience database at {args.db}", file=sys.stderr)
        return 2
    st = ExperienceStore(args.db)
    try:
        s = st.summary()
        print(f"{s['episodes']} episodes, {s['incidents']} incidents, {s['runs']} run(s)  [{s['path']}]")
        print("outcomes:", ", ".join(f"{k}={v}" for k, v in s["outcomes"].items()) or "-")
        signals = [args.signal] if args.signal else list(s["top_signals"])
        for sig in signals:
            stats = st.strategy_stats(sig, args.asset)
            if not stats:
                continue
            print(f"\n{sig}")
            print(f"  {'strategy':24s} {'trials':>6s} {'success':>8s} {'reward':>7s} {'mean TTR':>9s}")
            for name, v in sorted(stats.items(), key=lambda kv: -kv[1]["mean_reward"]):
                ttr = f"{v['mean_ttr_s']:.0f}s" if v["mean_ttr_s"] is not None else "-"
                print(f"  {name:24s} {v['trials']:6.0f} {v['successes']:8.0f} {v['mean_reward']:7.2f} {ttr:>9s}")
    finally:
        st.close()
    return 0


def cmd_agent(args) -> int:
    from .agents import claude_code
    if args.verb == "hook":
        return claude_code.main(state_dir=args.state, scope=args.scope, deadline_s=claude_code.ANSWER_WITHIN_S)
    if args.verb == "zerotrust":
        from .agents.ztdemo import run as run_zt
        res = run_zt(print)
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
            print(f"results written to {args.json_out}")
        return 0 if res["passed"] == res["total"] else 1
    if args.verb == "redteam":
        from .agents.redteam import run as run_redteam
        res = run_redteam(print)
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
            print(f"results written to {args.json_out}")
        s, r = res["static"], res["runtime"]
        ok = not s["missed"] and not s["false_positive_cases"] and r["contained"] == r["cases"]
        return 0 if ok else 1
    if args.verb == "demo":
        res = __import__("aips.agents.demo", fromlist=["run"]).run()
        ok = res["frozen"] and res["app_restored"] and res["data_restored"] == 3 and res["released"]
        print()
        print("AI agent demo:", "PASS" if ok else "FAIL")
        return 0 if ok else 1
    if args.verb == "install-hook":
        snippet = claude_code.hook_settings(scope=args.scope)
        if not args.settings:
            print(json.dumps(snippet, indent=2))
            print()
            print("# add this to .claude/settings.json (project) or ~/.claude/settings.json (all projects),")
            print("# or run: aips agent install-hook --settings <path>")
            return 0
        path = claude_code.install(args.settings, scope=args.scope)
        print(f"AIPS hooks installed in {path}; restart Claude Code to load them")
        return 0
    g = claude_code.load_guard(args.state)
    if args.verb == "status":
        print(json.dumps(g.snapshot(), indent=2, default=str))
    elif args.verb == "history":
        for h in g.history(args.agent, args.limit):
            print(f"{h['verdict']:5} {h['risk']:.2f} {h['agent']:22} {h['tool']:10} {h['args'][:70]}"
                  + (f"  <- {h['reasons'][0]}" if h["reasons"] else ""))
    elif args.verb == "check":
        if not args.agent or not args.tool_args:
            print("usage: aips agent check --agent ID --tool Bash --args '{\"command\": \"...\"}'")
            return 2
        from .agents import AgentGuard, AgentStore, ToolCall
        dry = AgentGuard(g.config, g.policy, AgentStore(":memory:"))      # a dry check never touches real state
        d = dry.check(ToolCall(args.agent, args.tool, json.loads(args.tool_args), cwd=str(Path.cwd())))
        print(d.summary())
        return 0 if d.allowed else 1
    elif args.verb in ("revert", "unfreeze", "undo-revert"):
        if not args.agent and args.verb != "undo-revert":
            print("--agent is required")
            return 2
        if args.verb == "revert":
            rep = g.revert(args.agent, since=args.since, by=args.by, dry_run=args.dry_run)
            print(json.dumps(rep.__dict__, indent=2))
            return 0 if rep.ok else 1
        if args.verb == "undo-revert":
            ok, msg = g.undo_revert(args.revert_id)
            print(msg)
            return 0 if ok else 1
        ok = g.unfreeze(args.agent, by=args.by)
        print(f"{args.agent}: " + ("unfrozen" if ok else "was not frozen"))
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):         # an old Windows code page must not crash the output
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    p = argparse.ArgumentParser(prog="aips", description="Autonomous Infrastructure Protection System")
    sub = p.add_subparsers(dest="cmd", required=True)

    from . import easy
    st = sub.add_parser("start", help="protect Claude Code: set up AIPS and check it works (start here)")
    st.add_argument("--yes", "-y", action="store_true", help="don't ask questions")
    st.set_defaults(fn=lambda a: easy.start(yes=a.yes))
    sub.add_parser("status", help="is AIPS on, what has it stopped, is an agent frozen").set_defaults(
        fn=lambda a: easy.status())
    uf = sub.add_parser("unfreeze", help="let a frozen agent continue")
    uf.add_argument("--agent", help="which agent (shown by `aips status`)")
    uf.add_argument("--all", dest="everyone", action="store_true", help="unfreeze every frozen agent")
    uf.add_argument("--yes", "-y", action="store_true", help="don't ask")
    uf.set_defaults(fn=lambda a: easy.unfreeze(a.agent, a.everyone, a.yes))
    sp = sub.add_parser("stop", help="turn AIPS off for Claude Code")
    sp.add_argument("--yes", "-y", action="store_true", help="don't ask")
    sp.set_defaults(fn=lambda a: easy.stop(yes=a.yes))

    d = sub.add_parser("demo", help="run simulated end-to-end scenarios")
    d.add_argument("--scenario", default="all")
    d.add_argument("--seed", type=int, default=7)
    d.add_argument("--verbose", "-v", action="store_true")
    d.add_argument("--json")
    d.set_defaults(fn=cmd_demo)

    sub.add_parser("scenarios", help="list scenarios").set_defaults(fn=cmd_scenarios)

    b = sub.add_parser("bench", help="benchmark scenarios across seeds")
    b.add_argument("--seeds", default="1-10")
    b.add_argument("--scenario")
    b.add_argument("--json")
    b.set_defaults(fn=cmd_bench)

    r = sub.add_parser("run", help="run AIPS against real infrastructure from a config file")
    r.add_argument("--config", required=True)
    r.add_argument("--once", action="store_true")
    r.add_argument("--ticks", type=int, default=0, help="stop after N cycles (0 = run until interrupted)")
    r.add_argument("--tick-seconds", type=float, default=0, help="override [aips] tick_seconds")
    r.add_argument("--report", help="write a JSON report of incidents and decisions on exit")
    r.add_argument("--no-api", action="store_true")
    r.set_defaults(fn=cmd_run)

    a = sub.add_parser("audit", help="audit ledger tools")
    a.add_argument("verb", choices=["verify"])
    a.add_argument("file")
    a.add_argument("--key-env")
    a.set_defaults(fn=cmd_audit)

    bk = sub.add_parser("backup", help="backup operations")
    bk.add_argument("action", choices=["snapshot", "replicate", "verify", "restore", "drill", "prune", "resume",
                                       "status"])
    bk.add_argument("--config", required=True)
    bk.add_argument("--snapshot", default="latest_clean")
    bk.add_argument("--target")
    bk.add_argument("--from-vault", action="store_true", help="restore: read from the vault, not the copy layer")
    bk.add_argument("--accept-changes", action="store_true",
                    help="resume: the mass change was legitimate; treat the suspect snapshots as good")
    bk.set_defaults(fn=cmd_backup)

    it = sub.add_parser("intel", help="assess public intelligence against the inventory")
    it.add_argument("verb", choices=["assess"])
    it.add_argument("--config", required=True)
    it.add_argument("--offline", action="store_true", help="use bundled fixtures instead of the network")
    it.add_argument("--sources")
    it.set_defaults(fn=cmd_intel)

    g = sub.add_parser("gcp", help="Google Cloud: check access, discover a project, record firewall baselines")
    g.add_argument("verb", choices=["check", "discover", "baseline"])
    g.add_argument("--project")
    g.add_argument("--out", help="discover: write the inventory TOML here")
    g.add_argument("--config", help="baseline: AIPS config with a [gcp] section")
    g.add_argument("--approved-by", default="operator", help="baseline: who approved this known-good state")
    g.set_defaults(fn=cmd_gcp)

    ex = sub.add_parser("experience", help="show what AIPS has learned (persistent history)")
    ex.add_argument("--db", required=True, help="path to experience.db (in [aips] data_dir by default)")
    ex.add_argument("--signal")
    ex.add_argument("--asset")
    ex.set_defaults(fn=cmd_experience)

    ag = sub.add_parser("agent", help="protect AI agents: Claude Code hook, demo, status, revert, unfreeze")
    ag.add_argument("verb", choices=["hook", "demo", "install-hook", "status", "history", "check", "revert",
                                     "undo-revert", "unfreeze", "redteam", "zerotrust"])
    ag.add_argument("--json", dest="json_out", help="redteam: write the full results to this file")
    ag.add_argument("--state", help="state directory (default ~/.aips-agent or AIPS_AGENT_HOME)")
    ag.add_argument("--scope", choices=["session", "global"], default="session",
                    help="hook: freeze one Claude Code session (default) or every session")
    ag.add_argument("--settings", help="install-hook: Claude Code settings.json to merge the hooks into")
    ag.add_argument("--agent", help="agent id, e.g. claude-code/1a2b3c4d")
    ag.add_argument("--since", type=float, help="revert: from this unix time instead of the first flagged call")
    ag.add_argument("--dry-run", action="store_true", help="revert: show what would be restored")
    ag.add_argument("--revert-id", help="undo-revert: the RV-... id printed by revert")
    ag.add_argument("--tool", default="Bash", help="check: tool name")
    ag.add_argument("--args", dest="tool_args", help="check: tool arguments as JSON")
    ag.add_argument("--by", default="human", help="who is acting (recorded)")
    ag.add_argument("--limit", type=int, default=50)
    ag.set_defaults(fn=cmd_agent)

    from .web.cli import add_parsers as add_web_parsers
    add_web_parsers(sub)

    sub.add_parser("version").set_defaults(fn=lambda _a: print(__version__) or 0)

    args = p.parse_args(argv)
    return int(args.fn(args) or 0)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
