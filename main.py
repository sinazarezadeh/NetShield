#!/usr/bin/env python3
"""NetShield — AI Intrusion Detection & Prevention System CLI."""
from __future__ import annotations

import sys

import click

from netshield.config import Config, set_config
from netshield.log.logger import setup_logger


# ---------------------------------------------------------------------------
# CLI root
# ---------------------------------------------------------------------------

@click.group()
@click.option(
    "--config", "-c",
    default="config/netshield.yaml",
    show_default=True,
    help="Path to YAML config file.",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Simulate iptables actions (safe for testing).",
)
@click.pass_context
def cli(ctx: click.Context, config: str, dry_run: bool) -> None:
    """NetShield — AI-powered network intrusion detection and prevention."""
    ctx.ensure_object(dict)
    cfg = Config.from_yaml(config)
    set_config(cfg)
    ctx.obj["config"] = cfg
    ctx.obj["dry_run"] = dry_run


# ---------------------------------------------------------------------------
# start
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--interface", "-i", default=None, help="Network interface to monitor.")
@click.pass_context
def start(ctx: click.Context, interface: str) -> None:
    """Start the NetShield detection engine."""
    from orchestrator import NetShieldOrchestrator

    cfg: Config = ctx.obj["config"]
    if interface:
        cfg.network.interface = interface

    setup_logger(
        level=cfg.logging.level,
        log_file=cfg.logging.file,
        json_format=cfg.logging.json_format,
    )

    orch = NetShieldOrchestrator(config=cfg, dry_run=ctx.obj["dry_run"])
    orch.start()


# ---------------------------------------------------------------------------
# train
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--epochs", default=50, show_default=True, help="Training epochs.")
@click.option("--samples", default=50_000, show_default=True, help="Samples per class.")
@click.option(
    "--output", "-o",
    default="models/netshield_model.h5",
    show_default=True,
    help="Destination path for the saved model.",
)
def train(epochs: int, samples: int, output: str) -> None:
    """Train the ML threat classification model."""
    import subprocess
    result = subprocess.run(
        [
            sys.executable, "models/train.py",
            "--epochs", str(epochs),
            "--samples", str(samples),
            "--output", output,
        ],
        check=False,
    )
    sys.exit(result.returncode)


# ---------------------------------------------------------------------------
# evaluate
# ---------------------------------------------------------------------------

@cli.command()
def evaluate() -> None:
    """Evaluate the trained model against a synthetic test set."""
    import subprocess
    result = subprocess.run([sys.executable, "models/evaluate.py"], check=False)
    sys.exit(result.returncode)


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------

@cli.command()
@click.pass_context
def status(ctx: click.Context) -> None:
    """Show blocked IPs and Redis queue stats."""
    from netshield.mitigation.iptables import IPTablesController
    from netshield.queue.redis_queue import RedisQueue

    iptables = IPTablesController(dry_run=ctx.obj["dry_run"])
    blocked = iptables.list_blocked()

    click.echo(f"\nBlocked IPs ({len(blocked)}):")
    for ip in blocked:
        click.echo(f"  {ip}")

    rq = RedisQueue()
    if rq.connect():
        stats = rq.get_stats()
        click.echo(f"\nRedis queue length: {stats.get('queue_length', 'n/a')}")


# ---------------------------------------------------------------------------
# blocklist
# ---------------------------------------------------------------------------

@cli.command()
@click.argument("action", type=click.Choice(["block", "unblock", "list", "flush"]))
@click.argument("ip", required=False)
@click.option("--duration", "-d", default=None, type=int, help="Block duration (seconds).")
@click.pass_context
def blocklist(ctx: click.Context, action: str, ip: str, duration: int) -> None:
    """Manage the IP blocklist manually.

    \b
    Actions:
      list       — show all currently blocked IPs
      block IP   — block an IP address
      unblock IP — unblock an IP address
      flush      — unblock all IPs
    """
    from netshield.mitigation.iptables import IPTablesController
    from netshield.mitigation.blocklist import BlocklistManager

    iptables = IPTablesController(dry_run=ctx.obj["dry_run"])
    mgr = BlocklistManager(iptables)

    if action == "list":
        blocked = mgr.get_blocked()
        if not blocked:
            click.echo("No IPs currently blocked.")
            return
        import datetime
        click.echo(f"{'IP':<20}  {'Expires':<24}  {'Remaining'}")
        click.echo("-" * 60)
        for b_ip, exp_ts in sorted(blocked.items()):
            exp_str = datetime.datetime.fromtimestamp(exp_ts).strftime("%Y-%m-%d %H:%M:%S")
            remaining = max(0, int(exp_ts - datetime.datetime.now().timestamp()))
            click.echo(f"{b_ip:<20}  {exp_str:<24}  {remaining}s")

    elif action == "block":
        if not ip:
            click.echo("Error: IP address required.", err=True)
            sys.exit(1)
        if mgr.block(ip, duration):
            click.echo(f"Blocked {ip}")
        else:
            click.echo(f"{ip} is already blocked or whitelisted.")

    elif action == "unblock":
        if not ip:
            click.echo("Error: IP address required.", err=True)
            sys.exit(1)
        if mgr.unblock(ip):
            click.echo(f"Unblocked {ip}")
        else:
            click.echo(f"{ip} was not in blocklist.")

    elif action == "flush":
        click.confirm("Flush ALL blocked IPs?", abort=True)
        iptables.flush_chain()
        click.echo("All IPs unblocked.")


if __name__ == "__main__":
    cli()
