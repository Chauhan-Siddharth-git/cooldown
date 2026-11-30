"""The `inet cooldown` nft table: rule ORDER is a survival requirement, and nft cannot see it.

`fib daddr oif missing` is also true for the box's own addresses. Without the
`fib daddr type local accept` line ahead of the rejects, the table refuses everything the
tailnet sends to the box -- SSH included, and SSH is tailnet-only -- so a reordering or a
"redundant line" cleanup locks the box at the next boot. `nft -c` passes either way: it
checks syntax and kernel support, not what a rule matches. Found 2026-11-30 in network
namespaces, before the first deploy.

Static on purpose: every copy of the ruleset in the repo is parsed and checked, so a copy
that drifts is caught as well as one that breaks.
"""
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CANDIDATES = (
    sorted(ROOT.glob("deploy/*-redirect.sh"))
    + [ROOT / "docker-entrypoint-tailscale.sh", ROOT / "PLAN.md"]
)

TABLE_RE = re.compile(r"^table inet cooldown \{\n(.*?)^\}", re.M | re.S)
CHAIN_RE = re.compile(r"^\s*chain (\w+) \{\n(.*?)^\s*\}", re.M | re.S)


def _rulesets():
    found = []
    for path in CANDIDATES:
        if path.exists():
            for body in TABLE_RE.findall(path.read_text()):
                found.append((path.name, body))
    return found


def _chains(body):
    chains = {}
    for name, text in CHAIN_RE.findall(body):
        lines = [re.sub(r"\s+#.*$", "", l).strip() for l in text.splitlines()]
        lines = [l.replace('"$IF"', '"tailscale0"') for l in lines if l]
        hook = re.match(r"type filter hook (\w+) priority (-?\d+);$", lines[0])
        assert hook, f"chain {name}: first line is not a base-chain declaration: {lines[0]}"
        chains[name] = (hook.group(1), int(hook.group(2)), lines[1:])
    return chains


RULESETS = _rulesets()


def test_rulesets_are_found():
    # A broken extraction would make every test below pass on nothing (CLAUDE.md, rule 6).
    names = {name for name, _ in RULESETS}
    assert any(n.endswith("-redirect.sh") for n in names), names
    assert all(len(_chains(body)) == 2 for _, body in RULESETS)


@pytest.mark.parametrize("name,body", RULESETS, ids=[n for n, _ in RULESETS])
def test_local_accept_comes_before_any_reject(name, body):
    hook, _, rules = _chains(body)["unroutable"]
    assert hook == "prerouting"
    assert rules[0] == 'iifname "tailscale0" fib daddr type local accept', \
        f"{name}: the box's own addresses must be exempted FIRST, or the tailnet is locked out"


@pytest.mark.parametrize("name,body", RULESETS, ids=[n for n, _ in RULESETS])
def test_route_rejects_only_touch_new_connections(name, body):
    _, _, rules = _chains(body)["unroutable"]
    missing = [r for r in rules if "fib daddr oif missing" in r]
    assert len(missing) == 2, missing
    # Per packet, a route that vanishes for two seconds resets every established flow.
    assert all("ct state new" in r and "reject" in r for r in missing), missing


@pytest.mark.parametrize("name,body", RULESETS, ids=[n for n, _ in RULESETS])
def test_quic_is_refused_before_unroutable(name, body):
    chains = _chains(body)
    q_hook, q_prio, q_rules = chains["quic"]
    u_hook, u_prio, _ = chains["unroutable"]
    assert q_rules == ['iifname "tailscale0" udp dport 443 counter reject']
    # Same hook, earlier priority: IPv6 QUIC with no route must get THIS reject (port
    # unreachable), not unroutable's generic "no route", which a client may wait out.
    assert (q_hook, u_hook) == ("prerouting", "prerouting")
    assert q_prio < u_prio
    # ...and both ahead of the mangle table (-150), where the QUIC DROP backstop lives.
    assert u_prio < -150


def test_every_copy_is_the_same_ruleset():
    shapes = {name: _chains(body) for name, body in RULESETS}
    first = next(iter(shapes.values()))
    assert all(s == first for s in shapes.values()), shapes
