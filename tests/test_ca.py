"""The CA is constrained to the hosts this box gates, and the constraint is enforced.

The SD card is unencrypted, so the key is copyable and that is accepted by design. What
is NOT accepted is the copy being worth a trust anchor for every site on the internet.
These tests assert the thing that limits the damage, and — because a name-constraints
extension that is present but ignored looks exactly like one that works — they assert it
by *verifying certificates*, not by reading the extension back out.
"""
import os
import re
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "deploy"))

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None,
                                reason="needs the openssl CLI")


@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    """One CA for the whole module — RSA keygen is not free, and every test below asks
    the same CA a different question."""
    d = tmp_path_factory.mktemp("ca")
    r = subprocess.run([os.path.join(ROOT, "deploy", "gen_ca.sh"), str(d)],
                       capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, f"gen_ca.sh failed:\n{r.stdout}\n{r.stderr}"
    return d


def _verify(ca_dir, host, extra_san=None):
    """Sign a leaf for `host` with the CA and ask openssl to verify the chain.
    True = the CA is able to vouch for that host."""
    key, csr, crt = (str(ca_dir / f"probe.{x}") for x in ("key", "csr", "crt"))
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key, "-out", csr, "-subj", f"/CN={host}"],
                   capture_output=True, timeout=60, check=True)
    ext = str(ca_dir / "probe.ext")
    with open(ext, "w") as f:
        san = f"DNS:{host}" + (f",{extra_san}" if extra_san else "")
        f.write(f"subjectAltName={san}\n")
    subprocess.run(["openssl", "x509", "-req", "-in", csr,
                    "-CA", str(ca_dir / "mitmproxy-ca-cert.pem"),
                    "-CAkey", str(ca_dir / "mitmproxy-ca.pem"),
                    "-CAcreateserial", "-out", crt, "-days", "1", "-extfile", ext],
                   capture_output=True, timeout=60, check=True)
    out = subprocess.run(["openssl", "verify", "-CAfile",
                          str(ca_dir / "mitmproxy-ca-cert.pem"), crt],
                         capture_output=True, text=True, timeout=60)
    return out.returncode == 0


# Hosts the box gates, so the CA must be able to vouch for them or browsing breaks.
IN_SCOPE = ["www.reddit.com", "reddit.com", "www.youtube.com", "open.spotify.com",
            "www.cnn.com", "bbc.co.uk", "www.bbc.co.uk", "m.facebook.com", "mitm.it",
            "www.instagram.com"]

# Hosts it does not gate. A stolen key must be useless against every one of these.
# evil-reddit.com and reddit.com.attacker.io are F4's shapes: a substring test would have
# matched them, and the DNS constraint semantics reject them for the same reason
# host_matches() does.
OUT_OF_SCOPE = ["mybank.example", "accounts.google.com", "login.microsoftonline.com",
                "github.com", "evil-reddit.com", "reddit.com.attacker.io",
                # Instagram is permitted as www. ONLY: a DNS constraint covers every
                # subdomain of what it permits, so permitting the bare name would let a
                # stolen key vouch for the API and DM-realtime hosts as well.
                "instagram.com", "i.instagram.com", "edge-chat.instagram.com",
                "graph.instagram.com"]


@pytest.mark.parametrize("host", IN_SCOPE)
def test_the_ca_can_vouch_for_every_gated_host(ca, host):
    """If this fails the box cannot intercept that site at all — the gate breaks, which
    is a louder failure than the one below but a failure all the same."""
    assert _verify(ca, host), f"{host} is gated but the CA cannot vouch for it"


@pytest.mark.parametrize("host", OUT_OF_SCOPE)
def test_a_stolen_ca_cannot_vouch_for_anything_else(ca, host):
    """The whole point. Whoever copies the card gets a key that works against the
    distraction sites and nothing else — not your bank, not your email."""
    assert not _verify(ca, host), (
        f"the CA signed a usable cert for {host}, which is outside its constraints — "
        f"a stolen key is a trust anchor for the whole internet again")


# The destination IP mitmproxy puts in the SAN in transparent mode. Any address works;
# these are just plausible ones.
TRANSPARENT_IPS = ["IP:142.250.190.46", "IP:151.101.65.140", "IP:2607:f8b0:4006:802::200e"]


@pytest.mark.parametrize("ip_san", TRANSPARENT_IPS)
def test_the_ca_can_vouch_for_a_transparently_proxied_host(ca, ip_san):
    """A leaf carrying the destination IP alongside the hostname must still validate.

    This is the shape mitmproxy actually mints for a transparently-proxied client, and it
    is not optional: addons/tlsconfig.py appends the server address to the SAN
    unconditionally, and in transparent mode that address is an IP from SO_ORIGINAL_DST.

    The CA used to carry `excluded;IP:0.0.0.0/0` on the reasoning that a name type absent
    from the permitted subtrees is unconstrained. Correct in the abstract, and it rejected
    every certificate the box issued to the phone -- an excluded-subtree violation on every
    gated site. Devices on the REGULAR proxy port were fine, because there the destination
    arrives as a hostname via CONNECT, so the laptop passed every test while the phone
    failed completely and the constraint looked innocent.

    Kept as a standing test because the exclusion is the obvious thing to re-add: it reads
    like tightening, and nothing else here would notice it had broken every device that
    reaches the box transparently.
    """
    assert _verify(ca, "www.reddit.com", extra_san=ip_san), (
        f"the CA cannot vouch for a leaf carrying {ip_san} -- transparent-mode clients "
        "will reject every gated site (see F38)")


@pytest.mark.parametrize("host", OUT_OF_SCOPE)
def test_an_ip_san_does_not_smuggle_an_out_of_scope_host(ca, host):
    """Permitting IPs must not weaken the DNS bound, which is the property that matters.

    Attaching an IP SAN is not a way to get a certificate for a name the CA may not vouch
    for: the DNS name is still checked against the permitted subtrees on its own.
    """
    assert not _verify(ca, host, extra_san="IP:142.250.190.46"), (
        f"the CA signed {host} when an IP SAN was attached -- the DNS constraint is "
        "being bypassed")


def test_the_constraints_and_the_decrypt_allowlist_come_from_one_list(ca):
    """CLAUDE.md tracks three places that must agree about which hosts are gated. The CA
    is a fourth, and the failure mode is asymmetric: a domain in --allow-hosts but not in
    the constraints means the proxy intercepts a site it cannot produce a valid cert for,
    so that site breaks with a certificate error.

    That asymmetry is now ALSO a feature, used once and on purpose. gen_allow_hosts.BLOCKED
    lists hosts intercepted precisely so they break -- a native app cannot be gated, so the
    only lever is on or off, and letting the client's own certificate validation refuse the
    connection is a stronger block than anything the proxy could apply itself. The addon
    logs "[BLOCK] <sni>" so it is no longer "no other signal".

    And a second time, for the opposite reason: gen_allow_hosts.WITNESS (www.google.com)
    is intercept-attempted only so the addon sees its SNI and passes it through unread;
    leaving it out of the constraints makes a failure of that hook break Google loudly
    rather than decrypt it. The next test pins that the divergence is exactly BLOCKED +
    WITNESS and nothing else.

    Asserted against the derivation rather than the file, so this cannot pass by both
    being wrong in the same way."""
    import gen_allow_hosts

    text = (ca / "mitmproxy-ca-cert.pem").read_text()
    dump = subprocess.run(["openssl", "x509", "-noout", "-text"],
                          input=text, capture_output=True, text=True, timeout=60).stdout
    permitted, seen_permitted = set(), False
    for line in dump.splitlines():
        line = line.strip()
        if line == "Permitted:":
            seen_permitted = True
        elif line == "Excluded:":
            seen_permitted = False
        elif seen_permitted and line.startswith("DNS:"):
            permitted.add(line[4:])
    assert permitted, "no permitted DNS subtrees parsed out of the CA — " \
                      "an empty set would make every assertion below vacuous"
    assert permitted == set(gen_allow_hosts.domains()), (
        f"only in CA: {sorted(permitted - set(gen_allow_hosts.domains()))}; "
        f"only in allowlist: {sorted(set(gen_allow_hosts.domains()) - permitted)}")


def _decrypt_regex(g):
    """The --allow-hosts regex exactly as the generator emits it (single-$ form)."""
    import re
    return re.compile("|".join(g.host_pattern(h) for h in g.decrypt_hosts()))


def test_only_deliberately_blocked_hosts_are_intercepted_without_being_vouched_for():
    """--allow-hosts may exceed the CA's reach only for hosts listed as blocked or witnessed.

    Intercepting a host the CA cannot vouch for breaks it -- which is the point for
    gen_allow_hosts.BLOCKED and a silent outage for anything else. Before that list
    existed the two sets were identical and any gap was a bug; now the gap is meaningful,
    so it has to be exactly the blocklist plus the witness list rather than merely
    non-empty.

    "Vouched for" is judged the way a client judges it, by the RFC 5280 subtree rule
    (a constraint covers its name and every subdomain), not by string equality: since
    APEX_ONLY, --allow-hosts names m.soundcloud.com while the CA permits soundcloud.com.

    This is the test that would catch someone adding a gated site to --allow-hosts and
    forgetting the CA rotation: the site would break with a certificate error, look like a
    trust problem, and take an evening to trace.
    """
    import addon
    import gen_allow_hosts as g

    vouched, intercepted = set(g.domains()), set(g.decrypt_hosts())
    assert vouched, "no vouched-for domains parsed; the comparison below would be vacuous"

    def covered(h):
        # addon.host_matches IS the RFC 5280 subtree rule (name or any subdomain), and
        # CLAUDE.md says hostnames are compared there and nowhere else.
        return addon.host_matches(h, vouched)

    rx = _decrypt_regex(g)
    unintercepted = [d for d in vouched if not rx.search(d)]
    assert not unintercepted, (
        f"the CA vouches for hosts the proxy never intercepts: {sorted(unintercepted)}")
    # WITNESS (www.google.com) is the second deliberate gap: intercept-attempted so the
    # addon sees the SNI, then passed through unread. NOT vouched -- if the hook ever fails
    # to ignore it, the CA's constraints make Google fail loudly instead of decrypting it.
    expected = set(g.BLOCKED) | set(g.WITNESS)
    unvouched = {h for h in intercepted if not covered(h)}
    assert unvouched == expected, (
        f"intercepted-but-unvouched should be exactly BLOCKED + WITNESS. "
        f"unexplained: {sorted(unvouched - expected)}; "
        f"declared but absent: {sorted(expected - unvouched)}")
    assert not (set(g.WITNESS) & vouched), "a witness host is vouched for: it would be decrypted"
    assert not any(covered(h) for h in g.WITNESS), (
        "a witness host falls under a constraint's subtree: it would be decrypted")
    assert set(g.WITNESS) == {"www.google.com"}, "WITNESS is exactly one host, never bare google.com"
    assert not any(f"={h}" in g.name_constraints() for h in g.WITNESS), (
        "a witness host is in the CA's name constraints")
    # A blocked host must never creep into the vouched set -- that would silently turn the
    # block off, because the CA could then issue a certificate the client accepts.
    assert not any(covered(h) for h in g.BLOCKED), (
        f"{sorted(h for h in g.BLOCKED if covered(h))} is both blocked and vouched for, "
        f"which means it is not blocked at all")


def test_the_only_vouched_names_whose_subdomains_are_not_intercepted_are_APEX_ONLY():
    """The third deliberate gap, and the one in the other direction: the CA vouches for a
    whole subtree (RFC 5280), --allow-hosts decrypts one exact host of it.

    vimeo.com and soundcloud.com live on the apex, so the constraint has to be the apex --
    but player.vimeo.com and w.soundcloud.com are EMBEDS on other sites and api*.* are the
    native apps' hosts, so decrypting the subtree would gate every embedded video on the
    web and break pinned apps. Every vouched name must admit its subdomains to the
    allowlist EXCEPT those listed in APEX_ONLY; and each listed exception must still be an
    exception (CLAUDE.md, rule 10: an exemption that exempts nothing is indistinguishable
    from one that permits everything).
    """
    import addon
    import gen_allow_hosts as g

    rx = _decrypt_regex(g)
    vouched = set(g.domains())
    assert len(vouched) > 90, "domains() parsed to almost nothing; the loop below is vacuous"
    exact_only = {d for d in vouched if not rx.search("zz-probe." + d)}
    assert exact_only == set(g.APEX_ONLY), (
        f"names whose subdomains are not decrypted: {sorted(exact_only)}; declared "
        f"APEX_ONLY: {sorted(g.APEX_ONLY)}")
    for d in g.APEX_ONLY:
        assert d in vouched, f"{d} is APEX_ONLY but the CA does not vouch for it"
        assert rx.search(d), f"{d} is APEX_ONLY but not even the apex is decrypted"
        assert not rx.search("zz-probe." + d), f"{d} is declared APEX_ONLY but its subdomains are decrypted"
    # Every page host that APEX_ONLY decrypts is the apex itself or under one, so the CA
    # can actually sign for it.
    for h in g.APEX_PAGE_HOSTS:
        assert addon.host_matches(h, g.APEX_ONLY), (
            f"{h} is in APEX_PAGE_HOSTS but under no APEX_ONLY name")
    # And every APEX_ONLY name has at least its own apex as a page host.
    assert set(g.APEX_ONLY) <= set(g.APEX_PAGE_HOSTS)


def test_mitmproxy_uses_the_ca_we_generated(ca):
    """mitmproxy generates its own unconstrained CA when confdir has none. The generator
    writes the layout it expects, so it adopts ours instead of silently making a new one
    — which would undo all of the above without changing any output anyone reads."""
    from mitmproxy import certs
    import pathlib

    store = certs.CertStore.from_store(pathlib.Path(str(ca)), "mitmproxy", 2048)
    entry = store.get_cert("www.reddit.com", ["www.reddit.com"])
    issued = entry.cert.to_pem().decode()
    (ca / "mitm_leaf.pem").write_text(issued)
    out = subprocess.run(["openssl", "verify", "-CAfile",
                          str(ca / "mitmproxy-ca-cert.pem"), str(ca / "mitm_leaf.pem")],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, (
        "a cert mitmproxy issued does not chain to our constrained CA — it is probably "
        f"using one of its own: {out.stdout}{out.stderr}")


def test_rotation_verifies_the_new_ca_before_restarting_the_proxy():
    """Order-of-operations, asserted against the source because the failure is invisible
    in the result.

    mitmproxy generates a fresh UNCONSTRAINED CA whenever confdir is empty. So a rotation
    that restarts the proxy first and checks afterwards finds a perfectly good
    certificate file, reports success, and has silently thrown away the constraint. This
    was written after doing exactly that: the check has to come before the restart.
    """
    src = open(os.path.join(ROOT, "rotate-ca.sh")).read()
    check = src.find('grep -q "Name Constraints"')
    restart = src.find('systemctl restart "$SERVICE"\nNEWFP')
    assert check != -1, "rotate-ca.sh no longer verifies the new CA is constrained"
    assert restart != -1, "could not locate the post-rotation restart — update this test"
    assert check < restart, (
        "rotate-ca.sh restarts the proxy before confirming the new CA is constrained; "
        "mitmproxy will fill an empty confdir with an unconstrained CA and the check "
        "will then pass against it")


def test_rotation_repins_the_fingerprint_the_audit_compares_against():
    """A deliberate rotation must not look like the theft the pin exists to detect.

    cooldown-audit.sh notes "CA FINGERPRINT CHANGED" on any mismatch and only writes the
    baseline when the file is empty, so without this the hourly audit reports a finding
    forever after every rotation. A detector that cries wolf after every legitimate
    change is one you learn to ignore, which is the same as not having it.

    Asserted against the source, and against the audit's own path, so the two cannot
    drift to different files and both look correct in isolation.
    """
    rot = open(os.path.join(ROOT, "rotate-ca.sh")).read()
    audit = open(os.path.join(ROOT, "deploy", "cooldown-audit.sh")).read()

    pin_paths = re.findall(r"^PIN=(\S+)", audit, re.M)
    assert pin_paths, "could not find PIN= in cooldown-audit.sh — update this test"
    assert pin_paths[0] in rot, (
        f"rotate-ca.sh does not touch the audit baseline {pin_paths[0]}; a rotation will "
        f"trip 'CA FINGERPRINT CHANGED' every hour until it is cleared by hand")

    repin = rot.find(pin_paths[0])
    newfp = rot.find("NEWFP=")
    assert newfp < repin, "re-pin must come after the new fingerprint is known"


def test_the_generator_refuses_to_ship_an_unconstrained_ca(tmp_path):
    """gen_ca.sh verifies its own output before installing it. Prove that check can fail:
    point it at a derivation that permits everything and it must refuse rather than write
    a CA that vouches for the internet."""
    fake = tmp_path / "deploy"
    fake.mkdir()
    shutil.copy(os.path.join(ROOT, "deploy", "gen_ca.sh"), fake / "gen_ca.sh")
    # A derivation that emits no constraints at all — the shape a broken generator has.
    (fake / "gen_allow_hosts.py").write_text("print('')\n")
    r = subprocess.run(["bash", str(fake / "gen_ca.sh"), str(tmp_path / "out")],
                       capture_output=True, text=True, timeout=180)
    assert r.returncode != 0, "gen_ca.sh built a CA from an empty constraint list"
    assert not (tmp_path / "out" / "mitmproxy-ca.pem").exists(), \
        "gen_ca.sh wrote a CA it had already decided was unsafe"
