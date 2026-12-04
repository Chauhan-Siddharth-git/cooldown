#!/usr/bin/env python3
"""Generate the mitmproxy --allow-hosts regex for every gated host.

--allow-hosts is the TLS-decrypt allowlist: ONLY these hosts get intercepted (missing
one = it tunnels through, no gate). It lives in the systemd unit, and it's the one
config that can't cleanly import addon.py (mitmproxy dependency), so it's generated
here from the same news_domains.py list plus the stable core sites.

Workflow after adding a site to news_domains.py:
    python3 deploy/gen_allow_hosts.py         # systemd-ready regex ($$ escaped)
    # paste into deploy/cooldown-proxy.service ExecStart (--allow-hosts "..."), then:
    sudo systemctl daemon-reload && sudo systemctl restart cooldown-proxy.service

    python3 deploy/gen_allow_hosts.py --plain # single-$ version (for a config file)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from news_domains import NEWS_DOMAINS

# Stable core matches — keep in sync with addon.py SITES (these rarely change).
CORE = ["reddit.com", "youtube.com", "open.spotify.com", "puzzmo.com", "www.instagram.com",
        # Browser Tetris (budgeted in the puzzmo entry, "Games"). jstris is exactly that
        # host and NEVER bare jezevec10.com: it is the author's personal domain, and an
        # RFC 5280 DNS constraint covers every subdomain of the name it permits.
        "freetetris.org", "tetris.com", "tetr.io", "jstris.jezevec10.com"]
# www.instagram.com is deliberately the WEB-PAGE host only, for the reason DECLUTTER below
# gives for Facebook, and here the reason is structural: an RFC 5280 DNS constraint covers
# every subdomain of the name it permits, so permitting bare instagram.com would let this
# CA vouch for i., edge-chat. and graph.instagram.com as well. DM realtime
# (edge-chat.instagram.com) and media (*.cdninstagram.com, *.fbcdn.net) stay tunneled.
# Overlay-inject hosts, web-page hosts ONLY (not bare facebook.com): Messenger's realtime
# hosts (edge-chat/graph/gateway.facebook.com) pin their cert, so decrypting them breaks
# the Messenger app. Those stay tunneled — we only need the HTML doc to inject the overlay.
DECLUTTER = ["www.facebook.com", "web.facebook.com", "m.facebook.com", "mbasic.facebook.com"]
# mitm.it serves the CA to clients through the proxy, so it must be intercepted too.
EXTRA = ["mitm.it"]


# Hosts the box intercepts in order to BREAK, not to gate. A native app cannot be
# gated -- there is nothing to inject a heartbeat into -- so the only lever is on or off,
# which PLAN.md predicted when it said native usage leaves "blunt time-windowing".
#
# The enforcement is the CA's name constraints, and that is the whole trick: these appear
# in --allow-hosts so the proxy attempts interception, and are deliberately EXCLUDED from
# the constraints, so the certificate it mints is one the CA may not sign and the client
# refuses it. The block is applied by the phone's own certificate validation rather than
# by us, which means it cannot be bypassed short of untrusting the CA entirely.
#
# The time window lives in addon.py: outside blocked hours the addon sets
# ignore_connection on the ClientHello and the traffic passes through untouched.
BLOCKED = ["zombsroyale.io", "4chan.org", "4channel.org", "4cdn.org",
           # Paywall bypass (added 2026-12-03): the articles they unlock are gated news on
           # their own domains (theatlantic.com etc.), so a mirror is an ungated side door.
           "12ft.io", "1ft.io", "removepaywall.com", "smry.ai",
           # archive.today and its mirror TLDs. Not archive.org: the Wayback Machine stays open.
           "archive.ph", "archive.today", "archive.is", "archive.md", "archive.li",
           "archive.vn", "archive.fo"]


# Hosts the box decrypts-nothing-of but WATCHES: --allow-hosts makes the TLS layer run so
# addon.tls_clienthello sees the SNI, and it then sets ignore_connection on the spot, so
# the bytes pass through unread. Measurement only (PLAN.md, "Google witness").
#
# Like BLOCKED these are in --allow-hosts and NOT in the CA's name constraints, and for a
# stronger reason: if the hook ever fails to set ignore_connection, mitmproxy mints a leaf
# the CA is forbidden to sign and the client refuses it -- Google breaks LOUDLY instead of
# being decrypted quietly. Never add one to domains(): `.google.com` session cookies ride
# on every request to it. EXACTLY www.google.com, never bare google.com.
WITNESS = ["www.google.com"]


# Sites whose page lives on the APEX (vimeo.com, soundcloud.com; www. just 301s to it), so
# the CA constraint has to be the apex -- and RFC 5280 makes that cover every subdomain.
# That is fine for the *constraint* (a stolen key reaching api.vimeo.com costs nothing new)
# and NOT fine for *decryption* of the whole subtree: player.vimeo.com and w.soundcloud.com
# are EMBEDS on other sites (gate every request and every embedded video on the web joins
# the budget), api.vimeo.com / api-v2. / api-mobile.soundcloud.com are native-app API hosts (a pinned
# app breaks; an unpinned one is decrypted for nothing), checkout.soundcloud.com is payment.
# So --allow-hosts gets EXACT-host patterns only: the apex plus the named page hosts below.
# (The two embed players are named there too, gated top-level only -- see APEX_PAGE_HOSTS.)
# These are never decrypted-then-ignored (IGNORED_HOSTS); they are never decrypted at all.
APEX_ONLY = ["vimeo.com", "soundcloud.com"]
# The exact hosts --allow-hosts decrypts for the apex-only sites. Each must be the apex
# itself or a host under one of APEX_ONLY (tests/test_ca.py pins that).
#
# player.vimeo.com and w.soundcloud.com are the EMBED players, decrypted only so that one
# opened as a top-level page (a direct player URL plays the media at zero budget if it is
# tunneled) can be gated. addon.TOP_LEVEL_ONLY_HOSTS makes the proxy pass every non-document
# request to them through untouched, so embeds on other sites stay free. The api hosts and
# checkout stay tunneled.
APEX_PAGE_HOSTS = ["vimeo.com", "soundcloud.com", "m.soundcloud.com",
                   "player.vimeo.com", "w.soundcloud.com"]


def domains():
    """Every name the CA is permitted to vouch for.

    The one derivation the CA's name constraints read, and (apart from the exceptions
    below) the one --allow-hosts is built from. Three deliberate exceptions, each pinned
    by tests/test_ca.py: BLOCKED and WITNESS are intercepted but not vouched for (see
    decrypt_hosts()); APEX_ONLY is vouched for in full but intercepted only at the exact
    hosts in APEX_PAGE_HOSTS.
    """
    return CORE + NEWS_DOMAINS + DECLUTTER + EXTRA + APEX_ONLY


def decrypt_hosts():
    """Every host --allow-hosts names: what we vouch for (the apex-only sites contribute
    their exact page hosts, APEX_PAGE_HOSTS, instead of the apex's whole subtree), plus what
    we intercept to break (BLOCKED), plus what we only watch (WITNESS -- passed through
    unread by the addon). host_pattern() says how each one is matched."""
    return ([d for d in domains() if d not in APEX_ONLY] + APEX_PAGE_HOSTS
            + BLOCKED + WITNESS)


def pattern(domain):
    esc = domain.replace(".", "[.]")
    return f"^(.+[.])?{esc}([:][0-9]+)?$"


def exact_pattern(host):
    """Like pattern() but WITHOUT the subdomain prefix: matches this host and no other."""
    esc = host.replace(".", "[.]")
    return f"^{esc}([:][0-9]+)?$"


def host_pattern(host):
    """The regex for one decrypt_hosts() entry: exact for the apex-only page hosts, the
    usual subdomain-admitting form for everything else."""
    return exact_pattern(host) if host in APEX_PAGE_HOSTS else pattern(host)


def name_constraints():
    """An openssl.cnf fragment constraining a CA to exactly the hosts above.

    --allow-hosts decides what the proxy *chooses* to intercept. This decides what its
    CA is *able* to vouch for at all, which is the half that still holds if the key is
    copied off the box: a thief gets Reddit and the news list, not your bank.

    Two details that are load-bearing:

    · A DNS constraint matches the name AND any subdomain (RFC 5280 4.2.1.10), so
      "reddit.com" covers www.reddit.com and nothing else — the same semantics as
      addon.host_matches(), and it rejects the two shapes F4 was about
      (evil-reddit.com, reddit.com.attacker.io) at the trust layer.

    · A name TYPE absent from the permitted subtrees is UNCONSTRAINED, not forbidden.
      Permitting only DNS while saying nothing about email or URI would leave a stolen CA
      free to issue for those. Hence the explicit excludes for the two types nothing here
      ever legitimately needs.

    · IP is DELIBERATELY NOT EXCLUDED, and that is a trade made with evidence (F38).
      It was excluded originally, for the reason above, and it broke every gated site on
      the phone. In TRANSPARENT mode mitmproxy learns the destination from SO_ORIGINAL_DST
      -- an IP -- and addons/tlsconfig.py appends it to the SAN unconditionally:

          if conn_context.server.address:
              altnames.append(_ip_or_dns_name(conn_context.server.address[0]))

      So every certificate minted for a transparently-proxied client carried an IP SAN
      inside the excluded subtree, which RFC 5280 requires validators to reject. Devices
      using the REGULAR proxy port were unaffected, because there the destination arrives
      as a hostname via CONNECT -- which is why the laptop passed every test while the
      phone failed everything.

      What excluding IP actually bought: a stolen key could not vouch for https://<an-ip>.
      Exploiting that needs the victim to browse to a bare IP and disregard the hostname,
      which is close to worthless. What it cost: the tool did not work. The DNS constraint
      is the one that matters and it is untouched -- a stolen key still cannot produce a
      certificate for your bank.

    Emitted as a config SECTION rather than one long value: there are ~103 domains and a
    single line is both unreadable and close to openssl's comfort with long values.
    """
    out = ["nameConstraints=critical,@cooldown_nc", "", "[cooldown_nc]"]
    out += [f"permitted;DNS.{i}={d}" for i, d in enumerate(domains())]
    # No excluded;IP here -- see the note above. Transparent-mode certificates legitimately
    # carry the destination IP, so excluding IP rejects every one of them.
    out += ["excluded;email.0=.", "excluded;URI.0=."]
    return "\n".join(out)


def main():
    if "--name-constraints" in sys.argv:
        print(name_constraints())
        return
    regex = "|".join(host_pattern(h) for h in decrypt_hosts())
    # systemd needs a literal $ written as $$ in ExecStart; --plain skips that.
    print(regex if "--plain" in sys.argv else regex.replace("$", "$$"))


if __name__ == "__main__":
    main()
