#!/bin/bash
# Redirect phone web traffic (via Tailscale exit node) into mitmproxy, and refuse
# what the proxy cannot carry: QUIC, so clients fall back to interceptable TCP, and
# destinations this network has no route to. IPv4 + IPv6.
#
# QUIC is blocked in TWO places on purpose:
#   1. `inet cooldown` chain quic   -- an nftables REJECT at prerouting priority -165,
#      first of everything here. The client is told at once (port unreachable) and falls
#      back to TCP. The table is ours: Tailscale only manages ip/ip6 filter|nat|mangle, so
#      its restarts cannot reorder or remove it. It runs AHEAD of chain unroutable on
#      purpose: on a network with no IPv6, v6 QUIC would otherwise get unroutable's generic
#      "no route" instead, and a client is free to treat that as soft and wait it out.
#   2. mangle/FORWARD DROP (-150)   -- the backstop. If the table is missing, QUIC is
#      still blocked, only slowly (the client waits for a timeout). Tailscale does not
#      manage the mangle table either.
# There used to be a filter/FORWARD REJECT, meant as the fast path. It never ran: mangle
# FORWARD is traversed before filter FORWARD, so the DROP swallowed every packet first
# (measured 2026-11-30: the DROP counting, the REJECT at 0 on line 1 of the chain).
# Browsers race TCP alongside QUIC and hid it; Meta's apps buffered. It is still deleted
# here so a box that carries it is cleaned up.
# The reason for any block at all: the "YouTube not gating over QUIC" incident -- a lone
# filter rule had been demoted below Tailscale's ts-forward ACCEPT, so QUIC sailed
# through and YouTube bypassed the proxy entirely.
#
# UNROUTABLE destinations (chain unroutable, prerouting -160, before the nat REDIRECT).
# A Tailscale exit node always offers ::/0, so on a network with no IPv6 the phone still
# opens v6 connections. Redirected into mitmproxy they are accepted, fail upstream and are
# hung up on, which an app reads as a server closing a connection: it never retries over
# v4. Refused at the SYN, it falls back at once. `fib daddr oif missing` asks the routing
# table, so nothing needs re-running when the network changes. `ct state new`: only a
# connection's FIRST packet is asked. Without it, a route that vanishes for two seconds (a
# DHCP renewal, a router reboot) would reset every established flow mid-stream, the ones
# mitmproxy holds included, where before they simply retransmitted and carried on.
#
# THE `type local accept` LINE IS A SURVIVAL REQUIREMENT. The fib lookup also answers
# "missing" for the box's OWN addresses. Without the exemption above them, the two
# rejects refuse everything the tailnet sends to this box -- SSH, the dashboard, the
# proxy ports -- and port 22 is tailnet-only, so that is a locked box on every boot.
# (Found 2026-11-30 by loading the table in throwaway network namespaces; `nft -c` passes
# either way, because it checks syntax and kernel support, not what the rules match.)
#
# Both chains only ever refuse. If the table disappears, traffic is slower, never ungated.
# nftables.service must stay DISABLED: its /etc/nftables.conf begins `flush ruleset`,
# which would wipe Tailscale's rules and every rule made here.
IF=tailscale0
r4(){ iptables  -t nat -C PREROUTING -i "$IF" -p tcp --dport "$1" -j REDIRECT --to-ports 8080 2>/dev/null || iptables  -t nat -A PREROUTING -i "$IF" -p tcp --dport "$1" -j REDIRECT --to-ports 8080; }
r6(){ ip6tables -t nat -C PREROUTING -i "$IF" -p tcp --dport "$1" -j REDIRECT --to-ports 8080 2>/dev/null || ip6tables -t nat -A PREROUTING -i "$IF" -p tcp --dport "$1" -j REDIRECT --to-ports 8080; }
d4(){ iptables  -t nat -D PREROUTING -i "$IF" -p tcp --dport "$1" -j REDIRECT --to-ports 8080 2>/dev/null || true; }
d6(){ ip6tables -t nat -D PREROUTING -i "$IF" -p tcp --dport "$1" -j REDIRECT --to-ports 8080 2>/dev/null || true; }
# Delete-then-define in ONE transaction: safe to re-run, and there is no moment without
# the table. The bare `table ... {}` line makes the delete succeed on a first run.
# Absolute path: pi's interactive PATH has no /usr/sbin, and this must not depend on the
# caller's.
nft_up(){ /usr/sbin/nft -f - <<EOF
table inet cooldown {}
delete table inet cooldown
table inet cooldown {
  chain unroutable {
    type filter hook prerouting priority -160;
    iifname "$IF" fib daddr type local accept
    iifname "$IF" ct state new meta l4proto tcp fib daddr oif missing counter reject with tcp reset
    iifname "$IF" ct state new fib daddr oif missing counter reject with icmpx no-route
  }
  chain quic {
    type filter hook prerouting priority -165;
    iifname "$IF" udp dport 443 counter reject
  }
}
EOF
}
# The two `-D` loops remove the filter-table REJECT this script used to insert (see the
# header). The nft load goes LAST so its failure is q_up's status, after the backstop is
# already in place.
q_up(){ while iptables  -D FORWARD -i "$IF" -p udp --dport 443 -j REJECT 2>/dev/null; do :; done
        while ip6tables -D FORWARD -i "$IF" -p udp --dport 443 -j REJECT 2>/dev/null; do :; done
        # durable backstop in the Tailscale-untouched mangle table
        iptables  -t mangle -C FORWARD -i "$IF" -p udp --dport 443 -j DROP 2>/dev/null || iptables  -t mangle -I FORWARD 1 -i "$IF" -p udp --dport 443 -j DROP
        ip6tables -t mangle -C FORWARD -i "$IF" -p udp --dport 443 -j DROP 2>/dev/null || ip6tables -t mangle -I FORWARD 1 -i "$IF" -p udp --dport 443 -j DROP
        nft_up || {
            logger -t cooldown-redirect -p user.err \
                "FAILED to load nft table inet cooldown -- QUIC is only silently dropped and unroutable destinations fail slowly"
            echo "FAILED to load nft table inet cooldown" >&2
            return 1
        }; }
q_dn(){ while iptables  -D FORWARD -i "$IF" -p udp --dport 443 -j REJECT 2>/dev/null; do :; done
        while ip6tables -D FORWARD -i "$IF" -p udp --dport 443 -j REJECT 2>/dev/null; do :; done
        iptables  -t mangle -D FORWARD -i "$IF" -p udp --dport 443 -j DROP 2>/dev/null || true
        ip6tables -t mangle -D FORWARD -i "$IF" -p udp --dport 443 -j DROP 2>/dev/null || true
        /usr/sbin/nft delete table inet cooldown 2>/dev/null || true; }

# Restrict the mitmproxy ports to the Tailscale interface (+ loopback). mitmproxy
# listens on 0.0.0.0 and [::], and on a typical Pi eth0 has a LAN address AND a
# globally-routable IPv6 — so without this the proxy is reachable from the LAN and
# potentially the public internet over v6. Interface-scoped so it covers both proxy
# modes and IPv4+IPv6 with one rule set; transparent-redirected packets arrive on
# tailscale0 so they still pass. ACCEPTs go at the top of INPUT, DROP at the end.
# 5000 is the Flask app. It binds loopback + the tailscale0 address (never 0.0.0.0), so
# this rule is the second layer rather than the only one — but it is what keeps the
# dashboard off the LAN and off the public IPv6 address if that bind ever widens.
# 22 included as of 2026-08-10. It was listening on 0.0.0.0 and covered by nothing,
# while /health listed it as firewalled -- a dashboard asserting a control that did not
# exist. Reachable from any device on the LAN, though key-only, so brute force was never
# the risk; the risk was believing otherwise.
#
# TRADE-OFF, on purpose: this removes the LAN fallback. If tailscaled ever fails you
# cannot SSH in from the same network any more, and recovery means a monitor and
# keyboard. Revert by dropping 22 from this list and re-running `cooldown-redirect.sh up`.
PORTS=22,5000,8080,8081
# DEFAULT-DENY. Until 2026-08-11 the INPUT policy was ACCEPT with an allowlist of named
# ports, which protected exactly the ports somebody had remembered to name: avahi sat on
# UDP 5353 on every interface, including a globally routable IPv6 address, and was never
# covered because the list only held TCP (F23). The class of problem is "the next service
# to start listening is exposed by default", and only the policy fixes that.
#
# Rules are inserted in reverse so the final order is deterministic regardless of how many
# times this runs, and every one of them is a survival requirement:
#
#   ESTABLISHED,RELATED  replies to connections WE opened. Without this, flipping the
#                        policy kills every outbound connection's return traffic --
#                        including the ssh session running this script.
#   lo (all of it)       the old rule covered four ports; Flask, Redis and the proxy talk
#                        to each other on others.
#   ICMPv6 (all types)   NOT optional and not about ping: neighbour discovery IS ICMPv6.
#                        Dropping it does not block pings, it breaks IPv6 entirely.
#   DHCP client          or the lease never renews and the box loses its address.
#   ts-input             Tailscale's own chain, which already accepts tailscale0 and its
#                        UDP 41641. Left to Tailscale; we only ensure the jump exists.
#
# The explicit port DROP is KEPT even though the policy now covers it: if anything ever
# resets the policy to ACCEPT, the named ports stay closed rather than falling wide open.
fw_up(){ rc=0; for ipt in iptables ip6tables; do
          # inserted last-to-first, so the resulting order reads top-down as written above
          if [ "$ipt" = ip6tables ]; then
            $ipt -C INPUT -p udp --dport 546 -j ACCEPT 2>/dev/null || $ipt -I INPUT 1 -p udp --dport 546 -j ACCEPT
            $ipt -C INPUT -p icmpv6 -j ACCEPT 2>/dev/null || $ipt -I INPUT 1 -p icmpv6 -j ACCEPT
          else
            $ipt -C INPUT -p udp --sport 67 --dport 68 -j ACCEPT 2>/dev/null || $ipt -I INPUT 1 -p udp --sport 67 --dport 68 -j ACCEPT
            $ipt -C INPUT -p icmp -j ACCEPT 2>/dev/null || $ipt -I INPUT 1 -p icmp -j ACCEPT
          fi
          $ipt -C INPUT -i "$IF" -p tcp -m multiport --dports "$PORTS" -j ACCEPT 2>/dev/null || $ipt -I INPUT 1 -i "$IF" -p tcp -m multiport --dports "$PORTS" -j ACCEPT
          $ipt -C INPUT -i lo -j ACCEPT 2>/dev/null || $ipt -I INPUT 1 -i lo -j ACCEPT
          $ipt -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || $ipt -I INPUT 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
          # Tailscale owns ts-input and reinserts its own jump; make sure one exists so a
          # DROP policy cannot strand the tailnet if this runs before tailscaled is ready.
          $ipt -nL ts-input >/dev/null 2>&1 && { $ipt -C INPUT -j ts-input 2>/dev/null || $ipt -A INPUT -j ts-input; }
          $ipt -C INPUT -p tcp -m multiport --dports "$PORTS" -j DROP 2>/dev/null || $ipt -A INPUT -p tcp -m multiport --dports "$PORTS" -j DROP

          # Do NOT flip the policy until the rules that keep you reachable are verified
          # PRESENT. Every insertion above is `-C ... || -I ...`, whose failure is silent,
          # and this script has no `set -e` -- so a conntrack module that will not load, or
          # an interface that does not exist yet, left the accepts missing and the policy
          # flipped to DROP anyway. That is not a degraded state, it is a locked box: the
          # LAN SSH fallback was deliberately removed (see PORTS above), so recovery means
          # a monitor and a keyboard.
          #
          # Checked with -C, which asks the kernel whether the rule is really in the chain,
          # rather than trusting the exit status of the command that tried to add it.
          # ALL FIVE, not three. The comment above calls every one of them a survival
          # requirement and names ICMPv6 as "NOT optional... dropping it does not block
          # pings, it breaks IPv6 entirely" -- and then only conntrack, loopback and the
          # tailnet port accept were ever checked. The ICMP and DHCP-client rules are
          # inserted with the same silent `-C ... || -I ...` pattern and were never
          # re-verified, so the invariant as written was not the invariant as enforced.
          # F28 exists because a missing accept plus a DROP policy is a locked box; that is
          # just as true of the two nobody checked.
          missing=""
          $ipt -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
              || missing="$missing conntrack-established"
          $ipt -C INPUT -i lo -j ACCEPT 2>/dev/null \
              || missing="$missing loopback"
          $ipt -C INPUT -i "$IF" -p tcp -m multiport --dports "$PORTS" -j ACCEPT 2>/dev/null \
              || missing="$missing $IF:$PORTS"
          # Family-specific, and checked with the same rule shape they were inserted with.
          if [ "$ipt" = ip6tables ]; then
              $ipt -C INPUT -p icmpv6 -j ACCEPT 2>/dev/null \
                  || missing="$missing icmpv6(neighbour-discovery)"
              $ipt -C INPUT -p udp --dport 546 -j ACCEPT 2>/dev/null \
                  || missing="$missing dhcpv6-client"
          else
              $ipt -C INPUT -p icmp -j ACCEPT 2>/dev/null \
                  || missing="$missing icmp"
              $ipt -C INPUT -p udp --sport 67 --dport 68 -j ACCEPT 2>/dev/null \
                  || missing="$missing dhcp-client"
          fi

          if [ -n "$missing" ]; then
              # Leaving the policy at ACCEPT is the weaker posture and the right call: an
              # exposed box can be fixed from anywhere, a locked one cannot be fixed at all.
              logger -t cooldown-redirect -p user.err \
                  "REFUSING to set $ipt INPUT policy to DROP -- these accepts are missing:$missing"
              echo "REFUSING $ipt DROP policy; missing accepts:$missing" >&2
              rc=1
              continue
          fi
          $ipt -P INPUT DROP
        done
        return "${rc:-0}"; }
# Policy back to ACCEPT FIRST, before removing anything: taking the accepts away while
# the policy is still DROP would cut the connection running the teardown.
fw_dn(){ for ipt in iptables ip6tables; do
          $ipt -P INPUT ACCEPT
          $ipt -D INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
          $ipt -D INPUT -i lo -j ACCEPT 2>/dev/null || true
          # Delete by SHAPE, not by today's port list. Matching "$PORTS" only removes
          # rules created with the current value, so every change to PORTS orphaned the
          # previous generation -- the live v6 chain was still carrying two rules from
          # the PORTS=5000,8080,8081 era, months after 22 was added. They were harmless
          # duplicates here, but a teardown that leaves rules behind is not a teardown,
          # and the next reader cannot tell an orphan from something deliberate.
          #
          # Bounded to the three shapes this script creates: a tcp multiport ACCEPT or
          # DROP. Nothing else on this box writes those.
          $ipt -S INPUT 2>/dev/null \
            | grep -E -- '^-A INPUT .*-p tcp -m multiport --dports [0-9,]+ -j (ACCEPT|DROP)$' \
            | while read -r spec; do
                # shellcheck disable=SC2086 -- the spec must expand into separate args
                $ipt -D ${spec#-A } 2>/dev/null || true
              done
          if [ "$ipt" = ip6tables ]; then
            $ipt -D INPUT -p icmpv6 -j ACCEPT 2>/dev/null || true
            $ipt -D INPUT -p udp --dport 546 -j ACCEPT 2>/dev/null || true
          else
            $ipt -D INPUT -p icmp -j ACCEPT 2>/dev/null || true
            $ipt -D INPUT -p udp --sport 67 --dport 68 -j ACCEPT 2>/dev/null || true
          fi
        done; }
# Observational byte counters for the packet-feed background: TRAFFIC_ACCT holds four
# rules with NO target, so they only count and fall through — they cannot affect routing.
# :443 = TLS (encrypted), :80 + :53 = HTTP + DNS (the plaintext that leaves in the clear).
# Created here (as root, at boot) rather than by the web app, so the app needs nothing
# beyond a single read; see deploy/sudoers.d-cooldown.
acct_up(){
  iptables -t mangle -nL TRAFFIC_ACCT >/dev/null 2>&1 || iptables -t mangle -N TRAFFIC_ACCT
  for spec in "tcp 443" "tcp 80" "udp 53" "tcp 53"; do
    set -- $spec
    iptables -t mangle -C TRAFFIC_ACCT -p "$1" --dport "$2" 2>/dev/null || \
      iptables -t mangle -A TRAFFIC_ACCT -p "$1" --dport "$2"
  done
  for ch in PREROUTING POSTROUTING; do
    iptables -t mangle -C "$ch" -j TRAFFIC_ACCT 2>/dev/null || \
      iptables -t mangle -A "$ch" -j TRAFFIC_ACCT
  done
}
acct_dn(){
  for ch in PREROUTING POSTROUTING; do
    iptables -t mangle -D "$ch" -j TRAFFIC_ACCT 2>/dev/null || true
  done
  iptables -t mangle -F TRAFFIC_ACCT 2>/dev/null || true
  iptables -t mangle -X TRAFFIC_ACCT 2>/dev/null || true
}
case "$1" in
  # fw_up's status is CHECKED, not discarded. It refuses to flip the INPUT policy to
  # DROP when the accepts that keep you reachable are missing (see the block above) and
  # returns 1 to say so -- but `fw_up; acct_up` threw that away, acct_up's status became
  # the script's, and the unit is Type=oneshot, so systemd recorded a clean activation.
  # The box then sat at policy ACCEPT with 8080/8081/5000/22 reachable while
  # `systemctl status cooldown-redirect` was green: the refusal was designed to be loud
  # and its only listener was ignoring it. F29's shape (a failed step rendered as
  # success), in the script written to fix F28.
  #
  # acct_up still runs first -- traffic accounting is unrelated to the firewall and
  # skipping it would trade one silent gap for another -- but the exit status carries both
  # failures: q_up's (the nft table did not load) and fw_up's. A failed q_up must not stop
  # fw_up from running. Two variables, not one: fw_up assigns a global `rc` of its own, so
  # a shared name would be reset to 0 and the nft failure would exit as a success.
  up)   r4 80; r4 443; r6 80; r6 443
        q_rc=0; q_up || q_rc=$?
        fw_rc=0; fw_up || fw_rc=$?
        acct_up
        [ "$q_rc" -eq 0 ] || exit "$q_rc"
        exit "$fw_rc" ;;
  down) d4 80; d4 443; d6 80; d6 443; q_dn; fw_dn; acct_dn ;;
esac
