#!/bin/bash
# Security and liveness invariants, in two tiers.
#
#   cooldown-audit.sh quick   hourly  -- everything cheap (~30ms total)
#   cooldown-audit.sh full    weekly  -- quick, plus dpkg -V (67 SECONDS on this box)
#
# The split exists because one check was setting the cadence for all of them. Verifying
# every packaged file's checksum takes 67 seconds; checking that the CA has not been
# replaced takes 26 milliseconds. Running them together meant the CA was checked once a
# week when it could be checked 168 times.
#
# Reports, never repairs. A watchdog that silently deleted an unexpected SSH key would
# destroy the evidence that mattered.
#
# WHAT THIS CANNOT DO, so it is not mistaken for more than it is:
#   - It cannot tell you the CA key was READ. Syscall auditing produces no events on
#     this kernel (tested with auditd: a watch on a scratch file logged nothing), and
#     the root filesystem is mounted noatime so access times record nothing either.
#     Copying the key leaves no trace. Detection is limited to the key being CHANGED.
#   - It cannot survive physical access. Whoever holds the SD card holds the CA, and
#     with no TPM there is no way to encrypt it that still lets the box boot unattended.
set -u

MODE="${1:-quick}"
STATE=/var/lib/cooldown-audit.json
PIN=/var/lib/cooldown-audit-baseline
TMP="$(mktemp /var/lib/.cooldown-audit.XXXXXX)" || exit 1
trap 'rm -f "$TMP"' EXIT

CA_DIR=/var/lib/cooldown/mitmproxy
CA_CERT="$CA_DIR/mitmproxy-ca-cert.pem"
# Not project-named: backup.py defaults to this and neither deployment overrides
# COOLDOWN_BACKUP_DIR, so the path is identical in both repos. Guessing a
# project-named path instead produced a "no backups found" alarm on a box that had
# been backing up nightly all along.
BACKUP_DIR=/var/backups/cooldown
findings=()
finding_ids=()
# note <id> <technical message>
#
# The id is what /health looks up to explain the finding in plain language; the message
# stays technical, because it goes to the journal and is for whoever is debugging. They
# used to be the same string, which served neither reader: the page could only show a
# COUNT and point at the journal. app.FINDINGS holds the plain version of every id, and a
# test fails if a note here has none.
note() { finding_ids+=("$1"); findings+=("$2"); logger -t cooldown-audit "[$1] $2"; }
days_until() { echo $(( ( $1 - $(date +%s) ) / 86400 )); }

# --- the trust anchor -------------------------------------------------------------
if [ -d "$CA_DIR" ]; then
    ca_mode="$(stat -c '%a' "$CA_DIR")"
    ca_owner="$(stat -c '%U' "$CA_DIR")"
    ca_mtime="$(stat -c '%Y' "$CA_DIR/mitmproxy-ca.pem" 2>/dev/null || echo 0)"
    [ "$ca_mode" = "700" ] || note ca_mode "CA directory is mode $ca_mode, expected 700"
    [ "$ca_owner" = "cooldownproxy" ] || note ca_owner "CA directory owned by $ca_owner, expected cooldownproxy"

    # Fingerprint, not just mtime. Anyone who swaps the CA can restore a timestamp with
    # `touch -r` in one command; they cannot make a different key hash the same.
    ca_fp="$(openssl x509 -in "$CA_CERT" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)"
    if [ -s "$PIN" ]; then
        pinned="$(cat "$PIN")"
        [ "$ca_fp" = "$pinned" ] || note ca_fp_changed "CA FINGERPRINT CHANGED -- was ${pinned:0:20}..., now ${ca_fp:0:20}..."
    elif [ -n "$ca_fp" ]; then
        printf '%s' "$ca_fp" > "$PIN"; chmod 600 "$PIN"
        logger -t cooldown-audit "pinned CA fingerprint ${ca_fp:0:20}... (first run)"
    fi

    # The CA expires. When it does, every gated site breaks at once with a certificate
    # error and no obvious cause.
    ca_end="$(openssl x509 -in "$CA_CERT" -noout -enddate 2>/dev/null | cut -d= -f2)"
    ca_days=$(days_until "$(date -d "$ca_end" +%s 2>/dev/null || echo 0)")
    [ "$ca_days" -gt 90 ] || note ca_expiring "CA certificate expires in $ca_days days -- rotate it (rotate-ca.sh)"
else
    ca_mode="missing"; ca_owner="missing"; ca_mtime=0; ca_fp=""; ca_days=0
    note ca_missing "CA directory $CA_DIR is missing"
fi

# --- who can log in ---------------------------------------------------------------
shell_accounts="$(awk -F: '$7 !~ /(nologin|false)$/ {print $1}' /etc/passwd | sort | tr '\n' ' ')"
key_count=0
for f in /home/*/.ssh/authorized_keys /root/.ssh/authorized_keys; do
    # NOT `$(grep -c ... || echo 0)`. grep -c ALREADY prints 0 when it matches nothing,
    # and exits 1 while doing it -- so the fallback fired on top of the 0 grep had just
    # printed, the substitution became two lines, and $(( )) died with "syntax error in
    # expression". Observed in the journal every hour: the arithmetic aborted, key_count
    # kept its old value, and the SSH key count published at the bottom of this script
    # silently undercounted. A file with no keys made the whole tally wrong.
    #
    # Same shape as the `grep | head || echo` mistake this project has now made three
    # times: reaching for a fallback on a command whose failure exit status does not mean
    # what it looks like. grep -c's exit code reports "found nothing", not "could not
    # count" -- and "found nothing" is a successful count of zero.
    [ -f "$f" ] || continue
    n="$(grep -c '^ssh-\|^ecdsa-\|^sk-' "$f" 2>/dev/null)"
    key_count=$((key_count + ${n:-0}))
done
pw_auth="$(sshd -T 2>/dev/null | awk '/^passwordauthentication/{print $2}')"
[ "${pw_auth:-no}" = "no" ] || note ssh_password "sshd now accepts password authentication"

# Only meaningful since the journal became persistent. Before that this was always zero
# because there was nothing to count -- which is exactly how an empty result got
# reported as a clean one.
failed_auth="$(journalctl -u ssh --since '24 hours ago' --no-pager 2>/dev/null \
               | grep -ciE 'Failed password|Invalid user|authentication failure' || true)"
[ "${failed_auth:-0}" -lt 20 ] || note ssh_failed "$failed_auth failed SSH auth attempts in 24h"

# --- the tailnet is now the only way in -------------------------------------------
ts_expiry="$(tailscale status --json 2>/dev/null \
             | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"].get("KeyExpiry") or "")' 2>/dev/null || true)"
ts_days=-1
if [ -n "$ts_expiry" ]; then
    ts_days=$(days_until "$(date -d "$ts_expiry" +%s 2>/dev/null || echo 0)")
    [ "$ts_days" -gt 30 ] || note ts_key_expiring "Tailscale key expires in $ts_days days -- port 22 is tailnet-only, so expiry means no remote access at all"
fi

# --- what is listening, and is the firewall loaded --------------------------------
listeners="$(ss -tlnH 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un | tr '\n' ' ')"
fw_rules="$(iptables -S INPUT 2>/dev/null | grep -c 'multiport\|tailscale0')"
[ "$fw_rules" -gt 0 ] || note fw_not_loaded "no interface-scoped INPUT rules found -- the firewall is not loaded"

# The dashboard's tailnet listener. The app retries until it binds, so this should never
# fire. It is checked because the gate works without it, so nothing else would say: on
# 2026-11-29 the box looked healthy from everywhere except the dashboard itself. An
# address with no listener also covers the tailnet address changing under a running app.
#
# Looked at twice. The app can take up to 10s to bind after tailscale0 gets its address,
# and a timer catching up after the boot-time clock jump can land in that gap. The address
# is read again too, and only a failing box pays for the wait.
tailnet_unserved() {
    local ts_ip
    ts_ip="$(ip -4 -o addr show dev tailscale0 2>/dev/null | awk 'NR==1 {sub("/.*", "", $4); print $4}')"
    [ -n "$ts_ip" ] && ! ss -tlnH 2>/dev/null | awk '{print $4}' | grep -qxF "$ts_ip:5000"
}
if tailnet_unserved && { sleep 15; tailnet_unserved; }; then
    note dashboard_tailnet "dashboard not listening on the tailnet"
fi

# The phone's fast refusals (cooldown-redirect.sh, nft_up). The gate does not depend on them
# -- QUIC still meets the mangle drop and unroutable IPv6 still fails upstream -- so
# nothing else would say they had gone; apps would just buffer. Broken looks like empty
# output (no table, no nft, not allowed to list), which reads as missing: toward the alarm.
nft_table="$(/usr/sbin/nft list table inet cooldown 2>/dev/null)"
if [[ $nft_table != *"chain unroutable {"* || $nft_table != *"chain quic {"* ]]; then
    note phone_fastfail "nft table inet cooldown missing -- QUIC is only silently dropped and IPv6 without a route fails slowly (apps buffer / stall); systemctl restart cooldown-redirect"
fi
# Debian's nftables.service loads /etc/nftables.conf, which begins "flush ruleset":
# enabled, it wipes Tailscale's rules and every rule made here the next time it runs.
if [ "$(systemctl is-enabled nftables.service 2>/dev/null)" = "enabled" ]; then
    note nftables_service "nftables.service is enabled -- its config flushes the whole ruleset at boot; systemctl disable nftables (do not start or stop it)"
fi

# Exposure depends on the POLICY, not just on which ports a rule names. Under the old
# default-ACCEPT this was "any wildcard listener nobody wrote a rule for"; the moment the
# policy became DROP that inverted -- an unnamed port is now blocked, not open. Verified
# by binding a listener on 9099 and confirming it was unreachable while the old logic
# still called it exposed.
# Both families. The listener set below comes from `ss -tlnH`, which reports [::] binds,
# so judging them against IPv4 rules alone cleared the internet-facing family on evidence
# from the other one -- and this box holds a globally routable v6 address with mitmdump
# bound to [::]. The two chains do not agree today (5 ACCEPT rules on v4, 7 on v6), so
# this was latent only by luck.
#
# A port is judged per family and the harsher verdict wins: exposed on either family is
# exposed. Anything else lets a v4-only rule vouch for a v6 listener.
fw_ports() {   # $1 = iptables|ip6tables, $2 = ACCEPT|DROP
    # Two fixes in this pipeline:
    #
    #  - `! -i tailscale0 ... -j ACCEPT` accepts from everywhere EXCEPT the tailnet. The
    #    old `grep -vE -- '-i (lo|tailscale0)'` matched the substring and discarded it as
    #    interface-scoped, i.e. read the most permissive rule shape as the safest one.
    #    Negated matches are now kept explicitly.
    #  - `--dport 8080` (singular) was invisible: only the multiport `--dports` form was
    #    matched, so a plain wide-open ACCEPT classified the port as contained.
    "$1" -S INPUT 2>/dev/null \
        | awk -v want="-j $2" '
            index($0, want) == 0 { next }
            /! -i/               { print; next }          # negated: NOT interface-scoped
            /-i (lo|tailscale0)/ { next }                 # genuinely scoped to a safe iface
                                 { print }' \
        | grep -oE -- '--dports? [0-9,]+' \
        | tr ',' '\n' | grep -oE '[0-9]+' | sort -u | tr '\n' ' '
}

fw_policy="$(iptables -S INPUT 2>/dev/null | awk '/^-P INPUT/{print $3}')"
fw_policy6="$(ip6tables -S INPUT 2>/dev/null | awk '/^-P INPUT/{print $3}')"
fw_open="$(fw_ports iptables ACCEPT)"
fw_open6="$(fw_ports ip6tables ACCEPT)"
fw_dropped="$(fw_ports iptables DROP)"
fw_dropped6="$(fw_ports ip6tables DROP)"

# Keep the family with the port: [::]:8080 and 0.0.0.0:8080 are different questions.
wildcard="$(ss -tlnH 2>/dev/null | awk '$4 ~ /^(0\.0\.0\.0|\[::\]):/ {print $4}' | sort -u)"
exposed=""; contained=""
for w in $wildcard; do
    p="${w##*:}"
    case "$w" in
        "[::]"*) pol="$fw_policy6"; opn="$fw_open6"; drp="$fw_dropped6"; fam=v6 ;;
        *)       pol="$fw_policy";  opn="$fw_open";  drp="$fw_dropped";  fam=v4 ;;
    esac
    open=no
    case " $opn " in *" $p "*) open=yes ;; esac
    if [ "$pol" = "DROP" ]; then
        # Default-deny: reachable only if something explicitly opened it wide.
        [ "$open" = yes ] && exposed="$exposed$p/$fam " || contained="$contained$p "
    else
        # Default-allow: contained only if a DROP names it and nothing opened it wide.
        case " $drp " in
            *" $p "*) [ "$open" = yes ] && exposed="$exposed$p/$fam " || contained="$contained$p " ;;
            *) exposed="$exposed$p/$fam " ;;
        esac
    fi
done

# The harsher verdict wins across families. Without this a port exposed on v6 and
# contained on v4 appears in BOTH lists, and /health renders the contained one as a
# "firewalled" badge -- a false safety claim built from half the evidence, which is
# the exact failure this whole item is about.
# A for-loop, not `printf '%s\n' $var`: with an empty variable printf emits a bare
# newline, which tr turns into a single space, which is not empty -- so the guard below
# fired and the audit reported "reachable from off-box: " with nothing after the colon.
# A check that invents findings gets ignored as fast as one that misses them.
exposed="$(for x in $exposed; do echo "$x"; done | sort -u | tr '\n' ' ')"
_bare="$(for x in $exposed; do echo "${x%%/*}"; done | sort -u)"
_kept=""
for c in $(for x in $contained; do echo "$x"; done | sort -u); do
    case " $(printf '%s ' $_bare) " in *" $c "*) continue ;; esac
    _kept="$_kept$c "
done
contained="$_kept"
[ -z "$exposed" ] || note fw_exposed "reachable from off-box and not contained by the firewall: $exposed"
[ "$fw_policy" = "DROP" ]  || note fw_policy "INPUT policy is $fw_policy, not DROP -- new listeners are exposed by default"
[ "$fw_policy6" = "DROP" ] || note fw_policy6 "IPv6 INPUT policy is ${fw_policy6:-unreadable}, not DROP -- v6 was previously never checked at all"

# --- is anything still being written down -----------------------------------------
journal_persistent=false
[ "$(find /var/log/journal -name '*.journal' 2>/dev/null | wc -l)" -gt 0 ] && journal_persistent=true
[ "$journal_persistent" = true ] || note journal_volatile "journal is not persisting -- a future audit will have no history to read"

# Redis durability, asked of the RUNNING server rather than of the config file. AOF was
# recorded as done back when this project was planned around Docker, where the route to it
# was mounting the shipped redis.conf as a persistent volume. That deployment was later
# dropped in favour of running natively, and the durability requirement went with its
# carrier -- nobody re-derived what "harden state" meant once the shape changed. The
# redis.conf in this repo is still not installed by anything and still points at /data, a
# path that exists only inside a container.
#
# Asking the server, not the file, is the point: `appendonly yes` in redis.conf proves
# somebody typed it, while aof_enabled proves it is in force. A package upgrade rewriting
# the config would leave the first true and the second false.
aof="$(redis-cli info persistence 2>/dev/null | sed -n 's/^aof_enabled:\([0-9]*\).*/\1/p')"
if [ -z "$aof" ]; then
    note redis_unreadable "could not read Redis persistence state -- durability is unverified, not fine"
elif [ "$aof" != "1" ]; then
    note redis_aof_off "Redis AOF is OFF -- an unclean stop loses every write since the last RDB snapshot"
fi

# A backup that quietly stopped is the classic silent failure: you find out when you
# need it. The timer runs nightly, so anything older than two days has stopped.
backup_age=-1
newest="$(ls -t "$BACKUP_DIR" 2>/dev/null | head -1)"
if [ -n "$newest" ]; then
    backup_age=$(( ( $(date +%s) - $(stat -c %Y "$BACKUP_DIR/$newest") ) / 86400 ))
    [ "$backup_age" -le 2 ] || note backup_stale "newest backup is $backup_age days old -- the nightly backup has stopped"
    [ -s "$BACKUP_DIR/$newest" ] || note backup_empty "newest backup $newest is empty"
else
    note backup_none "no backups found in $BACKUP_DIR"
fi

# Kernels accumulate now that unattended upgrades actually install them.
root_pct="$(df --output=pcent / 2>/dev/null | tail -1 | tr -dc '0-9')"
boot_pct="$(df --output=pcent /boot/firmware 2>/dev/null | tail -1 | tr -dc '0-9')"
[ "${root_pct:-0}" -lt 85 ] || note disk_root "root filesystem ${root_pct}% full"
[ "${boot_pct:-0}" -lt 85 ] || note disk_boot "boot partition ${boot_pct}% full -- old kernels may not be getting removed"

# --- are the features that record things still recording? -------------------------
# Every check above asks whether a FILE matches. This asks whether a BEHAVIOUR still
# happens, which is the class nothing here covered: the reflection prompt recorded
# nothing from 2026-08-27 to 09-11 while entries ran at 11-14 a day (a CSS rule had
# un-hidden the Continue button), and the worth verdict recorded nothing for the five
# days after that while cooldowns fired (three blocked screens never asked). Both were
# found by a person noticing something felt off. A feature that has stopped recording
# looks exactly like one nobody used -- unless it is compared against the thing that
# proves it WAS used. Each pair below is that comparison.
#
# Day keys are read in the accounting zone (tz_accounting), not the box's: while
# travelling the two differ, and looking yesterday up under the wrong date would
# manufacture the very "nothing recorded" this exists to detect. An EMPTY TZ means UTC
# to GNU date, so the variable is only applied when set. Non-digits are stripped
# before arithmetic so a redis error reads as 0 -- toward the alarm, as elsewhere here.
acct_tz="$(redis-cli --raw GET tz_accounting 2>/dev/null)"
dkey() { if [ -n "$acct_tz" ]; then TZ="$acct_tz" date -d "$1 days ago" +%F; else date -d "$1 days ago" +%F; fi; }
_num() { local v="${1//[^0-9]/}"; echo "${v:-0}"; }
sum_llen() { local t=0 i; for i in $(seq 0 $(( $2 - 1 ))); do t=$(( t + $(_num "$(redis-cli --raw LLEN "$1:$(dkey "$i")" 2>/dev/null)") )); done; echo "$t"; }
sum_get()  { local t=0 i; for i in $(seq 0 $(( $2 - 1 ))); do t=$(( t + $(_num "$(redis-cli --raw GET  "$1:$(dkey "$i")" 2>/dev/null)") )); done; echo "$t"; }

# Reflection: shown on ~70% of entries after the first each day, so nine entries over
# three days should have produced several answers. Zero is a broken prompt, not a quiet
# week -- a quiet week has zero entries too, and is not flagged.
entries3="$(sum_get entries 3)"; reflect3="$(sum_llen reflect 3)"
[ "$entries3" -lt 9 ] || [ "$reflect3" -gt 0 ] || \
    note reflect_silent "reflection prompt recorded nothing in 3 days across $entries3 entries -- not being asked, or not answerable"

# The dead-man's switch. Unlike everything else on this list it cannot fail silently --
# if the pings stop, the external service raises the alarm, so sabotage and triggering are
# the same event. What CAN fail silently is the switch never having been set up, or the
# timer being disabled while the state file keeps an old "ok" from last week. Both look
# like health from here, so both are checked.
dm_state="$(cat /var/lib/cooldown-deadman.state 2>/dev/null)"
dm_ok=false
dm_age=-1
if [ -z "$dm_state" ]; then
    note deadman_never "the dead-man's switch has never run -- nothing off this box would notice it going quiet"
elif [ "${dm_state#* }" = "not-configured" ]; then
    note deadman_unconfigured "the dead-man's switch has no URL configured -- see deploy/cooldown-deadman.service"
elif [ "${dm_state#* }" != "ok" ]; then
    note deadman_failing "the dead-man's switch ping is FAILING (${dm_state#* }) -- the far end will fire, which is correct, but fix the cause"
else
    dm_ts="$(_num "${dm_state%% *}")"
    if [ "$dm_ts" -le 0 ]; then
        note deadman_unreadable "the dead-man's switch state file is unreadable ('$dm_state') -- unknown, not fine"
    else
        dm_age=$(( $(date +%s) - dm_ts ))
        # It runs every 5 minutes. Twenty means it has stopped running, which the far end
        # is about to notice anyway -- but hearing it here first is the difference between
        # fixing a timer and being woken by an alarm.
        if [ "$dm_age" -gt 1200 ]; then
            note deadman_stale "the dead-man's switch last pinged $(( dm_age / 60 )) minutes ago -- the timer has stopped"
        else
            dm_ok=true
        fi
    fi
fi

# The off-box alert channel. Distinguishes BROKEN from merely UNPROVEN, because they are
# different problems: the first is knowable now, the second only means nothing has needed
# saying. Reporting the second as the first is how a check becomes noise.
#
# This matters more since planned reboots stopped alerting: absence of a notification now
# means "no unplanned reboot", and a dead channel makes absence mean nothing while still
# reading as calm. app.py sends a min-priority probe weekly so "worked recently" stays a
# fact rather than an assumption.
alert_raw="$(redis-cli --raw GET alert_last 2>/dev/null)"
alert_ok=false
alert_age=-1
if [ -z "$alert_raw" ]; then
    note alert_never "the alert channel has never sent anything -- an unplanned reboot would reach nobody"
else
    alert_ts="$(_num "${alert_raw%% *}")"
    alert_outcome="${alert_raw#* }"
    if [ "$alert_outcome" != "ok" ]; then
        note alert_failing "the last off-box alert FAILED ($alert_outcome) -- notifications are down"
    elif [ "$alert_ts" -gt 0 ]; then
        alert_age=$(( ( $(date +%s) - alert_ts ) / 86400 ))
        if [ "$alert_age" -gt 9 ]; then
            note alert_stale "no alert has succeeded in $alert_age days -- the weekly probe should keep this under 8, so the channel is unproven rather than quiet"
        else
            alert_ok=true
        fi
    else
        # An unparseable timestamp leaves the channel in an UNKNOWN state, and unknown
        # must never fall through quietly: the first version of this check did exactly
        # that, reporting nothing while alert_ok stayed false, so a corrupt key read
        # identically to a healthy one.
        note alert_unreadable "alert_last is unreadable ('$alert_raw') -- the channel's state is unknown, not fine"
    fi
fi

# The dead-man's switch's second clock. The switch warns when the heartbeat falls far
# behind the passive meter, so a passive meter that has STOPPED reads as "nothing to
# compare" -- silence, not health. The /stats card that showed the two side by side was
# where you would have noticed; it was retired 2026-10-16 and this check replaced it.
# Both hourly keys are stamped in the accounting zone, like every other day key, so they
# are looked up with dkey (they were on the box's clock until 2026-10-16). The heartbeat
# side sums the
# integer part of its float seconds; the passive side COUNTS buckets instead, because a
# bucket is only ever written when there is time to bank, and summing integer parts
# would read a sub-second total as zero -- the very silence this looks for, invented.
# 15 charged minutes with no passive bucket is not noise: the 2026-08-10 readout never
# found an hour where the heartbeat charged and passive did not.
sum_hours() { local t=0 i k v; for i in $(seq 0 $(( $2 - 1 ))); do for k in $(redis-cli --raw --scan --pattern "$1:$(dkey "$i"):*" 2>/dev/null); do v="$(redis-cli --raw GET "$k" 2>/dev/null)"; t=$(( t + $(_num "${v%%.*}") )); done; done; echo "$t"; }
count_hours() { local t=0 i; for i in $(seq 0 $(( $2 - 1 ))); do t=$(( t + $(redis-cli --raw --scan --pattern "$1:$(dkey "$i"):*" 2>/dev/null | wc -l) )); done; echo "$t"; }
hb3="$(sum_hours usage_hour 3)"; sh3="$(count_hours shadow_hour 3)"
[ "$hb3" -lt 900 ] || [ "$sh3" -gt 0 ] || \
    note shadow_silent "the passive meter wrote no hourly bucket in 3 days while the heartbeat charged $(( hb3 / 60 )) min -- the dead-man's switch has no second clock"

# The Google witness (PLAN.md): a stopwatch on www.google.com that works only while QUIC is
# blocked and www.google.com is in --allow-hosts. If either quietly stops being true it
# writes nothing, and "no witness seconds" looks exactly like "no Google use".
#
# PER CLIENT, because the two failure modes are per path: the QUIC block is on the
# transparent path (the phone), while the laptop's regular proxy carries Google as a TCP
# CONNECT whatever happens to UDP/443. Summed across clients, the laptop's searches kept
# this quiet while the phone's witness was dead -- the one case it exists for.
#
# A client is checked when it has been through the box in the last day (client_last_seen)
# and the witness has been watching for 3+ days (stamped here on first run -- this script
# ships with the feature). It fires for a client that HAS recorded at some point and has
# not in 3 days, and -- the from-day-one case -- when no client has recorded anything in
# 3 days at all. Not covered: a client that never recorded while another one does; the
# audit cannot tell a phone from a laptop, and a device that never uses Google is normal.
# The keys carry the address; the finding text does not, for the reason send_alert() gives.
redis-cli --raw SET witness_watch_since "$(date +%s)" NX >/dev/null 2>&1
wsince="$(_num "$(redis-cli --raw GET witness_watch_since 2>/dev/null)")"
now_s="$(date +%s)"
wit_hours_for() { local t=0 i; for i in 0 1 2; do t=$(( t + $(redis-cli --raw --scan --pattern "witness_hour:$(dkey "$i"):*:google:$1" 2>/dev/null | wc -l) )); done; echo "$t"; }
if [ "$wsince" -gt 0 ] && [ $(( now_s - wsince )) -ge $(( 3 * 86400 )) ]; then
    wit_any=0; wit_dead=0; wit_fresh=0
    while read -r ip seen; do
        [ -n "$ip" ] || continue
        seen="$(_num "${seen%%.*}")"
        [ "$seen" -gt $(( now_s - 86400 )) ] || continue
        wit_fresh=1
        n="$(wit_hours_for "$ip")"
        if [ "$n" -gt 0 ]; then wit_any=1; continue; fi
        # Has this client EVER recorded? Output, not exit status: `grep | head` takes its
        # status from head (CLAUDE.md), so count the lines instead.
        ever="$(redis-cli --raw --scan --pattern "witness_hour:*:google:$ip" 2>/dev/null | head -1 | wc -l)"
        [ "$ever" -gt 0 ] && wit_dead=1
    done < <(redis-cli --raw HGETALL client_last_seen 2>/dev/null | paste - -)
    if [ "$wit_dead" -eq 1 ]; then
        note witness_silent "a device that used to record Google time has used the box for 3 days with none -- QUIC unblocked (UDP/443), or --allow-hosts regenerated without WITNESS?"
    elif [ "$wit_fresh" -eq 1 ] && [ "$wit_any" -eq 0 ]; then
        note witness_silent "devices have used the box but the Google witness wrote nothing in 3 days -- QUIC unblocked (UDP/443), or --allow-hosts regenerated without WITNESS?"
    fi
fi

# --- does the RUNNING BOX match what the repo claims? ------------------------------
# The category this file was missing. Every check above asks "is the box in a safe
# state"; these ask "is the box the thing we think we deployed". That is a different
# question, and it is the one this project keeps failing:
#
#   F11 enabled != working.   F21 a timer firing != its job running.
#   F22 documented != true.   F26 correct in the repo != applied to the key.
#   F27 checked on v4 != checked.  F29 ran != succeeded.
#
# Each was found once, by hand, after the fact. The through-line is that intent lived in
# the repo and reality lived on the box and nothing compared them. This section is that
# comparison, and it runs hourly.

# 1. The deploy manifest: is every file we shipped still byte-identical, and from what?
MANIFEST=/var/lib/cooldown-deployed.manifest
deployed_rev="unknown"; drifted=0; manifest_files=0; revs=""
if [ -r "$MANIFEST" ]; then
    while read -r want rev path; do
        [ -n "${path:-}" ] || continue
        manifest_files=$((manifest_files + 1))
        # COLLECT the revisions, do not overwrite. `deployed_rev="$rev"` inside the loop
        # reported whichever path happened to sort last -- one arbitrary file's revision,
        # printed on /health as though it described the box. Caught immediately after
        # shipping this section, when the dashboard said d8af11a while HEAD was c6e6402
        # and six files were from each: `units` and `code` stamp different sets, which is
        # the whole reason the manifest is per-file. A single authoritative-looking number
        # that is not authoritative is the exact defect this section exists to catch.
        case " $revs " in *" $rev "*) ;; *) revs="$revs $rev" ;; esac
        got="$(sha256sum "$path" 2>/dev/null | cut -d' ' -f1)"
        if [ -z "$got" ]; then
            note deployed_missing "deployed file is MISSING: $path (manifest: $rev)"
            drifted=$((drifted + 1))
        elif [ "$got" != "$want" ]; then
            note deployed_changed "deployed file CHANGED since it was deployed: $path"
            drifted=$((drifted + 1))
        fi
    done < "$MANIFEST"
    # An empty manifest reconciles nothing while looking like a clean pass -- the exact
    # shape this whole section exists to catch, so it is called out rather than assumed.
    [ "$manifest_files" -gt 0 ] || note manifest_empty "deploy manifest is EMPTY -- nothing was reconciled"
    set -- $revs
    if [ "$#" -eq 1 ]; then
        deployed_rev="$1"
    elif [ "$#" -gt 1 ]; then
        # Not a finding: `code` and `units` are deployed separately and units rarely
        # change, so a mixed box is routine. It must still be VISIBLE, because "running
        # <one rev>" would be a claim the manifest cannot support.
        deployed_rev="mixed($#): $*"
    fi
else
    note manifest_none "no deploy manifest at $MANIFEST -- cannot tell whether the box matches the repo"
fi
case "$deployed_rev" in
    *-dirty) note deploy_dirty "deployed from a DIRTY working tree ($deployed_rev) -- the revision does not describe what is running" ;;
esac

# 2. The CA carries name constraints -- not merely exists. The fingerprint pin above
# proves the key has not been SWAPPED; it says nothing about what the key may vouch for.
# F26 was marked FIXED for three days while the live CA was unconstrained, and the pin
# was green throughout because the unconstrained key was exactly the one it had pinned.
ca_nc=0
if [ -r "$CA_CERT" ]; then
    ca_nc="$(openssl x509 -in "$CA_CERT" -noout -text 2>/dev/null | grep -c 'X509v3 Name Constraints' || true)"
    [ "${ca_nc:-0}" -gt 0 ] || note ca_unconstrained "the CA has NO name constraints -- a stolen key can vouch for any host (F26)"
fi

# 3. Every unit's ExecStart points at a file that exists and is executable. A unit whose
# program was never installed fails with 203/EXEC at the moment you need it, and looks
# perfectly installed until then -- cooldown-cawatch.service shipped that way.
missing_exec=0
for u in /etc/systemd/system/cooldown-*.service; do
    [ -e "$u" ] || continue
    while read -r prog; do
        case "$prog" in /usr/local/*|/usr/bin/*|/home/pi/*) ;; *) continue ;; esac
        if [ ! -x "$prog" ]; then
            note exec_missing "$(basename "$u") ExecStart points at $prog which is not executable/present"
            missing_exec=$((missing_exec + 1))
        fi
    done <<EOF2
$(sed -n 's/^ExecStart=[-@+!]*\([^ ]*\).*/\1/p' "$u")
EOF2
done

# 4. Units that declare [Install] are actually enabled. Installing a unit file and
# enabling it are different acts, and `deploy.sh units` only does the first -- it
# daemon-reloads and says so, which reads like completion.
not_enabled=0
for u in /etc/systemd/system/cooldown-*.service /etc/systemd/system/cooldown-*.timer; do
    [ -e "$u" ] || continue
    grep -q '^\[Install\]' "$u" || continue          # no [Install] = not meant to be enabled
    n="$(basename "$u")"
    case "$(systemctl is-enabled "$n" 2>/dev/null)" in
        enabled|enabled-runtime|static|indirect) ;;
        *) note unit_not_enabled "$n declares [Install] but is not enabled -- it will not start on boot"
           not_enabled=$((not_enabled + 1)) ;;
    esac
done

# 5. Every timer has a next elapse. F21's lesson generalised: a timer with Trigger: n/a
# reports active and enabled and will never fire again.
dead_timers=0
for t in /etc/systemd/system/cooldown-*.timer; do
    [ -e "$t" ] || continue
    n="$(basename "$t")"
    systemctl is-active --quiet "$n" || continue
    nrt="$(systemctl show "$n" -p NextElapseUSecRealtime --value 2>/dev/null)"
    nmo="$(systemctl show "$n" -p NextElapseUSecMonotonic --value 2>/dev/null)"
    if [ -z "$nrt" ] && { [ -z "$nmo" ] || [ "$nmo" = "0" ]; }; then
        note timer_dead "$n is active but has NO next elapse -- it will never fire again"
        dead_timers=$((dead_timers + 1))
    fi
done

# 6. The INPUT policy really is DROP, on BOTH families. fw_policy is read above, but only
# to decide whether a listener counts as exposed -- its VALUE was never asserted. F28's
# refusal path leaves the box at ACCEPT on purpose, and until tonight the caller threw
# that refusal away, so "we set DROP" was an assumption with nothing behind it.
for fam in "v4:${fw_policy:-unknown}" "v6:${fw_policy6:-unknown}"; do
    case "${fam#*:}" in
        DROP) ;;
        *) note fw_policy_fam "INPUT policy on ${fam%%:*} is ${fam#*:}, expected DROP" ;;
    esac
done


# --- the expensive tier -----------------------------------------------------------
KNOWN_MODIFIED='/usr/lib/modprobe.d/g_ether.conf'

# Carry forward what the WEEKLY tier established. The hourly run does not perform these
# checks, and writing -1 for them erases a good result an hour after it was proved --
# "restore verified" was visible for one hour in every 168, which is indistinguishable
# from never. Unknown must stay unknown; proven must stay proven until re-tested, with
# full_checked recording when, so a carried result cannot pose as fresh forever.
prev() {
    [ -r "$STATE" ] || { echo -1; return; }
    python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get(sys.argv[2], -1))
except Exception: print(-1)' "$STATE" "$1" 2>/dev/null || echo -1
}
tampered="$(prev tampered_files)"
tampered_all="$(prev tampered_all)"
backup_restores="$(prev backup_restores)"
full_checked="$(prev full_checked)"
[ "$full_checked" = "-1" ] && full_checked=0

if [ "$MODE" = "full" ]; then
    full_checked="$(date +%s)"
    # Prove the newest backup goes back in. Weekly, not hourly -- it restores every key
    # into a scratch database, which is cheap but not free. Never touches db 0.
    # The venv interpreter, not the system one: redis-py is installed only in the venv,
    # so `python3 verify.py` dies with ModuleNotFoundError and the audit sees an empty
    # string rather than a result.
    PYBIN=/home/pi/cooldown/venv/bin/python3
    [ -x "$PYBIN" ] || PYBIN=python3
    if vb="$("$PYBIN" /usr/local/sbin/cooldown-verify-backup.py 2>/dev/null)"; then
        backup_restores=1
    else
        backup_restores=0
        note backup_restore_fails "backup does NOT restore: $(printf '%s' "$vb" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("error") or "unknown")' 2>/dev/null || echo 'verifier failed to run')"
    fi

    # dpkg -V costs 67 seconds on this box -- measured 2026-09-15, quick tier 2s, whole
    # full tier 68s, so this call IS the weekly audit -- and
    # it was being run twice, once for the raw count and once for the filtered one. The
    # weekly tier therefore spent a minute and a half establishing what a single pass
    # already knew. Run it once; derive both counts from the result.
    #
    # Counted with awk rather than `grep -c`: grep -c exits 1 on no match HAVING ALREADY
    # PRINTED 0, which is the footgun this project has now written three separate times
    # (see the historical-mistakes note in CLAUDE.md). `awk END{print n+0}` prints 0 and
    # exits 0, so the count means the same thing whether or not anything matched.
    mods="$(dpkg -V 2>/dev/null | awk 'NF && $2 != "c" {print $NF}')"
    nlines() { printf '%s' "$1" | awk 'NF {n++} END {print n+0}'; }
    tampered_all="$(nlines "$mods")"
    tampered="$(nlines "$(printf '%s' "$mods" | grep -vxF "$KNOWN_MODIFIED")")"
    [ "$tampered" -eq 0 ] || note dpkg_tampered "$tampered packaged file(s) differ from their manifest (dpkg -V)"

    # Rule 10: every list of exceptions needs something checking the exceptions still
    # exist. KNOWN_MODIFIED is the fourth exemption list in this project and was the only
    # one with nothing watching it -- the other three each accumulated entries that
    # matched nothing, one within hours of being written. An exemption that no longer
    # exempts anything is indistinguishable from one that quietly permits everything.
    #
    # A here-string, not a pipe: note() appends to the `findings` array, and a `while` on
    # the right of a pipe runs in a subshell, so every finding raised in it would be
    # discarded at the closing `done` -- a check that cannot report is not a check.
    while IFS= read -r ex; do
        [ -n "$ex" ] || continue
        printf '%s' "$mods" | grep -qxF "$ex" || \
            note known_modified_stale "KNOWN_MODIFIED excuses $ex, which dpkg no longer reports as modified -- stale exemption"
    done <<< "$KNOWN_MODIFIED"
fi

esc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
{
printf '{"mode":"%s","ca_mode":"%s","ca_owner":"%s","ca_mtime":%d,"ca_fp":"%s","ca_days":%d,' \
       "$MODE" "$ca_mode" "$ca_owner" "${ca_mtime:-0}" "${ca_fp:0:16}" "${ca_days:-0}"
printf '"shell_accounts":"%s","ssh_keys":%d,"password_auth":"%s","failed_auth":%d,' \
       "$(esc "$shell_accounts")" "$key_count" "${pw_auth:-unknown}" "${failed_auth:-0}"
printf '"ts_days":%d,"listeners":"%s","firewall_rules":%d,"exposed_ports":"%s",' \
       "${ts_days:--1}" "$(esc "$listeners")" "$fw_rules" "$(esc "$exposed")"
printf '"fw_policy":"%s","fw_contained":"%s",' "${fw_policy:-unknown}" "$(esc "$contained")"
printf '"journal_persistent":%s,"backup_age":%d,"root_pct":%d,"boot_pct":%d,' \
       "$journal_persistent" "${backup_age:--1}" "${root_pct:-0}" "${boot_pct:-0}"
printf '"deployed_rev":"%s","deploy_drift":%d,"manifest_files":%d,"ca_constrained":%s,' \
       "$(esc "$deployed_rev")" "${drifted:-0}" "${manifest_files:-0}" \
       "$([ "${ca_nc:-0}" -gt 0 ] && echo true || echo false)"
printf '"missing_exec":%d,"not_enabled":%d,"dead_timers":%d,"fw_policy6":"%s",' \
       "${missing_exec:-0}" "${not_enabled:-0}" "${dead_timers:-0}" "${fw_policy6:-unknown}"
printf '"entries3":%d,"reflect3":%d,' \
       "${entries3:-0}" "${reflect3:-0}"
printf '"alert_ok":%s,"alert_age_days":%d,' "${alert_ok:-false}" "${alert_age:--1}"
printf '"deadman_ok":%s,"deadman_age":%d,' "${dm_ok:-false}" "${dm_age:--1}"
printf '"findings_list":['
for i in "${!finding_ids[@]}"; do
    [ "$i" -gt 0 ] && printf ','
    printf '{"id":"%s","detail":"%s"}' "$(esc "${finding_ids[$i]}")" "$(esc "${findings[$i]}")"
done
printf '],'
printf '"tampered_files":%d,"tampered_all":%d,"backup_restores":%d,"full_checked":%d,"findings":%d,"checked":%d}\n' \
       "${tampered:--1}" "${tampered_all:--1}" "${backup_restores:--1}" "${full_checked:-0}" "${#findings[@]}" "$(date +%s)"
} > "$TMP"

chmod 644 "$TMP"
mv "$TMP" "$STATE"
trap - EXIT

[ "${#findings[@]}" -eq 0 ] && logger -t cooldown-audit "$MODE audit clean"
exit 0
