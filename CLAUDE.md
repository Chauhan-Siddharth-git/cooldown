# Working in this repo

Self-hosted anti-doomscroll gateway. `addon.py` is a mitmproxy addon that intercepts
gated sites; `app.py` is a Flask app holding the budget logic and the dashboard; Redis
holds state. **The box decrypts its owner's own traffic** — that is the entire security
story, and every design decision here is downstream of it.

Two deployment shapes: native on a Raspberry Pi (`deploy/*.service`, `install.sh`) and
Docker (`docker-compose.yml`, plus a privileged Tailscale variant). Changes to the app
usually need checking against both.

## The boundaries that matter

| Boundary | What lives there |
|---|---|
| **Gated-site origin** (`https://www.reddit.com/budget/*`) | The gate, the session endpoints, `/feed`. **Five endpoints against a cap of 8** (cap set 2026-08-02 with the set at 7; `/worth` took the last slot on 08-03; `/study` and `/exit` left with study mode on 09-16, the first time the number had gone *down*; `/worth` left on 10-17 with the question it served). Three slots free is not permission to spend them — the cap exists because any script on that site, including its ads, is same-origin with all of it. |
| **Box origin** (`http://<box>:5000`) | The dashboard: `/stats`, `/health`, `/devices`, `/remaining`, `/boot-ack`, plus the desk phone's `/desk` and the pomodoro `/focus` (GET page/JSON, and a separate POST rule to drive it). Cross-origin from every gated site, which **is** the control for *reading* (F9). It is not a control for *writing* — Flask refuses cross-origin writes itself (F25). Do not put these back behind the proxy. |
| **Loopback** `127.0.0.1:5000` | Flask. The addon reaches it here; this listener must never depend on the tailnet. |
| **Privileged** | Exactly one sudo rule: an `iptables` counter read. Services run as `cooldownapp` / `cooldownproxy`, no shell, no password. |
| **The trust anchor** | The CA at `/var/lib/cooldown/mitmproxy`, mode 700. Never leaves the box, never enters git. `cooldown-cawatch` alerts on any read of the private half outside the proxy's own startup — it reports *that* a read happened, never *who*, and an offline copy of the SD card produces no event at all. |

## Before you change anything

- **New Flask route** → classify it in `addon.BUDGET_ENDPOINTS` (gated origin — justify it)
  or `addon.MOVED_TO_BOX` (box origin). Unclassified routes fail the invariants. If it
  changes state, declare a non-GET method: the box-side check keys off `url_map`, so
  declaring `methods=['POST']` is what enrols it (F25). A state-changing GET-only route
  is guarded by nothing — don't write one.
  **One recorded exception: the focus phase walk.** `GET /focus` and the gate's `GET /budget`
  (through `focus_left()`) persist the walked focus block. They only save what the clock has
  already decided (the next phase and its `focus_log` entry, in one WATCHed transaction), so a
  cross-site GET can at most get an ending recorded earlier than the next reader would; nothing
  the request carries changes the outcome. Everything that changes the block goes through
  `POST /focus`, which the cross-origin refusal covers. Don't widen this to anything else.
- **New listener** → bind loopback + `tailscale0`. Never `0.0.0.0`; `COOLDOWN_LISTEN` is
  the Docker-only override, safe there only because compose publishes to host loopback.
- **Comparing a hostname** → `addon.host_matches()`. Nowhere else.
- **Reading the local clock** → `local_policy()` if it decides *bedtime* (an hour-of-day
  compared against `NIGHT_START_HOUR`/`NIGHT_END_HOUR`), `local_acct()` if it becomes a
  *date key* (`usage:`/`entries:`/`reflect:`/`worth:{day}`, and `reset_day`). Never bare
  `time.localtime()` — and never `time.strftime(fmt)` with no time argument either, which
  reads the same local clock without saying so. The 2026-09-16 migration grepped for
  `localtime(` in `app.py` alone, and so missed the heartbeat's `usage:` writer, the
  `entries:` writer and all of `addon.py` (fixed 2026-10-16: every writer now uses the accounting zone, and `addon.py` reads `tz_accounting`/`tz_policy` itself). The two zones differ while you are travelling, and they differ on
  purpose: the curfew follows your body within hours of landing, the books follow one
  clean transition later, inside `daily_reset()`. Move the books early and you mint
  budget — `reset_day()` keys off the local hour and `catch_up_reset()` answers a
  disagreement by deleting `spent:{pool}`, so an EDT→PDT switch at 08:00 pays out a full
  budget on landing and another at 07:00 local. The zone itself arrives on the heartbeat
  and is therefore **advisory**: it is checked against a closed set, must hold for
  `TZ_ADOPT_AFTER` before it counts, is rate-limited to one adoption per
  `TZ_ADOPT_COOLDOWN`, and every change is logged and shown on `/health`.
- **New `req.get`/`req.post` in `addon.py`** → the path must be validated against the
  closed endpoint set *before* it reaches a URL. Never concatenate.
- **Touching the gate template** → it is readable by any script on the gated site.
  Nothing worth stealing goes in it (`feed_tok`, never `ui_tok`).
- **Adding a gated site** → `news_domains.py` or `SITES`, then regenerate the decrypt
  allowlist (`python3 deploy/gen_allow_hosts.py`) and restart the proxy. **Four** places
  must agree: `app.py`, `addon.py`, the unit's `--allow-hosts`, and **the CA's name
  constraints** (F26). The fourth one costs: the CA can only vouch for the domains it was
  built with, so a new site needs `./rotate-ca.sh` and a re-trust on **every device**.
  Adding a site used to be a proxy restart. Batch them. The failure mode if you skip it is
  quiet in the wrong way — the proxy intercepts a site it cannot produce a valid
  certificate for, so that site breaks with a cert warning and nothing else says why.
  **The unit must keep `--set upstream_cert=false`.** Without it mitmproxy mirrors the
  upstream certificate's SAN list into the leaf it mints, and a multi-domain cert (YouTube
  ships 66 SANs) puts names outside the permitted subtrees, so the chain is rejected —
  presenting as "this device doesn't trust the CA" on every device at once (F37).
  **If the site's page lives on the bare domain** (`vimeo.com`, `soundcloud.com`), it goes
  in `gen_allow_hosts.APEX_ONLY`, not `CORE`, and its page hosts are listed exactly in
  `APEX_PAGE_HOSTS`. An RFC 5280 constraint on the apex covers every subdomain, so naming
  it in `CORE` would also decrypt the site's embeds on other sites, its native-app API
  hosts and its checkout. With `APEX_ONLY`, `--allow-hosts` is deliberately *narrower*
  than the constraints for those names. `tests/test_ca.py` pins that `APEX_ONLY` is the
  only such exception. A host that is an embed elsewhere but also a full player when
  opened directly (`player.vimeo.com`) belongs in `APEX_PAGE_HOSTS` **and**
  `addon.TOP_LEVEL_ONLY_HOSTS`: gated as a top-level document, passed untouched as a frame.
  A merged entry (one `SITES` key covering several sites, forced by the chart's six-colour
  ceiling) also needs the extra hosts in `app.SITES[...]["also"/"also_exact"]`, or Enter
  and the back link send you to the entry's `home` site instead of the one you were on.

## The shadow meter: read out 2026-08-10, still running

`addon.shadow_note()` measures foreground time a second way — passively, by watching the
requests gated sites make on their own, with nothing injected. It writes only
`shadow_hour:*`, never budget state. The `/stats` card that showed both side by side was
retired on 2026-10-16 along with the daily `shadow_usage:*` total only it read; the
audit's `shadow_silent` finding now says if the meter stops recording.

**Result after 7 days (332 heartbeat minutes, 42 paired hours): passive tracks the
heartbeat at 1.03x**, daily 0.96x–1.08x. Both original predictions were wrong. The
undercount hypothesis — client-side feeds mean reading is invisible to the network — is
dead: zero hours where the heartbeat charged and passive saw nothing. Error is
one-directional (6.1 min of YouTube over-count, likely background audio); it never goes
blind. Verified non-circular: `/budget/*` returns before `shadow_note()`, checked by
sending a heartbeat POST through `request()` and watching the buffer stay empty.

**The injection cannot go, and that question is closed.** Two reasons, neither about
accuracy:

- **Passive cannot observe visibility and never will** — that fact lives in the browser.
  It agrees only because sites throttle themselves when hidden, which is third-party
  behaviour nobody here controls. If YouTube changes background polling, passive
  over-counts and nothing announces it. The heartbeat *knows*; passive *infers*.
- **The injection also draws the UI** — countdown, wind-down bar, last-minute warning.
  Passive replaces the measuring only.

**So the meter was repurposed rather than retired: it now feeds the dead-man's switch.**
`enforcement_looks_dead()` no longer guesses from page-load timing; it compares the two
meters over the last two hours and warns when the heartbeat falls below 40% of passive.
That is the job passive is actually suited for — it is a poor stopwatch and a good
witness, and a witness only needs to notice a large disagreement. Its 0.72x–1.28x
hourly scatter is nowhere near the threshold, and nothing is ever *charged* from it.

**This makes the shadow meter load-bearing.** Deleting it no longer costs 90 lines and
nothing else: the switch would go blind. It fails safe rather than loud (no passive data
→ `enforcement_looks_dead()` returns False, tested), so nothing breaks — but F20 would
stop being detectable. If you delete it, delete the ratio switch too, or give it another
second clock.

## Commands

```bash
python3 -m pytest tests/ -q              # needs a local redis (uses db 15)
python3 -m pytest tests/test_invariants.py -q   # the structural properties
git config core.hooksPath .githooks      # enable the pre-commit checks (once per clone)
python3 tools/audit-tests.py             # tests that can pass without asserting anything
python3 tools/check-deps.py --remote     # CVEs in the versions installed ON THE BOX
tools/ca-trust-scan.sh                   # every trust store here holding the CA
./start.sh                               # local dev: loopback-only proxy, separate dev CA
./deploy.sh code|units|status            # native Pi deployment over SSH
```

After deploying, verify against the **box**, not the harness. Minimum: the dashboard 302s
away from every gated origin, the gate still renders, `/health` answers 200 on the box's
own address.

## If you are here to do a security review

Read this part first, then **read the code before reading `SECURITY-CASESTUDY.md`.**

1. **Treat every finding marked FIXED as unverified.** The case study is a findings log,
   not a clearance certificate. F9 was marked FIXED twice while still exploitable, and its
   written reasoning is what made two reviewers stop looking. F13 (a HIGH) sat in code two
   reviews had read line by line.
2. **Run the invariants first.** If they pass, the known classes are clean — spend your
   time on surface they do not cover, not on re-deriving F4.
3. **Walk boundaries, not features.** One question finds more than a file-by-file read:
   *what can a script on a gated origin reach, and what is browser-controlled input
   concatenated into?* That question produced four findings in one sitting.
4. **Prove it before reporting it.** A working PoC or it is a hypothesis.
5. **Finish finding before you start fixing.** Observe, then explain, then repair — and
   treat the gap between the first two as the work. On 2026-08-10 the observation was
   "both apt timers have no next elapse". The explanation reached for was a clock jump on
   a board with no RTC; the repair, written in the same motion, cleared the timers' stamp
   files. It was wrong. The real cause was two levels down — a first-boot wizard blocking
   `multi-user.target`, so the jobs queued forever — and the fix made the dashboard look
   healthier while changing nothing, which is worse than leaving it broken. Once the fix
   is written you are invested in the diagnosis and stop interrogating it. Before
   greenlighting any repair, answer: *what did I observe that rules out the alternatives?*
   If the answer is a mechanism that sounds plausible rather than something seen, stop.
   (Exception: anything live — an exposed service, an unknown SSH key, signs of intrusion
   — gets fixed now. This is about diagnosis discipline, not a waiting period.)
6. **Absence of signal is not a good signal.** The most common error in this project's
   history is reading an empty result as a clean one: zero failed logins from a journal
   that kept nothing, no `SYSCALL` records from a kernel that emits none, a mutation
   reported as uncaught because the file was never staged, a truncated `ss` listing read
   as the whole picture. Before running a check, say what a *broken* result would look
   like. If you cannot, the check cannot tell you anything.
7. **Fix the class, then grep for siblings.** Half of the third review's findings were an
   earlier fix repeated one call site away.
8. **Mutation-test anything you add.** Reintroduce the bug; confirm something fails. A
   check that cannot fail is decoration — this caught three defects in the pre-commit
   hook itself.
9. **Update every doc that asserts the old behaviour**, or it becomes the next reviewer's
   anchor.
10. **Every list of exceptions needs a test that the exceptions still exist.** Three of
   them here — `parity.ALLOWED_DIFFS`, and the reviewed-advisory and reviewed-test maps —
   accumulated entries that matched nothing, in one case within hours of being written.
   An exemption that no longer exempts anything is indistinguishable from one that quietly
   permits everything, and the parity allowlist is the only control standing between the
   two repos: while five of its entries were stale, five private identifiers were sitting
   in the public repo, one of them a systemd unit pointing at a path that never exists
   there. Shape checks (is the reason written down? is the needle specific?) do not catch
   this. Only recomputing the thing the entry claims to describe does.

11. **Ask the box, not the repo.** `cooldown-audit.sh` reconciles hourly: every file in
   `/var/lib/cooldown-deployed.manifest` (stamped by `deploy.sh`, sha256 + revision per
   file) must still hash the same, the CA must carry name constraints, every `ExecStart`
   must be executable, every unit declaring `[Install]` must be enabled, every active
   timer must have a next elapse, and `-P INPUT DROP` must hold on both families.
   `/health?fmt=json` carries the deployed revision (the page itself stopped showing commit
   hashes on 2026-09-24 — they told the owner nothing). Six findings were "correct in the repo, absent
   or stale on the machine" (F11, F21, F22, F26, F27, F29) and each was found by hand,
   once. If you are reviewing, `deployed_rev` is the first thing to read: a review of code
   the box is not running is a review of nothing.

   **Commit, then deploy — in that order.** Deploying from a dirty tree stamps the
   manifest `<rev>-dirty`, and that names a tree which exists in no git history: the one
   question this whole mechanism answers becomes unanswerable for exactly the files you
   most recently touched. It is not hypothetical; six files sat labelled that way while
   the commits they came from were already pushed. Two separate checks now catch it —
   `deploy.sh` says so at push time, the audit raises a finding on the box — and the point
   of the ordering is to make both of them redundant. The pre-commit hook runs the suite,
   so committing first costs nothing you were not already paying.

**When to review at all:** on a new endpoint, origin, listener, privileged operation, or
new reliance on browser behaviour — those five account for all twenty findings. Plus after
any deploy that changes services, firewall rules or accounts. Plus twice a year for rot
(CVEs, pending updates, CA age, `ss -tlnp`). Not on a calendar otherwise.

## What this codebase gets wrong, historically

Substring matching where suffix matching was meant · security controls keyed to the
instance found rather than the class · convenience launchers skipping the hardened flags ·
silent fail-open in the enforcement path (a blocked heartbeat means time stops being
charged, and nothing reports it) · docs that outlive the code and become the next
reviewer's premise · `||` fallbacks written without checking what the left side's failure
status actually means (three times now: `grep -c` exits 1 having already printed `0`, and
`grep | head` takes its status from `head`, so the fallback either double-answers or can
never fire) · requirements that were satisfied on one deployment shape and quietly lost
when another replaced it · library defaults adopted without pricing them on the path they sit in (redis-py retries three times with backoff, which turned a failed call into three seconds and an error handler into fifteen) · enforcement delegated to software on the far side of the boundary, then logged as though the outcome had been observed (F40: the proxy printed "refused by policy" on every connection while decrypting and forwarding the game it claimed to be blocking).
