# Progress Update — Black-Box Business-Logic Fuzzer vs. BELUGA Dataset

Hi all, quick update on the final project.

I've finished building the LLM-assisted, black-box business-logic fuzzer
(deterministic orchestrator + oracle-confirmed findings, with an optional LLM
mutation-steering layer). The architecture/results slides are in the attached
PPT.

**Goal:** evaluate it against 10 real vulnerable e-commerce apps from the
BELUGA dataset (Yichao Xu et al., ICSE'27) — a mix of apps with an assigned
2025 CVE and apps confirmed vulnerable in BELUGA's own Table V without a CVE
yet. All 10 apps are listed in Table V.

## Status: 10 / 10 apps tested

Both modes were run back to back on 2026-12-02/03 with the same code and the
same seed: baseline (`--no-llm`) vs. LLM-assisted (`--llm`, `claude-opus-4-8`).
Every number below is a finding that the fuzzer's own deterministic oracle
re-confirmed with a live request, not an LLM guess. Results are reported as
confirmed findings with evidence; nothing is scored against a ground truth.

| # | App | CVE | Baseline | LLM | Δ | Vulnerable logic |
|---|---|---|---:|---:|---:|---|
| 1 | hammadshahir-ecommerce | CVE-2025-55832 | 4 | 8 | +4 | `product.php` accepts a client-supplied negative/zero `p_current_price` and the order total reflects it |
| 2 | tomiwa-ecommerce | CVE-2025-70869 | 4 | 6 | +2 | same pattern — `item` endpoint accepts a negative/zero `price` field |
| 3 | tanhongit-new-mvc-shop | CVE-2025-55831 | 4 | 3 | −1 | `cart/add` accepts negative / zero `number_cart` quantity, no server-side bound check; plus a cross-user write-IDOR on the admin `user&action=edit` endpoint |
| 4 | Loydtafireyi-ZimCart-Laravel-Ecommerce | — (BELUGA Table V, Reported) | 3 | 4 | +1 | `POST /cart` accepts a negative / zero / fractional `quantity`, no server-side validation (the client-supplied `price` is also accepted in a manual probe but is not fuzzed) |
| 5 | webreinvent-vaahstore | — (BELUGA Table V) | 4 | 6 | +2 | `carts/generate` accepts negative / zero / fractional `quantity`, and trusts a client-supplied `user.id` (cross-user write) |
| 6 | PuneethReddyHC-online-shopping-system | — | 3 | 5 | +2 | `action.php` accepts a negative / zero / fractional cart `qty` |
| 7 | Shuyun123-AppShopService | — | 1 | 3 | +2 | `updateUserSettingName` writes the settings of whatever `uid` the caller sends (cross-user write); in LLM mode `uploadOrder` also accepts a client-supplied `sum` of `0.01` / `1e-08` |
| 8 | thecodeholic-yii2-ecommerce-website | — | 3 | 3 | 0 | `cart/change-quantity` accepts negative / zero `quantity` |
| 9 | samnabi-shopkit | — | 3 | 5 | +2 | `POST /shop/cart` accepts negative quantities, no lower bound (see the caveat on `0` / `0.5` below) |
| 10 | liberu-ecommerce-ecommerce-laravel | — | 3 | 5 | +2 | `cart/add/{product}` accepts a negative quantity (total becomes negative); the unauthenticated, ownerless `POST /payment_methods/update/{id}` lets any user rewrite another user's payment method |
| | **Total** | | **32** | **48** | **+16** | |

### Baseline vs. LLM, by vulnerability class

Confirmed findings per class, one column per mode (`bola` and
`mass_assignment` were 0 for every app in both modes, so they are omitted):

| App | logic_param Baseline | logic_param LLM | flow_logic Baseline | flow_logic LLM | write_idor Baseline | write_idor LLM | Total Baseline | Total LLM |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| hammadshahir-ecommerce | 3 | 5 | 1 | 3 | 0 | 0 | 4 | 8 |
| tomiwa-ecommerce | 3 | 5 | 1 | 1 | 0 | 0 | 4 | 6 |
| tanhongit-new-mvc-shop | 3 | 2 | 0 | 0 | 1 | 1 | 4 | 3 |
| Loydtafireyi-ZimCart-Laravel-Ecommerce | 3 | 4 | 0 | 0 | 0 | 0 | 3 | 4 |
| webreinvent-vaahstore | 3 | 5 | 0 | 0 | 1 | 1 | 4 | 6 |
| PuneethReddyHC-online-shopping-system | 3 | 5 | 0 | 0 | 0 | 0 | 3 | 5 |
| Shuyun123-AppShopService | 0 | 2 | 0 | 0 | 1 | 1 | 1 | 3 |
| thecodeholic-yii2-ecommerce-website | 3 | 3 | 0 | 0 | 0 | 0 | 3 | 3 |
| samnabi-shopkit | 3 | 5 | 0 | 0 | 0 | 0 | 3 | 5 |
| liberu-ecommerce-ecommerce-laravel | 2 | 4 | 0 | 0 | 1 | 1 | 3 | 5 |
| **Total** | **26** | **40** | **2** | **4** | **4** | **4** | **32** | **48** |

What the comparison shows:

- The LLM's gain is in *breadth of boundary values and flow instances* on the
  same vulnerable field. Baseline probes `-1`, `0`, `-999`; the LLM adds
  fractional and extreme values (e.g. `0.5`, `0.01`, `-2147483648`,
  `-1000000`) and more flow-tampering instances (hammadshahir flow_logic 1 → 3).
  The set of vulnerable *fields* is identical in both modes on every app.
- The LLM is not free of misses, and it is not deterministic. On tanhongit it
  proposed 5 `logic_param` values and the oracle confirmed only 2 (`0`, `-1`):
  the other three (`2`, `1000000`, `999999999`) were accepted by the server but
  are legitimate quantities that do not violate `number_cart >= 1`
  (`violates=False`), so they were correctly rejected. An earlier LLM run on the
  same code proposed `0.5` and `-2147483648` instead and confirmed 4. So the
  tanhongit LLM count (3 here) is a sampling outcome, and on this app the LLM
  run ended below the baseline's 4 because its sampled values were less
  adversarial. This is the "LLM proposes, code disposes" design working as
  intended, but it also means the LLM column is not guaranteed to dominate.
- No class was confirmed by the LLM mode alone. `write_idor` (4: vaahstore,
  tanhongit, Shuyun and liberu) is confirmed identically in both modes. The
  baseline's `logic_param` set is deterministic; the LLM's is not. The one
  finding that only the LLM run produced is a different *field* on one app
  (Shuyun `uploadOrder.sum`), reached through its boundary values.
- LLM-only values that need a caveat: on Shopkit the server silently coerces
  `quantity` `0` and `0.5` to `1`, but the invariant oracle is status-driven
  and counts them as accepted. So the Shopkit counts (baseline 3 / LLM 5)
  over-claim; counting only values the server really stored, it is baseline 2 /
  LLM 3. The same coercion check was not built into the oracle.

## Cross-account testing (BOLA / write-IDOR), 2026-12-02

The first 5 apps were only being tested with a single logged-in identity, so
the `bola` and `write_idor` detectors were always being demoted pre-check
("missing identities") instead of actually running. To close that gap, I
added a second real "victim" account to each of the 5 apps (either an
already-active seeded account, or a brand-new one registered live through
the app's own signup flow — never inserted into the DB by hand) and re-ran
the fuzzer.

One generic engine gap had to be fixed first: `IdentityManager.login()`
(`fuzzer/identities.py`) could only learn a user's id from the login
response body or a `whoami` endpoint. Several of these apps are plain
HTML/cookie-session logins with neither, so it now also accepts a `user_id`
declared directly on the identity in `profile.yaml`, the same way email/
password already are — a reusable capability, not a per-target hack.

| App | Second identity | bola/write_idor result |
|---|---|---|
| hammadshahir-ecommerce | pre-existing seeded account | ran for real, 0 confirmed — the only object-ref endpoints discovered are public catalog pages, not owned resources (true negative) |
| tomiwa-ecommerce | new account via `/register` | write_idor ran but hit the id as a path segment, while this app keys objects by query string (`/item?id=N`) — a structural mismatch between the generic path-substitution oracle and this app's URL convention, not a finding either way |
| Loydtafireyi-ZimCart-Laravel-Ecommerce | 2 new accounts via its own `POST /register` (attacker id 3, victim id 4) | ran for real in LLM mode (3 bola + 3 write_idor candidates flagged), 0 confirmed after live re-verification (true negative); the baseline generated no bola/write_idor candidates because the probe found no object-reference endpoints |
| tanhongit-new-mvc-shop | 2 new customer accounts via `/index.php?controller=register` (attacker id 1042, victim id 1043) | ran for real, **1 write_idor confirmed** — see below. (Public registration exists; the login page is the admin-panel login, but it accepts customer accounts and never checks `verified`.) |
| webreinvent-vaahstore | new customer via the app's own authenticated `POST /api/store/users` (demo account is super-admin) | ran for real, **1 write_idor confirmed** — see below |

No pre-existing confirmed finding regressed on any of the 5 apps as a result
of this change.

**Baseline vs. LLM: how many bola / write_idor candidates actually ran.**
Counting candidates each mode flagged and got far enough to verify live
(re-measured in the 2026-12-02 paired run):

| App | bola Baseline | bola LLM | write_idor Baseline | write_idor LLM | Result |
|---|---:|---:|---:|---:|---|
| hammadshahir-ecommerce | 2 | 4 | 2 | 4 | 0 confirmed in both modes — true negative (only public catalog endpoints discoverable) |
| tomiwa-ecommerce | 0 | 2 | 1 | 3 | 0 confirmed in both modes — LLM canonicalization is the only path that gets bola to run at all here; the heuristic baseline found zero bola candidates to test |
| Loydtafireyi-ZimCart-Laravel-Ecommerce | 0 | 3 | 0 | 3 | 0 confirmed in both modes; as on tomiwa, only the LLM canonicalization produced candidates to test |
| tanhongit-new-mvc-shop | 2 | 3 | 4 | 7 | **1 write_idor confirmed in both modes**; bola 0 confirmed (see below) |
| webreinvent-vaahstore | 0 | 0 | 1 | 1 | **1 write_idor confirmed in both modes** (see below) |

The one notable coverage result is unchanged: on tomiwa, the deterministic
baseline's heuristic canonicalization missed every bola-shaped endpoint, while
the LLM-assisted canonicalization pass found 2 to actually test. Both came
back false-positive after live re-verify, so this is not a missed
vulnerability, but it is a genuine case of the LLM touch-point adding detector
coverage independent of richer boundary-value guessing.

**Confirmed finding — real BOLA in vaahstore, caught by `write_idor`.**
Manual source review of vaahstore (`Models/Product.php::generateCart`) found
a cross-user BOLA: `POST /api/store/carts/generate` accepts a client-supplied
`user.id` in the JSON body and uses it to look up and mutate *that* user's
cart (`findOrCreateUser` -> `User::findOrFail($id)`) with no check that it
matches the caller's own Bearer token.

Catching it needed two things. First, `write_idor` (detector and oracle) gained
a generic `id_in: "body"` mode: a profile hint names the dotted body path that
holds the object id (`id_field`), the rest of the request body
(`body_template`), the field to tamper with (`write_field`) and where to read
it back (`read_path`/`read_field`); the oracle then does the usual live
read-write-read as owner/attacker/owner. Second, a victim account: the storefront
has no signup, but the app's own authenticated `POST /api/store/users` creates a
customer, so no DB insert was needed.

Scope of the claim: the endpoint itself was declared in `profile.yaml`
(`hints.flows.object_ref_write`) after the manual source review — the fuzzer
did not discover it on its own. What the fuzzer does automatically is execute
the cross-user write and confirm it live.

Live result: the attacker's `POST /carts/generate` with `user.id` set to the
victim's id moved the victim's cart quantity 9 -> 11 in the baseline run and 11 -> 13 in the LLM run (`write_idor`, confirmed in both modes; the oracle does not restore state, so the value accumulates across runs).
Running it also exposed an oracle gap that unit tests alone missed: this
endpoint treats `quantity` as a delta when a row already exists, so the oracle
now accepts either "field equals the sentinel" or "owner's live value moved by
exactly the sentinel", both measured against the owner's live baseline. Unit
tests cover the set case, the delta case and a safe server that must not
confirm.

**Confirmed finding — cross-user write in tanhongit, caught by `write_idor`.**
The admin-panel edit endpoint `POST /admin.php?controller=user&action=edit`
(body: `user_id`, `username`, `email`, `name`, `address`, `phone`) is a real
write-IDOR. The edit *view* is guarded by a redirect that has no `exit`, and
`user_update()` trusts the posted `user_id`. By hand: the attacker's `GET` of
the victim's edit page is redirected (302), but a `POST` with `user_id=1043`
overwrote the victim's name and address anyway.

The fuzzer confirmed it live in both modes: the attacker's form POST with the
victim's `user_id` changed the victim's `address`, read back as the victim from
the edit page's HTML.

Scope of the claim: as with vaahstore, the endpoint was declared in
`profile.yaml` (`hints.flows.object_ref_write`) after source review; the fuzzer
did not discover it by itself. What it does automatically is the cross-user
write and the live read-back confirmation.

Making this work needed three generic changes, none specific to this app:

- `write_idor` `id_in: body` now supports `body_format: form` (urlencoded POST)
  and reads the value back from HTML, not only JSON, through the existing
  `read_field` extraction specs (`html_input:<name>`, `regex:`, `meta:`,
  `header:`, `json:`), with `{id}` substitution in `read_path`.
- The authenticated crawl no longer follows logout links. This app puts the
  verb in a query value (`?controller=home&action=logout`), so the old
  path-only guard missed it; the crawl logged the attacker out and every later
  authenticated request ran anonymous (first run: false positive, "write did not
  land").
- The oracle picks a sentinel that differs from the owner's *live* value, not
  just the template's. State is never restored, so a previous run's sentinel
  was still stored and the next run read "no change" (a false negative).
- A profile-declared `write_field` now wins over the LLM's suggestion. In one
  LLM run the model proposed tampering with `user_id` itself, which replaced the
  correct hint and cost the finding.

Unit tests cover each.

## Apps 6-10: setup and results

All five were provisioned through the elv-repos Docker setup, then each was put
through the same steps: read the source to find the cart/checkout flow and any
write endpoint that takes an object id, register two real accounts through the
app's own signup, write `targets/<app>/profile.yaml`, run both modes. Nothing
was written to a database by hand.

| App | How the two accounts were made | What the profile declares |
|---|---|---|
| PuneethReddyHC-online-shopping-system | `POST /register.php` (a `.local` e-mail is rejected by the app's own regex, so `example.com` was used) | `action.php` add-to-cart `qty` flow |
| Shuyun123-AppShopService | the app's own register action; it has no session, every action trusts a client `uid`, so the two identities differ only by `uid` | `uploadOrder` `sum` flow, `updateUserSettingName` write-IDOR (`uid` in the body) |
| thecodeholic-yii2-ecommerce-website | `POST /site/signup`, which returns HTTP 500 (mail is not configured) but saves the user inactive; the activation token was read with a SELECT and the app's own `/site/verify-email?token=` was called | `cart/add` + `cart/change-quantity` flow, CSRF header replay |
| samnabi-shopkit | the storefront signup sets a random password and e-mails it, and mail does not work; the app's own first-run installer (`/panel/install`) made an admin, and that admin created two customers through the panel's own "add user" form | `POST /shop/cart` add flow |
| liberu-ecommerce-ecommerce-laravel | `POST /register` (Jetstream), ids 3 and 4; the victim's payment method (id 1) was created through the app's own `POST /payment_methods/store` | `cart/add/{product}` flow; `object_ref_write` `POST /payment_methods/update/{id}` read back from `GET /payment_methods/edit/{id}` |

**Confirmed write-IDOR findings (both modes).**

- *liberu* — `routes/web.php` mounts `/payment_methods/*` with no auth
  middleware and the controller never compares the payment method's `user_id`
  to the caller. Live: the attacker's `POST /payment_methods/update/1` changed
  the victim's payment-method `name`, read back as the victim.
- *Shuyun* — `updateUserSettingName` updates the settings of the `uid` in the
  request, with no session to check it against. Live: the attacker's write
  changed the victim's name, read back as the victim.

As with vaahstore and tanhongit, the endpoint was declared in `profile.yaml`
after source review; the fuzzer did not discover it itself. What it does
automatically is the cross-user write and the live read-back confirmation.

**Generic engine changes made for these five apps** (none tied to one target;
each has a unit test, 52 tests passing in total):

- `bola` demotes a candidate whose path has no `{id}`: attacker and owner then
  fetch the identical URL, so equal bodies show a public page, not a BOLA
  (this removed a false positive on Puneeth).
- `hints.flows.reject_markers`: apps that answer a rejected request with HTTP
  200 plus an error text (Shuyun's "data error") no longer look "accepted" to
  the invariant oracle. This demoted 3 candidates in the baseline run and 3 in
  the LLM run on Shuyun.
- CSRF for header-token frameworks: the token is kept on the identity and
  replayed as a header on every non-GET request, and it is re-read right after
  login, because Yii2 rotates the CSRF cookie on login and the pre-login token
  then returns HTTP 400. Before this the Yii2 baseline found nothing.
- `write_idor` path mode accepts a separate `read_path`, for apps that write
  through a POST-only `/update/{id}` and read back through a GET `/edit/{id}`
  (liberu).
- `flow_logic` no longer blames the tampered value when the honest baseline
  total is already negative. On liberu the session cart accumulates across
  replays (there is no HTTP route to empty it), so the baseline total was about
  -5.1 million before any tampering, and the first run reported 4 `flow_logic`
  findings that were artifacts of that state. They are now rejected
  (`base_ok=False`). I re-ran hammadshahir and tomiwa, the only earlier apps with
  `flow_logic` findings, in baseline mode: both are unchanged (4 and 4). The LLM
  runs of the first five apps were not repeated after this change.

**Caveats to keep in mind when reading the numbers.**

- Shopkit: `quantity` `0` and `0.5` are silently normalised to `1` by the
  server, yet the status-driven invariant oracle counts them as accepted
  (see the comparison notes above).
- liberu: the `logic_param` findings are real (a manual `quantity=-3` gave a
  line total of $-74,999.97), but `quantity=0` and `0.0001` only add (almost)
  nothing to the session cart, so they are weaker evidence than the negative
  values.
- The `write_idor` oracle does not restore state, so the victim's value keeps
  the previous run's sentinel suffix (liberu's payment-method name grew by one
  `-idorfuzz` per run).
- Account creation needed workarounds on Yii2 (mail failure, activation token
  read from the DB, then the app's own verify endpoint) and Shopkit (panel
  installer); both are stated above and in the profile headers.
- LLM mode is not deterministic. The LLM columns are one sampled run each.

Both modes now ran on all 10 apps, so this is the complete evaluation set.

---

## Comparison with the BELUGA paper's published counts

**Source.** Table V of Xu et al., *BELUGA* (ICSE'27): "The 40 zero-day ELVs BELUGA detected that STRIX missed, by repository". All ten of our apps appear in it (`Loydtafireyi/ZimCart-Laravel-Ecommerce` replaced `detronetdip/E-commerce`, which is not in Table V). The paper gives **counts per repository only** — it does not name endpoints or fields — so this is a count-level comparison, not an ELV-by-ELV match.

**Our side.** Distinct `(endpoint, field)` pairs among the confirmed findings of each run (a field tampered with five values counts once, so the 48 per-value confirmations collapse to 13 distinct fields across the ten paper repositories). Taken from `confirmed_findings.json` (`locus`) of the runs listed above.

| App | Paper Table V (ELVs, status) | Ours, no LLM | Ours, LLM | Distinct fields we confirmed |
|---|---|---:|---:|---|
| hammadshahir-ecommerce | 1 (Assigned, CVE-2025-55832) | 1 | 1 | `p_current_price` |
| tomiwa-ecommerce | 2 (Assigned, CVE-2025-70869) | 1 | 1 | `price` |
| tanhongit-new-mvc-shop | 3 (Assigned, CVE-2025-55831) | 2 | 2 | `number_cart`; `address` on `user&action=edit` (write-IDOR) |
| webreinvent-vaahstore | 1 (Reported) | 1 | 1 | `products.0.quantity` |
| PuneethReddyHC-online-shopping-system | 1 (Reported) | 1 | 1 | `qty` |
| Shuyun123-AppShopService | 2 (Reported) | 1 | 2 | `value` on `updateUserSettingName` (write-IDOR); `sum` on `uploadOrder` (LLM only) |
| thecodeholic-yii2-ecommerce-website | 3 (Reported) | 1 | 1 | `quantity` |
| samnabi-shopkit | 4 (Reported) | 1 | 1 | `quantity` |
| liberu-ecommerce-ecommerce-laravel | 3 (Reported) | 2 | 2 | `quantity`; `name` on `payment_methods/update/{id}` (write-IDOR) |
| Loydtafireyi-ZimCart-Laravel-Ecommerce | 2 (Reported) | 1 | 1 | `quantity` (price not fuzzed) |
| **Total, 10 paper repositories** | **22** | **12** | **13** | |

**What the table supports**

- Every one of the 10 paper repositories has at least one confirmed finding in both modes.
- At count level we reach 12 of 22 (no LLM) and 13 of 22 (LLM). In no repository do we exceed the paper's count.
- The LLM adds one distinct field (Shuyun `uploadOrder.sum`); its other gains are more values on fields already found.

**What it does not support**

- No claim of precision or recall, and no claim that a matching count is the *same* ELV: Table V does not identify the ELVs.
- Table V lists only the ELVs STRIX missed. BELUGA found 47 true positives overall, so the paper's true per-repository totals may be higher than the table shows.
- 3 of our 13 distinct fields are write-IDORs (tanhongit, Shuyun, liberu). The paper's discussion frames BELUGA's class as value-tampering at checkout, so these probably fall outside it. Value-tampering fields alone: 10 of 22.
- The largest gaps are shopkit (paper 4, ours 1), thecodeholic (3 vs 1), and tomiwa and ZimCart (2 vs 1 each). On ZimCart the unfuzzed client-supplied `price` is a likely second ELV, and `flow_logic` ran (4 baseline / 7 LLM hypotheses) but confirmed nothing; neither was investigated further. A plausible reason is that each profile declares a single order flow; this was not tested.
- `detronetdip` (CVE-2025-70870 in our records) is no longer part of the evaluation set because it is not listed in Table V; its earlier results (3 baseline / 5 LLM, both `logic_param` on `qty`) are not included in any total here.
