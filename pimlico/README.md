# Pimlico sponsorship policy webhook: deny sponsorship when SafeToCall says stop

Pimlico sponsorship policies can call a webhook to approve or reject each sponsorship request. This webhook reads
which contracts the UserOperation calls, asks SafeToCall about each one, and answers `{"sponsor": false}` when the
check says stop, on a caution the gate rules hold, and by default when no answer came back.

It runs on **your** server (Node, Cloudflare Workers or Vercel). No dependencies at run time. MIT licence.

SafeToCall is a read-only check of an EVM contract or token. It is not an audit. `sponsor: true` means "no flags
found in the checks that ran"; every answer lists what it did not check (`not_checked`).

## The Pimlico hook (docs read 2026-12-13)

Page: <https://docs.pimlico.io/guides/how-to/sponsorship-policies/webhook> (source `pimlicolabs/docs`,
`docs/pages/guides/how-to/sponsorship-policies/webhook.mdx`, last changed 2026-10-18).

- Set on the dashboard's sponsorship policies page: open the policy, "Edit".
- Triggered when using `pm_sponsorUserOperation`.
- Request for sponsorship: `{"type": "user_operation.sponsorship.requested", "data": {"object": {userOperation,
  entryPoint, chainId, sponsorshipPolicyId, apiKey}}}`. Answer: `{"sponsor": true}` (a boolean).
- `user_operation.sponsorship.finalized`: same object, sent after a sponsorship is approved and finalized.
- Verification: the `@pimlico/webhook` package with "the webhook secret, which you can find in the sponsorship
  policy settings". Its source (`pimlicolabs/pimlico-utils`, `packages/webhook/src/index.ts`) decodes the
  `pim_whsec_...` secret and checks the request with the `svix` library. `src/verify.ts` does the same check with
  Web Crypto and no dependencies (svix headers, 5-minute timestamp window, `v1,` HMAC-SHA256 signatures).
- The page says nothing about timeouts or what Pimlico does when the webhook errors.

### About the `apiKey` in the payload

Every request carries an `apiKey` field. The docs do not say whose key it is; most likely it is the Pimlico API key
that called `pm_sponsorUserOperation`, which is the developer's own key.

This recipe is built for that: the webhook runs on **your** server, so the payload (and that key) never reaches
SafeToCall or anyone else. The handler never logs, stores or forwards `apiKey`; SafeToCall receives the chain id
and the contract address, nothing else (a test checks both). Do not use a webhook URL on a server you do not
control, including a hosted one from us: that would hand over your Pimlico key.

## 5-minute setup

1. **Free SafeToCall key** (100 checks a day, no account): `curl -s -X POST https://safetocall.xyz/v1/keys/free`,
   copy `api_key` (`stc_free_...`, shown once).
2. **Pimlico webhook secret**: dashboard, sponsorship policies, your policy, settings (`pim_whsec_...`).
3. **Run it** (Node 22.18+ runs the TypeScript directly):

   ```sh
   cp .env.example .env        # PIMLICO_WEBHOOK_SECRET, SAFETOCALL_API_KEY; never commit .env
   node --env-file=.env src/server.ts
   ```

   Cloudflare Workers: `main = "src/worker.ts"`, `wrangler secret put PIMLICO_WEBHOOK_SECRET`,
   `wrangler secret put SAFETOCALL_API_KEY`. Vercel: `api/sponsor.mjs` (Vercel runs `npm run build`).
4. **In the Pimlico dashboard**, set the policy's webhook URL to your public HTTPS URL
   (Vercel: `https://<project>.vercel.app/api/sponsor`).
5. **Check it**: sponsor a test UserOperation through `pm_sponsorUserOperation` with that policy and read the
   decision line the server prints.

## Settings (environment variables)

| Variable | Default | What it does |
|---|---|---|
| `PIMLICO_WEBHOOK_SECRET` | required | `pim_whsec_...` from the policy settings. Without it the server does not start. |
| `SAFETOCALL_API_KEY` | none | Free developer key or a check-pack key. Without a key: the free MCP route (small per-IP limit, shorter answer). |
| `STC_ON_CAUTION`, `STC_ON_ERROR`, `STC_ON_UNSUPPORTED_CHAIN`, `STC_ON_SELF_CALL` | `block` | `allow` relaxes that case. `STC_ON_ERROR=allow` fails open and says so in every record. |
| `STC_STRICT` | `false` | `true` denies every caution (the 0.1.0 rule). `false`: the gate rules decide each caution (see the main README). |
| `STC_GATE_ACTION` | `auto` | `auto` reads oneshot / exposure from each call's calldata; `exposure` treats every call as exposure. |
| `STC_TRUSTED_DELEGATES` | empty | EIP-7702 delegate addresses you chose; without it an EIP-7702 authorization is "no verdict". |
| `STC_TIMEOUT_MS` | `8000` | Time for all checks of one request. |
| `STC_MAX_ADDRESSES` | `8` | Most distinct addresses checked per UserOperation; more = no verdict. |
| `STC_RPC_URL_<chainId>` | none | Your RPC: a call to an address without contract code (a plain transfer to a person) passes without a check. |
| `STC_LOG` | `1` | `0` turns the decision lines off. |

## What the webhook decides

| Situation | Answer |
|---|---|
| SafeToCall says `stop` for a target, spender, operator or token | `sponsor: false`. No setting changes this. |
| `caution` | the gate rules: `true` when no trap, change risk or material gap for the call's action (oneshot / exposure), else `false` (`STC_STRICT=true`: always false; `STC_ON_CAUTION=allow`: always true) |
| `no_flags_found` for every address, complete, with `not_checked` | `true` |
| No verdict: timeout, HTTP 429 / 5xx, network error, key refused, unfinished answer, unknown verdict, callData this webhook cannot read, a delegatecall, too many addresses | `false` (`STC_ON_ERROR=allow`: true, fail open) |
| Chain outside 1, 8453, 42161, 10, 137, 56 / account self-call / EIP-7702 authorization | `false` by default (see settings) |
| `user_operation.sponsorship.finalized` | HTTP 200 `{}`, no check |
| Other `type` | HTTP 400 `{"error": "Unknown webhook type"}` (as in Pimlico's example) |
| Missing, wrong or old signature | HTTP 401, no check |

Same rules and account formats as the Alchemy recipe (`../alchemy/README.md`): `psch/0.1` core and the
`safetocall-send/0.1` record.

## What is checked / not checked

Checked: each call's target inside the UserOperation (SimpleAccount, LightAccount, Coinbase Smart Wallet, Modular
Account, Kernel v2 / v3, ERC-7579 accounts such as Nexus, the Safe{Wallet} 4337 module, Biconomy v2); the spender /
operator / token inside approvals and Permit2; every distinct target and spender inside a batch the rules read (0.5;
see the main README).

Not checked: logic bugs and the rest of each answer's `not_checked` (this is not an audit); the recipient of a
transfer; contracts a target calls on its own, and batch formats the rules do not read (counted as exposure); the
factory on deployment; EIP-7702 delegates; account self-calls; phishing
sites and stolen keys; anything when no verdict came back (then the default denies).

## Limits

- Free key: 100 checks a day (cached answer 1, fresh 2.5), 10 calls a minute; past that the webhook denies (default).
  Each distinct address inside a batch is one more check, at most 8 per UserOperation (more denies).
- A contract nobody asked about recently can take up to ~25 s; within `STC_TIMEOUT_MS` the webhook denies and the
  check keeps running, so a retry a few seconds later usually meets the finished answer.
- Not verified here: a request signed by Pimlico itself. The signature code is tested against the svix example from
  svix's documentation and against a secret encoded the way `@pimlico/webhook` decodes it, not against a real
  Pimlico secret. Also not verified: Pimlico's timeout and error handling, and the Cloudflare / Vercel deployments.

## Tests

`node --test "test/*.test.ts"` (Node 22.18+, no network, no keys). SafeToCall answers are mocked.

MIT licence. Not affiliated with or endorsed by Pimlico.
