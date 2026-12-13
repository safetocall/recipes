# Alchemy Gas Manager: deny sponsorship when SafeToCall says stop

A small webhook for Alchemy Gas Manager **Custom Rules**. Before Gas Manager sponsors a UserOperation, it asks
your webhook. This webhook reads which contracts the UserOperation calls, asks SafeToCall about each one, and
answers `{"approved": false}` when the check says stop, on a caution the gate rules hold, or (by default) when no
answer came back. Your app then does not pay gas for that call.

It runs on **your** server (Node, Cloudflare Workers or Vercel). No dependencies at run time. MIT licence.

SafeToCall is a read-only check of an EVM contract or token. It is not an audit. An approved sponsorship means
"no flags found in the checks that ran", and every answer lists what it did not check (`not_checked`).

## The Alchemy hook (docs read 2026-12-13)

Page: <https://www.alchemy.com/docs/wallets/transactions/sponsor-gas/conditional-sponsorship-rules>

- In the policy's **Custom Rules**: `webhookUrl` (required) and `approveOnFailure` (required, default `false`).
- Gas Manager sends `POST` with `{"userOperation": {}, "policyId": "", "chainId": "", "webhookData": ""}`;
  the UserOperation's shape depends on the EntryPoint version.
- Your webhook answers HTTP `200` with `{"approved": true}` or `{"approved": false}`.
- `approveOnFailure: false` (the default) rejects the sponsorship when the webhook errors or times out.
- Requests are signed: `X-Alchemy-Signature` = hex HMAC-SHA256 of the raw body with the policy's signing key
  (`whsec_...`). Gas Manager starts signing after you fetch the key once. Answer a missing or invalid signature with
  an error status (this webhook answers `401`).

The page gives no timeout value. Keep `STC_TIMEOUT_MS` (default 8000) below whatever your setup tolerates.

## 5-minute setup

1. **Free SafeToCall key** (100 checks a day, no account):

   ```sh
   curl -s -X POST https://safetocall.xyz/v1/keys/free
   ```

   Copy `api_key` (`stc_free_...`). It is shown once. Keep it on your server.

2. **Alchemy signing key** for your Gas Manager policy (an access token with Gas Manager read and write access):

   ```sh
   curl -s https://manage.g.alchemy.com/api/gasManager/policy/YOUR_POLICY_ID/webhookSigningKey \
     -H "Authorization: Bearer $ALCHEMY_ACCESS_TOKEN"
   ```

   Copy `data.signingKey` (`whsec_...`).

3. **Run it.** Node 22.18 or newer runs the TypeScript files directly:

   ```sh
   cp .env.example .env        # fill in the two keys; never commit .env
   node --env-file=.env src/server.ts
   ```

   Cloudflare Workers: `main = "src/worker.ts"` in `wrangler.toml`, then
   `wrangler secret put ALCHEMY_WEBHOOK_SIGNING_KEY` and `wrangler secret put SAFETOCALL_API_KEY`.
   Vercel: `api/sponsor.mjs` (Vercel runs `npm run build` first; set the two keys as environment variables).

4. **Point Gas Manager at it.** In the policy's Custom Rules set `webhookUrl` to your public HTTPS URL
   (for Vercel: `https://<project>.vercel.app/api/sponsor`) and leave `approveOnFailure` at `false`.

5. **Check it.** Send a signed test request from your machine (placeholder addresses; the answer depends on the
   check):

   ```sh
   BODY='{"userOperation":{"sender":"0x1111111111111111111111111111111111111111","nonce":"0x0","callData":"0xb61d27f60000000000000000000000002222222222222222222222222222222222222222000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000000","signature":"0x"},"policyId":"test","chainId":"8453","webhookData":""}'
   SIG=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$ALCHEMY_WEBHOOK_SIGNING_KEY" -hex | sed 's/^.* //')
   curl -s localhost:8787 -H "content-type: application/json" -H "x-alchemy-signature: $SIG" -d "$BODY"
   ```

   The server prints one JSON line per decision with the full record.

## Settings (environment variables)

| Variable | Default | What it does |
|---|---|---|
| `ALCHEMY_WEBHOOK_SIGNING_KEY` | required | The policy's `whsec_...` key. Without it the server does not start. |
| `SAFETOCALL_API_KEY` | none | Free developer key (`stc_free_...`) or a check-pack key. Without a key the webhook uses the free MCP route, which has a small per-IP limit and a shorter answer. |
| `STC_ON_CAUTION` | `block` | `allow` sponsors every call whose answer is caution. |
| `STC_STRICT` | `false` | `true` denies every caution (the 0.1.0 rule). `false`: the gate rules decide each caution (see the main README). |
| `STC_GATE_ACTION` | `auto` | `auto` reads oneshot / exposure from each call's calldata; `exposure` treats every call as exposure. |
| `STC_ON_ERROR` | `block` | `allow` sponsors when no verdict came back (timeout, rate limit, unreadable callData). This fails open; every record says so. |
| `STC_ON_UNSUPPORTED_CHAIN` | `block` | Chains SafeToCall checks: 1, 8453, 42161, 10, 137, 56. |
| `STC_ON_SELF_CALL` | `block` | `allow` sponsors calls from the account to itself (owner, module or session-key changes). They are not checked. |
| `STC_TRUSTED_DELEGATES` | empty | EIP-7702 delegate addresses you chose (your account implementation). Without it an `eip7702Auth` is "no verdict". |
| `STC_TIMEOUT_MS` | `8000` | Time for all checks of one request. |
| `STC_MAX_ADDRESSES` | `8` | Most distinct addresses checked per UserOperation; more = no verdict. |
| `STC_RPC_URL_<chainId>` | none | Your RPC (for example your Alchemy URL). With it, a call to an address without contract code (a plain transfer to a person) is sponsored without a check. |
| `STC_LOG` | `1` | `0` turns the decision lines off. |

## What the webhook decides

| Situation | Answer |
|---|---|
| SafeToCall says `stop` for a target, spender, operator or token | `approved: false`. No setting changes this. |
| `caution` | the gate rules: `true` when no trap, change risk or material gap for the call's action (oneshot / exposure), else `false` (`STC_STRICT=true`: always false; `STC_ON_CAUTION=allow`: always true) |
| `no_flags_found` for every address, complete, with `not_checked` | `true` |
| No verdict: timeout, HTTP 429 / 5xx, network error, key refused, answer not finished in time, unknown verdict, empty `not_checked`, callData this webhook cannot read, a delegatecall, too many addresses, chain id not understood | `false` (`STC_ON_ERROR=allow`: true, recorded as fail open) |
| Chain outside the six | `false` (`STC_ON_UNSUPPORTED_CHAIN=allow`: true) |
| The account calls itself | `false` (`STC_ON_SELF_CALL=allow`: true) |
| EIP-7702 authorization | `false` unless the delegate is in `STC_TRUSTED_DELEGATES` |
| Account deployment (`factory` / `initCode`) | noted, not checked; the calls decide |
| Missing or invalid `X-Alchemy-Signature` | HTTP `401`, no check |

These are the rules of the SafeToCall pre-send check (spec `psch/0.1`, `src/safetocall/psch/`, copied byte for byte
from `pre-send-guard`) and of the SafeToCall send wrappers (record `safetocall-send/0.1`). A webhook has no person to
ask, so every "ask a person" case is decided by the settings above.

## What is checked

- For each call inside the UserOperation: the target contract.
- Inside `approve`, `increaseAllowance`, ERC-2612 and DAI `permit`, `setApprovalForAll`, Permit2 `approve` / `permit`:
  also the spender, operator or token.
- Inside a batch a call makes (Multicall3, `multicall`, a Safe transaction to the chain's official MultiSend, a
  Universal Router at an official deployment): every distinct target and spender of the calls inside, like the
  target (0.5; see the main README).
- Account formats read from `callData`: `execute(address,uint256,bytes)` (SimpleAccount, LightAccount, Coinbase Smart
  Wallet, Modular Account, thirdweb), `executeBatch` in its three common forms, ERC-7579 `execute(bytes32,bytes)`
  (single, batch), Kernel v2 `execute(...,uint8)`, the Safe{Wallet} 4337 module (incl. batches through the canonical
  MultiSend contracts), Biconomy v2, and the EntryPoint v0.7 `executeUserOp` prefix (Modular Account v2).
- SafeToCall receives the chain id and the contract address, nothing else.

## What is not checked

- Not an audit: logic bugs, economic attacks and anything in each answer's `not_checked` list.
- The recipient of a token transfer or of native value (people and wallets are not judged).
- Contracts the target calls on its own (a router's pools, a vault's strategies), and the calls inside a batch format
  the rules do not read (the call then counts as exposure).
- The factory and the new account on deployment; EIP-7702 delegates; account self-calls (owner, module changes).
- Off-chain things: phishing sites, stolen keys, the app's front end.
- Anything when no verdict came back: then the default is to deny.

## Records

Each decision prints one JSON line: `approve`, `reason`, and one `safetocall-send/0.1` record per call with the
verdicts, `not_checked`, and the psch audit (`psch.checks[].raw` = the answer as received; with an API key this is
the full signed answer, which `POST https://safetocall.xyz/v1/verify` can check later). The records never contain
your keys. Alchemy gets back `{"approved": ...}` and nothing else.

## Limits

- Free key: 100 checks a day (a cached answer uses 1, a fresh one 2.5), 10 calls a minute. Past that SafeToCall
  answers 429 and the webhook denies (default). A UserOperation with an approve uses 2-3 checks; each distinct address
  inside a batch adds one (at most 8, more denies), so one UserOperation uses at most 16 (`STC_MAX_ADDRESSES` of its
  own calls, default 8, plus 8 inside).
- A contract nobody asked about in the last minutes can take up to ~25 s to check. Within `STC_TIMEOUT_MS` the
  webhook denies; the check keeps running on SafeToCall's side, so asking again after a few seconds usually meets the
  finished answer.
- Not verified here: a real Gas Manager request (the tests use the docs' payload shape), the exact `chainId`
  format Gas Manager sends (decimal, `0x` and network names are accepted), Alchemy's webhook timeout, and the
  Cloudflare and Vercel deployments (tested on Node 24).

## Tests

```sh
node --test "test/*.test.ts"     # Node 22.18+, no network, no keys
```

The SafeToCall answers are mocked: stop, caution, no_flags_found, timeout, partial answer, 429, 5xx, network error,
unknown verdict. The shared gate is also run against the 28 `psch/0.1` conformance vectors in
`../_shared/test/gate.test.ts`.

## Files

- `src/handler.ts`: the webhook (signature check, payload, answer).
- `src/server.ts`, `src/worker.ts`, `api/sponsor.mjs`: Node, Cloudflare Workers and Vercel entries.
- `src/safetocall/`: the shared gate (copied from `../_shared/src` by `node ../_shared/sync.mjs`; a test fails if a
  copy drifts).

MIT licence. Not affiliated with or endorsed by Alchemy.
