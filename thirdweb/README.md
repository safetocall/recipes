# thirdweb sponsorship policy: a server verifier that asks SafeToCall

thirdweb lets each project set its own **server verifier** for sponsored transactions: on every sponsored user
transaction thirdweb calls your backend and sponsors only if it answers `isAllowed: true`. This verifier asks
SafeToCall about each contract the transaction calls and answers `isAllowed: false` (with a reason) when the check
says stop, on a caution the gate rules hold, and by default when no answer came back.

It runs on **your** server (Node, Cloudflare Workers or Vercel). No dependencies at run time. MIT licence.

SafeToCall is a read-only check of an EVM contract or token. It is not an audit. `isAllowed: true` means "no
flags found in the checks that ran"; every answer lists what it did not check (`not_checked`).

## The thirdweb hook (docs read 2026-12-13)

Page: <https://portal.thirdweb.com/transactions/policies> (same text at
<https://portal.thirdweb.com/wallets/sponsorship-policies>; source `thirdweb-dev/js`,
`apps/portal/src/app/transactions/policies/page.mdx`, last changed 2025-10-02).

- Set in the project dashboard under **project > account abstraction > settings**: "your backend URL and any
  additional headers you need to pass to the verifier".
- Request: `POST` with `Content-Type: application/json`, `Referer: "https://api.thirdweb.com"`, your additional
  headers, and the body

  ```text
  { "clientId": string; "chainId": number;
    "userOp": { sender: string; targets: string[]; gasLimit: string; gasPrice: string;
                data?: { targets: string[]; callDatas: string[]; values: string[] } } }
  ```

- Answer: HTTP `200` with `{ "isAllowed": boolean, "reason"?: string }`.
- The page describes no signature on the request, and no timeout or error behaviour.

Because the request is not signed, this verifier requires a shared secret in a header you add in the dashboard
(`x-safetocall-verifier-secret` by default). Requests without it get `401` and are not checked.

## 5-minute setup

1. **Free SafeToCall key** (100 checks a day, no account): `curl -s -X POST https://safetocall.xyz/v1/keys/free`,
   copy `api_key` (`stc_free_...`, shown once).
2. **A shared secret**: any long random string, for example `openssl rand -hex 32`.
3. **Run it** (Node 22.18+ runs the TypeScript directly):

   ```sh
   cp .env.example .env        # THIRDWEB_VERIFIER_SECRET, SAFETOCALL_API_KEY; never commit .env
   node --env-file=.env src/server.ts
   ```

   Cloudflare Workers: `main = "src/worker.ts"`, `wrangler secret put THIRDWEB_VERIFIER_SECRET`,
   `wrangler secret put SAFETOCALL_API_KEY`. Vercel: `api/verify-transaction.mjs` (Vercel runs `npm run build`).
4. **In the thirdweb dashboard** (project > account abstraction > settings > server verifier): the URL
   (`https://<your host>/verify-transaction`; Vercel: `https://<project>.vercel.app/api/verify-transaction`) and the
   header `x-safetocall-verifier-secret: <your secret>`.
5. **Check it** with the docs' body shape (placeholder addresses; the answer depends on the check):

   ```sh
   curl -s localhost:8787/verify-transaction -H "content-type: application/json" \
     -H "x-safetocall-verifier-secret: $THIRDWEB_VERIFIER_SECRET" \
     -d '{"clientId":"test","chainId":8453,"userOp":{"sender":"0x1111111111111111111111111111111111111111","targets":["0x2222222222222222222222222222222222222222"],"gasLimit":"150000","gasPrice":"1000000000","data":{"targets":["0x2222222222222222222222222222222222222222"],"callDatas":["0x"],"values":["0"]}}}'
   ```

## Settings (environment variables)

| Variable | Default | What it does |
|---|---|---|
| `THIRDWEB_VERIFIER_SECRET` | required (24+ characters) | The value of the shared-secret header. |
| `THIRDWEB_VERIFIER_HEADER` | `x-safetocall-verifier-secret` | Header name, if you prefer another. |
| `THIRDWEB_CLIENT_ID` | none | If set, requests for another client id are answered `isAllowed: false` without a check. |
| `SAFETOCALL_API_KEY` | none | Free developer key or a check-pack key. Without a key: the free MCP route (small per-IP limit, shorter answer). |
| `STC_ON_CAUTION`, `STC_ON_ERROR`, `STC_ON_UNSUPPORTED_CHAIN`, `STC_ON_SELF_CALL` | `block` | `allow` relaxes that case (see the table below). `STC_ON_ERROR=allow` fails open and says so in every record and reason. |
| `STC_STRICT` | `false` | `true` denies every caution (the 0.1.0 rule). `false`: the gate rules decide each caution (see the main README). |
| `STC_GATE_ACTION` | `auto` | `auto` reads oneshot / exposure from each call's calldata; `exposure` treats every call as exposure. |
| `STC_TIMEOUT_MS` | `8000` | Time for all checks of one request. |
| `STC_MAX_ADDRESSES` | `8` | Most distinct addresses checked per request; more = no verdict. |
| `STC_RPC_URL_<chainId>` | none | Your RPC: a call to an address without contract code (a plain transfer to a person) passes without a check. |
| `STC_LOG` | `1` | `0` turns the decision lines off. |

## What the verifier decides

| Situation | Answer |
|---|---|
| SafeToCall says `stop` for a target, spender, operator or token | `isAllowed: false`. No setting changes this. |
| `caution` | the gate rules: `true` when no trap, change risk or material gap for the call's action (oneshot / exposure), else `false` (`STC_STRICT=true`: always false; `STC_ON_CAUTION=allow`: always true) |
| `no_flags_found` for every address, complete, with `not_checked` | `true` |
| No verdict: timeout, HTTP 429 / 5xx, network error, key refused, unfinished answer, unknown verdict, empty `not_checked`, too many addresses | `false` (`STC_ON_ERROR=allow`: true, fail open) |
| `userOp.data` missing (no calldata, so approvals cannot be read) | targets are still checked (a stop still denies), the result is no verdict: `false` by default |
| Chain outside 1, 8453, 42161, 10, 137, 56 | `false` (`STC_ON_UNSUPPORTED_CHAIN=allow`: true) |
| A call from the account to itself | `false` (`STC_ON_SELF_CALL=allow`: true) |
| Missing or wrong shared-secret header | HTTP `401`, no check |

The `reason` is short and never calls a contract safe, for example
`SafeToCall gate: stop (stop): safetocall on spender 0x...: stop: ...`.
Same rules as the other recipes: `psch/0.1` core (byte-for-byte copy in `src/safetocall/psch/`) and the
`safetocall-send/0.1` record.

## What is checked / not checked

Checked: each call's target; the spender / operator / token inside `approve`, `increaseAllowance`, `permit` (ERC-2612,
DAI), `setApprovalForAll` and Permit2; every distinct target and spender inside a batch the rules read (0.5; see
the main README). SafeToCall receives the chain id and the address, nothing else.

Not checked: logic bugs and the rest of each answer's `not_checked` (this is not an audit); the recipient of a
transfer; contracts a target calls on its own, and batch formats the rules do not read (counted as exposure);
account self-calls; phishing sites and stolen keys; anything when no
verdict came back (then the default denies).

## Limits

- Free key: 100 checks a day (cached answer 1, fresh 2.5), 10 calls a minute; past that the verifier denies (default).
  Each distinct address inside a batch is one more check, at most 8 per UserOperation (more denies).
- A contract nobody asked about recently can take up to ~25 s; within `STC_TIMEOUT_MS` the verifier denies and the
  check keeps running, so a retry a few seconds later usually meets the finished answer.
- Not verified here: a real thirdweb verifier call (tests use the documented body shape), when thirdweb leaves out
  `userOp.data`, thirdweb's timeout and how it treats a non-200 answer, and the Cloudflare / Vercel deployments.

## Tests

`node --test "test/*.test.ts"` (Node 22.18+, no network, no keys). SafeToCall answers are mocked.

MIT licence. Not affiliated with or endorsed by thirdweb.
