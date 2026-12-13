# SafeToCall recipes: your own pre-transaction check, in hooks your platform already has

Each folder plugs SafeToCall into a hook a wallet or gas platform already offers, so the developer decides, before
paying gas or adding a signature, whether a call goes ahead. Everything runs on the developer's own server or
machine. SafeToCall receives a chain id and a contract address, nothing else.

SafeToCall is a read-only check of an EVM contract or token: `no_flags_found`, `caution` or `stop`, with a
`not_checked` list in every answer. It is not an audit. "No flags found" means no flags in the checks that ran.

| Folder | Platform hook | Language | What it answers |
|---|---|---|---|
| [`alchemy/`](alchemy/README.md) | Alchemy Gas Manager, Custom Rules webhook | TypeScript (Node, Workers, Vercel) | `{"approved": false}` = Gas Manager does not sponsor |
| [`thirdweb/`](thirdweb/README.md) | thirdweb sponsorship policy, server verifier | TypeScript (Node, Workers, Vercel) | `{"isAllowed": false, "reason": ...}` |
| [`privy/`](privy/README.md) | Privy key quorum (2-of-2): the guard holds the second key | Python | no second signature = Privy refuses the request |
| [`pimlico/`](pimlico/README.md) | Pimlico sponsorship policy webhook | TypeScript (Node, Workers, Vercel) | `{"sponsor": false}` |

## Same rules everywhere

| Answer | Default | Setting |
|---|---|---|
| `stop` | deny | none: stop always denies |
| `caution` | the gate rules: allow when the caution carries no trap, change risk or material gap for the call's action; deny otherwise | `STC_STRICT=true` = deny every caution (Privy: `strict=True`); `STC_ON_CAUTION=allow` = allow every caution (Privy: `sign_on_caution=True`) |
| no answer (timeout, rate limit, error, unfinished, unreadable call) | deny | `STC_ON_ERROR=allow` = fail open, written in every record (Privy: always refuses) |
| `no_flags_found` for every address, with `not_checked` | allow | |

**Caution and the gate rules (0.2).** A caution is no longer denied as a whole. The gate rules approve a call when its
caution answers carry no trap, no change risk (code changed recently, new contract, queued or voted change) and no
material gap in the checks; standing facts such as "a single key can upgrade" are kept in the record. The rules also
look at how long the call leaves funds reachable, read from its calldata:

- **oneshot** (swap, transfer, payment, plain call, an approval of at most what the operation needs): the rules above;
- **exposure** (an approval above the need or unlimited, setApprovalForAll, Permit2 approve, a deposit / supply / mint
  into a vault or pool, a delegation): a single-key or unidentified upgrade authority also denies.

An exact approval counts as oneshot: pass `approvalNeed` (Privy: `approval_need`) in code to say what the operation
needs. The rules read the caution texts, which come with an API key; without a key every caution is denied as before.
`STC_STRICT=true` (Privy: `strict=True`) keeps the 0.1.0 rule: every caution denies.

**Calls inside a batch (0.5).** When a call is a batch the rules read (Multicall3, `multicall`, an account `execute`,
a Safe transaction that delegatecalls the chain's official MultiSend, a Universal Router at an official deployment),
every distinct target and spender of the calls inside is asked the same check as the call's own target, in parallel
and inside the same time budget:

- a `stop` inside denies, whatever the settings;
- no answer inside (timeout, rate limit, error, unfinished, no verdict) denies, whatever `STC_ON_ERROR` says
  (fail closed);
- a `caution` inside follows the caution rule above, with the action of the calls it appears in;
- more than 8 distinct addresses inside the batches of one operation, a batch that does not read, or a call inside
  that does not decode: denied before any check is asked.

Extra checks: each distinct address inside a batch is one more check (an address already asked for the same
operation is not asked again). A Multicall3 batch of an approve and a swap adds 2 or 3; at most 8 are added per
operation. An operation at both limits (8 addresses of its own calls, 8 inside) uses 16 checks: 16 of the free key's
100 a day when the answers are cached, up to 40 when they are fresh (a fresh answer counts 2.5).

**Universal Router (0.5).** Its commands are read when the call goes to an official deployment on the call's chain
(the addresses of Uniswap's published SDK list, pinned with their source in `_shared/src/gatemode.ts`). At any other
address the call counts as exposure and the address is checked as a contract; its commands are not read.

The rules are the SafeToCall pre-send check (`psch/0.1`; its core is copied byte for byte into each TypeScript
recipe; the shared gate and the Privy guard both pass its 28 conformance vectors) and the record is the one the SafeToCall send wrappers write
(`safetocall-send/0.1`).

## Start

1. Free developer key, 100 checks a day, no account: `curl -s -X POST https://safetocall.xyz/v1/keys/free`
   (docs: <https://safetocall.xyz/docs#free-key>). It is shown once; keep it on your server as `SAFETOCALL_API_KEY`.
2. Open the folder for your platform and follow its 5-minute setup.

## Layout

- `_shared/`: the code the TypeScript recipes share (UserOperation decoding for common smart accounts, the gate,
  the HTTP provider) and its tests. `node _shared/sync.mjs` copies it into each recipe's `src/safetocall/`;
  `node _shared/sync.mjs --check` and each recipe's `vendor-sync` test report a copy that drifted.
- Tests: `node --test "test/*.test.ts"` in `_shared/` and each TypeScript folder (Node 22.18+);
  `python -m unittest discover -s tests` in `privy/`. No network and no keys needed.

MIT licence (see `LICENSE`). Not affiliated with or endorsed by Alchemy, thirdweb, Privy or Pimlico.
