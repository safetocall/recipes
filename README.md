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
| `caution` | deny | `STC_ON_CAUTION=allow` (Privy: `sign_on_caution=True`) |
| no answer (timeout, rate limit, error, unfinished, unreadable call) | deny | `STC_ON_ERROR=allow` = fail open, written in every record (Privy: always refuses) |
| `no_flags_found` for every address, with `not_checked` | allow | |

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
