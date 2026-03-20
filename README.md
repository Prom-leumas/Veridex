# Veridex

On-chain scoring layer for off-chain data providers. Veridex tracks the accuracy, uptime, and reliability of oracle principals on the Stacks blockchain so that consuming protocols can programmatically select oracles they actually trust.

---

## Table of Contents

- [Overview](#overview)
- [Scoring Model](#scoring-model)
- [Features](#features)
- [Contract Architecture](#contract-architecture)
  - [Constants](#constants)
  - [Data Variables](#data-variables)
  - [Data Maps](#data-maps)
- [Contract Functions](#contract-functions)
  - [Admin Functions](#admin-functions)
  - [Oracle Registration](#oracle-registration)
  - [Uptime Tracking](#uptime-tracking)
  - [Data Submission](#data-submission)
  - [Validation](#validation)
  - [Challenges](#challenges)
  - [Score Refresh](#score-refresh)
  - [Read-Only Queries](#read-only-queries)
- [Error Reference](#error-reference)
- [Installation](#installation)
- [Testing](#testing)
- [Deployment](#deployment)
- [Security Considerations](#security-considerations)
- [License](#license)

---

## Overview

Veridex is a permissionless, on-chain reputation registry for oracle providers. Any oracle operator can register by locking an STX stake, after which the contract continuously tracks three performance dimensions: accuracy of submitted data, uptime through heartbeat pings, and reliability measured by the validation coverage of submitted data. These three dimensions are combined into a single composite score, expressed in basis points, which any protocol can query to enforce minimum trust requirements before consuming oracle data.

---

## Scoring Model

All scores are expressed in basis points where `0` represents 0% and `10000` represents 100%.

The composite score is a weighted sum of three component scores:

```
composite-score = (accuracy-weight  * accuracy-score)
                + (uptime-weight    * uptime-score)
                + (reliability-weight * reliability-score)
```

Default weights at deployment:

| Component   | Default Weight | Basis Points |
|-------------|---------------|--------------|
| Accuracy    | 40%           | 4000         |
| Uptime      | 30%           | 3000         |
| Reliability | 30%           | 3000         |

Weights are configurable by the contract owner and must always sum to `10000`.

**Accuracy score** is calculated as the fraction of validated submissions that were marked correct:

```
accuracy-score = (correct-submissions / total-validations) * 10000
```

Oracles with no validated submissions start at a perfect score of `10000`.

**Uptime score** is calculated from missed uptime windows relative to total windows elapsed since registration:

```
uptime-score = ((total-windows - missed-windows) / total-windows) * 10000
```

An uptime window is approximately 24 hours (`144` blocks at 10 minutes per block). Oracles are expected to call `ping-uptime` at least once per window.

**Reliability score** reflects how consistently an oracle's submissions are being validated:

```
reliability-score = (total-validations / total-submissions) * 10000
```

---

## Features

- **Staked registration** — Oracle operators lock a minimum of 1 STX to register, creating an economic commitment to honest operation.
- **Heartbeat-based uptime tracking** — Oracles call a ping function periodically; missed windows accumulate and decay the uptime score.
- **Hash-committed data submissions** — Submitted data values are stored as 32-byte hashes for efficiency and privacy; the feed identifier is stored in plaintext for aggregation.
- **Validator-based accuracy scoring** — An authorized validator set marks individual submissions correct or incorrect, driving accuracy score updates.
- **Bulk validation** — Validators can validate up to five submissions in a single transaction to reduce overhead.
- **Challenge and dispute system** — Any principal can file a challenge against an oracle submission by locking a 0.5 STX stake. Upheld challenges apply a 500 basis-point accuracy penalty and reward the challenger from the oracle's stake. Dismissed challenges forfeit the challenger's stake to the oracle.
- **Permissionless score refresh** — Any caller can trigger a score recalculation for any oracle, accounting for uptime decay and global weight changes.
- **Protocol allowlist** — Consuming protocols can be registered with a minimum acceptable composite score, providing a single on-chain source of truth for oracle eligibility.
- **Per-feed aggregated statistics** — Submission counts and last-updated block heights are tracked per data feed identifier.
- **Rolling submission index** — Each oracle maintains a rolling window of its 100 most recent submission IDs for efficient querying.
- **Configurable scoring weights** — The contract owner can update accuracy, uptime, and reliability weights at any time.

---

## Contract Architecture

### Constants

| Constant | Value | Description |
|---|---|---|
| `MAX-SCORE` | `10000` | Maximum score in basis points |
| `MIN-SCORE` | `0` | Minimum score in basis points |
| `WEIGHT-DENOM` | `10000` | Denominator all weights must sum to |
| `UPTIME-WINDOW` | `144` | Blocks per uptime window (~24 hours) |
| `CHALLENGE-WINDOW` | `288` | Blocks a challenge remains open (~48 hours) |
| `CHALLENGE-PENALTY` | `500` | Accuracy penalty in bps on upheld challenge |
| `MIN-STAKE` | `1000000` | Minimum oracle registration stake in uSTX (1 STX) |
| `CHALLENGE-STAKE` | `500000` | Stake required to open a challenge in uSTX (0.5 STX) |
| `INACTIVITY-DECAY` | `200` | Decay applied to scores on inactivity (bps per window) |
| `ROLLING-WINDOW` | `100` | Number of recent submissions tracked per oracle |

### Data Variables

| Variable | Type | Description |
|---|---|---|
| `total-oracles` | `uint` | Count of currently registered oracles |
| `total-submissions` | `uint` | Cumulative submissions across all oracles |
| `total-challenges` | `uint` | Cumulative challenges filed |
| `accuracy-weight` | `uint` | Current accuracy scoring weight |
| `uptime-weight` | `uint` | Current uptime scoring weight |
| `reliability-weight` | `uint` | Current reliability scoring weight |
| `validator-count` | `uint` | Count of currently authorized validators |

### Data Maps

| Map | Key | Description |
|---|---|---|
| `oracles` | `{ oracle: principal }` | Core oracle profile including all scores, stake, and submission counters |
| `oracle-meta` | `{ oracle: principal }` | Extended oracle metadata: description, data types, website hash |
| `submissions` | `{ submission-id: uint }` | Individual submission records with validation status |
| `oracle-submission-index` | `{ oracle: principal, seq: uint }` | Rolling index mapping oracle to recent submission IDs |
| `challenges` | `{ challenge-id: uint }` | Full challenge records including resolution details |
| `active-challenge` | `{ oracle: principal }` | Maps an oracle to its currently open challenge ID, if any |
| `validators` | `{ validator: principal }` | Authorization status for each validator principal |
| `feed-stats` | `{ feed-id: string-ascii 32 }` | Aggregated submission statistics per data feed |
| `protocols` | `{ protocol: principal }` | Registered consuming protocols and their minimum score thresholds |

---

## Contract Functions

### Admin Functions

These functions are restricted to the `CONTRACT-OWNER`, which is the `tx-sender` at the time the contract is deployed.

---

#### `add-validator`

```clarity
(define-public (add-validator (validator principal))
```

Authorizes a principal to validate data submissions and resolve challenges. The validator must not already be authorized.

| Parameter | Type | Description |
|---|---|---|
| `validator` | `principal` | The principal to authorize as a validator |

**Returns:** `(ok true)` on success.

---

#### `remove-validator`

```clarity
(define-public (remove-validator (validator principal))
```

Revokes a principal's validator authorization.

| Parameter | Type | Description |
|---|---|---|
| `validator` | `principal` | The principal to deauthorize |

**Returns:** `(ok true)` on success.

---

#### `set-weights`

```clarity
(define-public (set-weights (acc-w uint) (up-w uint) (rel-w uint))
```

Updates the scoring weights for accuracy, uptime, and reliability. The three values must sum to exactly `10000`. Note that existing oracle composite scores are not automatically recalculated; call `refresh-score` on each oracle after updating weights.

| Parameter | Type | Description |
|---|---|---|
| `acc-w` | `uint` | New accuracy weight in basis points |
| `up-w` | `uint` | New uptime weight in basis points |
| `rel-w` | `uint` | New reliability weight in basis points |

**Returns:** `(ok true)` on success.

---

#### `suspend-oracle`

```clarity
(define-public (suspend-oracle (oracle principal) (reason-hash (buff 32)))
```

Suspends a misbehaving oracle, preventing it from submitting data or pinging uptime. A hash of the off-chain suspension reason is accepted for auditability.

| Parameter | Type | Description |
|---|---|---|
| `oracle` | `principal` | The oracle principal to suspend |
| `reason-hash` | `(buff 32)` | SHA-256 hash of the off-chain suspension reason |

**Returns:** `(ok true)` on success.

---

#### `reinstate-oracle`

```clarity
(define-public (reinstate-oracle (oracle principal))
```

Lifts a suspension and restores an oracle to active status.

| Parameter | Type | Description |
|---|---|---|
| `oracle` | `principal` | The oracle principal to reinstate |

**Returns:** `(ok true)` on success.

---

#### `register-protocol`

```clarity
(define-public (register-protocol (protocol principal) (min-score uint))
```

Adds a consuming protocol to the allowlist with a minimum acceptable composite score threshold.

| Parameter | Type | Description |
|---|---|---|
| `protocol` | `principal` | The protocol principal to register |
| `min-score` | `uint` | Minimum composite score (0–10000) the protocol requires |

**Returns:** `(ok true)` on success.

---

### Oracle Registration

---

#### `register-oracle`

```clarity
(define-public (register-oracle
    (name          (string-ascii 64))
    (endpoint-hash (buff 32))
    (description   (string-ascii 256))
    (data-types    (string-ascii 128))
    (website-hash  (buff 32))
    (stake-amount  uint)
  )
```

Registers the calling principal as an oracle. A minimum stake of `1,000,000` uSTX (1 STX) is locked in the contract. The oracle starts with a perfect score of `10000` across all three components. The endpoint URL and website URL are stored as hashes to avoid storing raw URLs on-chain.

| Parameter | Type | Description |
|---|---|---|
| `name` | `(string-ascii 64)` | Display name for the oracle |
| `endpoint-hash` | `(buff 32)` | SHA-256 hash of the oracle's off-chain API endpoint URL |
| `description` | `(string-ascii 256)` | Human-readable description of the oracle and its data |
| `data-types` | `(string-ascii 128)` | Comma-separated list of data feed types (e.g., `"price,weather,sports"`) |
| `website-hash` | `(buff 32)` | SHA-256 hash of the oracle's website URL |
| `stake-amount` | `uint` | Amount of uSTX to lock as stake; must be >= `1000000` |

**Returns:** `(ok true)` on success.

---

#### `deregister-oracle`

```clarity
(define-public (deregister-oracle)
```

Allows an oracle owner to deregister and reclaim their locked stake. Deregistration is blocked if the oracle has an open challenge. The oracle's active status is set to `false` and its stake is zeroed.

**Returns:** `(ok true)` on success.

---

#### `update-oracle-meta`

```clarity
(define-public (update-oracle-meta
    (description  (string-ascii 256))
    (data-types   (string-ascii 128))
    (website-hash (buff 32))
  )
```

Updates the metadata fields for the calling oracle. Only the oracle owner may call this.

| Parameter | Type | Description |
|---|---|---|
| `description` | `(string-ascii 256)` | Updated description |
| `data-types` | `(string-ascii 128)` | Updated data type list |
| `website-hash` | `(buff 32)` | Updated SHA-256 hash of website URL |

**Returns:** `(ok true)` on success.

---

### Uptime Tracking

---

#### `ping-uptime`

```clarity
(define-public (ping-uptime)
```

Records a heartbeat from the calling oracle at the current block height. Any full `UPTIME-WINDOW` (144-block) intervals that have elapsed since the last ping are counted as missed windows and factored into the uptime score. Oracles should call this function at least once every 144 blocks to maintain a perfect uptime score.

**Returns:** `(ok new-uptime-score)` — the recalculated uptime score in basis points.

---

### Data Submission

---

#### `submit-data`

```clarity
(define-public (submit-data
    (feed-id    (string-ascii 32))
    (value-hash (buff 32))
  )
```

Records a data submission on behalf of the calling oracle. The actual value is not stored on-chain; instead, a SHA-256 hash of the value is committed. The oracle must be active and not suspended. The submission is assigned an auto-incrementing ID and is indexed in the oracle's rolling submission window. Feed-level statistics are updated atomically.

| Parameter | Type | Description |
|---|---|---|
| `feed-id` | `(string-ascii 32)` | Identifier for the data feed (e.g., `"BTC-USD"`) |
| `value-hash` | `(buff 32)` | SHA-256 hash of the submitted data value |

**Returns:** `(ok submission-id)` — the assigned submission ID.

---

### Validation

---

#### `validate-submission`

```clarity
(define-public (validate-submission
    (submission-id uint)
    (correct       bool)
  )
```

Marks a submission as correct or incorrect. Only authorized validators may call this function. A validator may not validate their own submissions. Each submission may only be validated once. The oracle's accuracy score, reliability score, and composite score are recalculated immediately upon validation.

| Parameter | Type | Description |
|---|---|---|
| `submission-id` | `uint` | The ID of the submission to validate |
| `correct` | `bool` | Whether the submitted value was accurate |

**Returns:** `(ok true)` on success.

---

#### `bulk-validate`

```clarity
(define-public (bulk-validate
    (s1 (optional { id: uint, correct: bool }))
    (s2 (optional { id: uint, correct: bool }))
    (s3 (optional { id: uint, correct: bool }))
    (s4 (optional { id: uint, correct: bool }))
    (s5 (optional { id: uint, correct: bool }))
  )
```

Validates up to five submissions in a single transaction. Each parameter is optional; pass `none` for unused slots. The caller must be an authorized validator. Processing halts and the entire transaction is rolled back if any individual validation fails.

| Parameter | Type | Description |
|---|---|---|
| `s1`–`s5` | `(optional { id: uint, correct: bool })` | Submission ID and correctness verdict; pass `none` to skip |

**Returns:** `(ok true)` on success.

---

### Challenges

---

#### `file-challenge`

```clarity
(define-public (file-challenge
    (oracle        principal)
    (submission-id uint)
    (reason-hash   (buff 32))
  )
```

Opens a dispute against an oracle for a specific submission. The caller locks `500,000` uSTX (0.5 STX) as challenge stake. Only one challenge may be open against a given oracle at a time. The challenge remains open for `288` blocks (~48 hours).

| Parameter | Type | Description |
|---|---|---|
| `oracle` | `principal` | The oracle being challenged |
| `submission-id` | `uint` | The ID of the submission being disputed |
| `reason-hash` | `(buff 32)` | SHA-256 hash of off-chain evidence |

**Returns:** `(ok challenge-id)` — the assigned challenge ID.

---

#### `resolve-challenge`

```clarity
(define-public (resolve-challenge
    (challenge-id uint)
    (upheld       bool)
  )
```

Resolves an open challenge before its expiry window closes. Only authorized validators or the contract owner may call this function.

- **If upheld (`true`):** The oracle's accuracy score is reduced by `500` basis points. The challenger receives their stake back plus 10% of the oracle's locked stake as a reward. The oracle's recorded stake is reduced by the reward amount.
- **If dismissed (`false`):** The challenger forfeits their `500,000` uSTX stake, which is transferred to the oracle.

| Parameter | Type | Description |
|---|---|---|
| `challenge-id` | `uint` | The ID of the challenge to resolve |
| `upheld` | `bool` | Whether the challenge is upheld |

**Returns:** `(ok true)` on success.

---

#### `expire-challenge`

```clarity
(define-public (expire-challenge (challenge-id uint))
```

Closes a challenge that was never resolved within its `288`-block window. The challenger's stake is returned in full with no penalty to the oracle. This function is permissionless and callable by anyone after the window closes.

| Parameter | Type | Description |
|---|---|---|
| `challenge-id` | `uint` | The ID of the expired challenge |

**Returns:** `(ok true)` on success.

---

### Score Refresh

---

#### `refresh-score`

```clarity
(define-public (refresh-score (oracle principal))
```

Recalculates and persists the composite score for any oracle. This function is permissionless. It is useful for updating an oracle's score after global weight changes via `set-weights`, or to reflect uptime decay when the oracle has not pinged recently.

| Parameter | Type | Description |
|---|---|---|
| `oracle` | `principal` | The oracle whose score should be refreshed |

**Returns:** `(ok new-composite-score)` — the recalculated composite score in basis points.

---

### Read-Only Queries

---

#### `get-oracle`

```clarity
(define-read-only (get-oracle (oracle principal))
```

Returns the full oracle profile including all scores, stake, submission counters, and status flags. Returns `none` if the oracle is not registered.

---

#### `get-oracle-meta`

```clarity
(define-read-only (get-oracle-meta (oracle principal))
```

Returns the oracle's extended metadata: description, data types, website hash, and last updated block. Returns `none` if not registered.

---

#### `get-composite-score`

```clarity
(define-read-only (get-composite-score (oracle principal))
```

Returns the oracle's current composite score as a `uint`. Returns `0` if the oracle is not found.

---

#### `get-score-breakdown`

```clarity
(define-read-only (get-score-breakdown (oracle principal))
```

Returns a tuple containing all four score fields: `accuracy-score`, `uptime-score`, `reliability-score`, and `composite-score`. Returns `ERR-NOT-REGISTERED` if the oracle does not exist.

---

#### `meets-threshold`

```clarity
(define-read-only (meets-threshold (oracle principal) (min-score uint))
```

Returns `true` if the oracle's composite score is greater than or equal to `min-score`. Returns `false` if the oracle is not found or falls below the threshold. Intended for use by consuming protocols.

---

#### `get-submission`

```clarity
(define-read-only (get-submission (submission-id uint))
```

Returns the full submission record including validation status and validator principal.

---

#### `get-challenge`

```clarity
(define-read-only (get-challenge (challenge-id uint))
```

Returns the full challenge record including resolution details.

---

#### `get-active-challenge`

```clarity
(define-read-only (get-active-challenge (oracle principal))
```

Returns the active challenge ID for the given oracle, or `none` if no challenge is currently open.

---

#### `get-weights`

```clarity
(define-read-only (get-weights)
```

Returns a tuple with the current `accuracy-weight`, `uptime-weight`, and `reliability-weight`.

---

#### `get-stats`

```clarity
(define-read-only (get-stats)
```

Returns a global statistics tuple containing `total-oracles`, `total-submissions`, `total-challenges`, and `validator-count`.

---

#### `get-feed-stats`

```clarity
(define-read-only (get-feed-stats (feed-id (string-ascii 32)))
```

Returns aggregated statistics for a specific feed ID: total submissions, total contributing oracles, and last updated block height.

---

#### `is-authorized-validator`

```clarity
(define-read-only (is-authorized-validator (addr principal))
```

Returns `true` if the given principal is currently an authorized validator.

---

#### `get-protocol`

```clarity
(define-read-only (get-protocol (protocol principal))
```

Returns the registration record for a consuming protocol, including its minimum score threshold and registration block.

---

#### `get-oracle-submission-at`

```clarity
(define-read-only (get-oracle-submission-at (oracle principal) (seq uint))
```

Returns the full submission record at position `seq` in the oracle's rolling submission index. Valid values for `seq` are `0` through `99`. Returns `none` if no submission exists at that position.

---

#### `simulate-composite`

```clarity
(define-read-only (simulate-composite (acc uint) (up uint) (rel uint))
```

Calculates and returns the composite score that would result from the given component scores using the current global weights, without modifying any state. Useful for tooling and dashboards.

---

#### `get-uptime-health`

```clarity
(define-read-only (get-uptime-health (oracle principal))
```

Returns a detailed uptime summary tuple for the given oracle:

| Field | Type | Description |
|---|---|---|
| `last-ping` | `uint` | Block height of the most recent ping |
| `ping-count` | `uint` | Total pings received |
| `missed-windows` | `uint` | Accumulated missed uptime windows |
| `blocks-since-ping` | `uint` | Blocks elapsed since last ping |
| `windows-overdue` | `uint` | Full windows elapsed since last ping |
| `uptime-score` | `uint` | Current uptime score in basis points |

Returns `ERR-NOT-REGISTERED` if the oracle does not exist.

---

## Error Reference

| Constant | Code | Trigger Condition |
|---|---|---|
| `ERR-NOT-AUTHORIZED` | `u100` | Caller is not the contract owner or does not own the resource |
| `ERR-ALREADY-REGISTERED` | `u101` | Oracle is already registered |
| `ERR-NOT-REGISTERED` | `u102` | Oracle does not exist in the registry |
| `ERR-ORACLE-SUSPENDED` | `u103` | Oracle is suspended and cannot perform the requested action |
| `ERR-INVALID-SCORE` | `u104` | Score value exceeds `MAX-SCORE` |
| `ERR-INVALID-WEIGHT` | `u105` | Provided weights do not sum to `WEIGHT-DENOM` |
| `ERR-SUBMISSION-NOT-FOUND` | `u106` | Submission ID does not exist |
| `ERR-ALREADY-VALIDATED` | `u107` | Submission has already been validated |
| `ERR-CHALLENGE-NOT-FOUND` | `u108` | Challenge ID does not exist |
| `ERR-CHALLENGE-EXPIRED` | `u109` | Challenge window has closed |
| `ERR-CHALLENGE-ALREADY-OPEN` | `u110` | Oracle already has an open challenge or oracle has an open challenge on deregister |
| `ERR-INVALID-PARAMS` | `u111` | General parameter validation failure |
| `ERR-COOLDOWN-ACTIVE` | `u112` | Reserved for cooldown enforcement |
| `ERR-NOT-VALIDATOR` | `u113` | Caller is not an authorized validator |
| `ERR-SELF-VALIDATE` | `u114` | Validator attempted to validate their own submission |
| `ERR-WINDOW-CLOSED` | `u115` | Challenge window is still open; cannot expire yet |

---

## Installation

### Prerequisites

- [Clarinet](https://docs.hiro.so/clarinet/getting-started) v2.0 or later
- [Node.js](https://nodejs.org/) v18 or later (for Clarinet JS SDK tests)
- [Git](https://git-scm.com/)

### Install Clarinet

```sh
# macOS via Homebrew
brew install clarinet

# Or via the installer script
curl -L https://github.com/hirosystems/clarinet/releases/latest/download/clarinet-linux-x64.tar.gz | tar xz
sudo mv clarinet /usr/local/bin
```

Verify installation:

```sh
clarinet --version
```

### Clone and Set Up the Project

```sh
git clone https://github.com/your-org/veridex.git
cd veridex
```

The expected Clarinet project layout is:

```
veridex/
  Clarinet.toml
  contracts/
    veridex.clar
  tests/
    veridex.test.ts
  settings/
    Devnet.toml
    Testnet.toml
    Mainnet.toml
```

Ensure `Clarinet.toml` declares the contract:

```toml
[project]
name = "veridex"

[[project.requirements]]

[contracts.veridex]
path = "contracts/veridex.clar"
clarity_version = 3
epoch = "3.0"
```

---

## Testing

### Run the Console

```sh
clarinet console
```

From within the console you can interact with the contract directly:

```clarity
;; Register an oracle
(contract-call? .veridex register-oracle
  "My Oracle"
  0x0000000000000000000000000000000000000000000000000000000000000001
  "Reliable price feed oracle"
  "price,forex"
  0x0000000000000000000000000000000000000000000000000000000000000002
  u1000000
)

;; Query composite score
(contract-call? .veridex get-composite-score tx-sender)

;; Check global stats
(contract-call? .veridex get-stats)
```

### Run Automated Tests

```sh
clarinet test
```

To run a specific test file:

```sh
clarinet test tests/veridex.test.ts
```

To run tests with coverage:

```sh
clarinet test --coverage
```

### Check Contract Syntax

```sh
clarinet check
```

---

## Deployment

### Devnet (Local)

Start a local Stacks devnet:

```sh
clarinet devnet start
```

This launches a local Stacks node with the contract pre-deployed according to `settings/Devnet.toml`. The deploying account from the devnet configuration becomes `CONTRACT-OWNER`.

### Testnet

Configure your deployer account in `settings/Testnet.toml`:

```toml
[network]
name = "testnet"

[accounts.deployer]
mnemonic = "your testnet wallet mnemonic here"
```

Deploy using the Stacks CLI:

```sh
clarinet deployments apply --testnet
```

Or generate a deployment plan and broadcast manually:

```sh
clarinet deployments generate --testnet --low-cost
clarinet deployments apply --testnet
```

### Mainnet

Ensure your deployer account in `settings/Mainnet.toml` is funded with sufficient STX to cover:
- The deployment transaction fee
- The initial contract call fees for any setup transactions

Generate and review the mainnet deployment plan before broadcasting:

```sh
clarinet deployments generate --mainnet
# Review the generated plan in deployments/
clarinet deployments apply --mainnet
```

After deployment, perform the following initial setup:

1. Add at least one authorized validator:

```clarity
(contract-call? .veridex add-validator 'SP_VALIDATOR_ADDRESS)
```

2. Optionally update scoring weights if the defaults are not suitable:

```clarity
(contract-call? .veridex set-weights u5000 u3000 u2000)
```

3. Register consuming protocols:

```clarity
(contract-call? .veridex register-protocol 'SP_PROTOCOL_ADDRESS u7500)
```

---

## Security Considerations

**Stake lock-up.** Oracle stakes are held in the contract until the oracle deregisters. If an open challenge exists, deregistration is blocked until the challenge is resolved or expired. Do not register with the minimum stake if you expect to be a high-value oracle target for challenges.

**Validator trust.** The accuracy scoring system depends entirely on the integrity of the authorized validator set. The contract owner is responsible for vetting and managing validators. Validators cannot validate their own submissions, but collusion between a validator and an oracle is not prevented on-chain.

**Hash commitments.** Data values, endpoint URLs, and website URLs are stored as SHA-256 hashes. The pre-images of these hashes are never stored on-chain. Oracle operators should maintain secure off-chain records of the original values and make them available for challenge resolution.

**Weight update timing.** Updating scoring weights via `set-weights` does not automatically recalculate existing composite scores. Consumers who rely on composite scores should trigger `refresh-score` for all relevant oracles after a weight change, or account for stale scores in their oracle selection logic.

**Challenge griefing.** The `CHALLENGE-STAKE` of 0.5 STX creates a cost barrier against trivial griefing, and dismissed challenges forward the stake to the oracle as compensation for the lockout period. However, a well-funded adversary can still serialize one challenge after another against a single oracle.

**Single active challenge limit.** Only one challenge can be open against a given oracle at a time. This is a deliberate design choice to prevent an oracle from being parallelism-attacked into indefinite limbo, but it means legitimate concurrent disputes must be queued.

**Contract owner privilege.** The `CONTRACT-OWNER` is fixed at deployment time to the deploying `tx-sender`. There is no mechanism to transfer ownership. Ensure the deploying key is stored securely, as it controls validator authorization, suspension, weight configuration, and protocol registration.

---

## License

MIT