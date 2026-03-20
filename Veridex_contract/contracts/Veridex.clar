;; ============================================================
;; Veridex - On-chain Scoring Layer for Off-chain Data Providers
;; ============================================================
;; Tracks accuracy, uptime, and reliability of oracle providers
;; so protocols can select oracles they actually trust.
;;
;; Scoring Model:
;;   composite-score = (accuracy-weight  * accuracy-score)
;;                   + (uptime-weight    * uptime-score)
;;                   + (reliability-weight * reliability-score)
;;
;; All scores are expressed as basis points (0-10000 = 0%-100%).
;; ============================================================

;; -----------------------------------------------
;; Constants
;; -----------------------------------------------

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED          (err u100))
(define-constant ERR-ALREADY-REGISTERED      (err u101))
(define-constant ERR-NOT-REGISTERED          (err u102))
(define-constant ERR-ORACLE-SUSPENDED        (err u103))
(define-constant ERR-INVALID-SCORE           (err u104))
(define-constant ERR-INVALID-WEIGHT          (err u105))
(define-constant ERR-SUBMISSION-NOT-FOUND    (err u106))
(define-constant ERR-ALREADY-VALIDATED       (err u107))
(define-constant ERR-CHALLENGE-NOT-FOUND     (err u108))
(define-constant ERR-CHALLENGE-EXPIRED       (err u109))
(define-constant ERR-CHALLENGE-ALREADY-OPEN  (err u110))
(define-constant ERR-INVALID-PARAMS          (err u111))
(define-constant ERR-COOLDOWN-ACTIVE         (err u112))
(define-constant ERR-NOT-VALIDATOR           (err u113))
(define-constant ERR-SELF-VALIDATE           (err u114))
(define-constant ERR-WINDOW-CLOSED           (err u115))

;; Score bounds (basis points)
(define-constant MAX-SCORE u10000)
(define-constant MIN-SCORE u0)

;; Weight denominator - all three weights must sum to this
(define-constant WEIGHT-DENOM u10000)

;; Uptime ping window - oracle must ping at least once per this many blocks
(define-constant UPTIME-WINDOW u144) ;; ~24 hours at 10 min/block

;; Challenge window - number of blocks a challenge remains open
(define-constant CHALLENGE-WINDOW u288) ;; ~48 hours

;; Penalty applied to accuracy score on a successful challenge (basis points)
(define-constant CHALLENGE-PENALTY u500)

;; Minimum stake (in uSTX) required to register as an oracle
(define-constant MIN-STAKE u1000000) ;; 1 STX

;; Minimum stake to open a challenge
(define-constant CHALLENGE-STAKE u500000) ;; 0.5 STX

;; Decay factor applied to scores when oracle is inactive (basis points per window)
(define-constant INACTIVITY-DECAY u200)

;; Number of recent submissions tracked for rolling index
(define-constant ROLLING-WINDOW u100)

;; -----------------------------------------------
;; Data Variables
;; -----------------------------------------------

;; Total number of registered oracles
(define-data-var total-oracles uint u0)

;; Total number of data submissions across all oracles
(define-data-var total-submissions uint u0)

;; Total number of challenges filed
(define-data-var total-challenges uint u0)

;; Scoring weights (must sum to WEIGHT-DENOM)
(define-data-var accuracy-weight    uint u4000) ;; 40%
(define-data-var uptime-weight      uint u3000) ;; 30%
(define-data-var reliability-weight uint u3000) ;; 30%

;; Number of currently authorized validators
(define-data-var validator-count uint u0)

;; -----------------------------------------------
;; Data Maps
;; -----------------------------------------------

;; Core oracle registry
(define-map oracles
  { oracle: principal }
  {
    name:                (string-ascii 64),
    endpoint-hash:       (buff 32),      ;; hash of off-chain endpoint URL
    registered-at:       uint,           ;; block height of registration
    stake:               uint,           ;; locked uSTX stake
    active:              bool,
    suspended:           bool,
    last-ping:           uint,           ;; block height of last uptime ping
    ping-count:          uint,           ;; total uptime pings received
    missed-windows:      uint,           ;; accumulated missed uptime windows
    accuracy-score:      uint,           ;; 0-10000 bps
    uptime-score:        uint,           ;; 0-10000 bps
    reliability-score:   uint,           ;; 0-10000 bps
    composite-score:     uint,           ;; 0-10000 bps (weighted aggregate)
    total-submissions:   uint,
    correct-submissions: uint,
    total-validations:   uint,
    owner:               principal
  }
)

;; Oracle metadata (extended info, kept separate to reduce map size)
(define-map oracle-meta
  { oracle: principal }
  {
    description:  (string-ascii 256),
    data-types:   (string-ascii 128),    ;; e.g. "price,weather,sports"
    website-hash: (buff 32),
    updated-at:   uint
  }
)

;; Individual data submissions
(define-map submissions
  { submission-id: uint }
  {
    oracle:       principal,
    feed-id:      (string-ascii 32),     ;; identifier for the data feed
    value-hash:   (buff 32),             ;; hash of the submitted value
    submitted-at: uint,
    validated:    bool,
    correct:      bool,
    validator:    (optional principal),
    validated-at: (optional uint)
  }
)

;; Rolling index from oracle to recent submission IDs
(define-map oracle-submission-index
  { oracle: principal, seq: uint }
  { submission-id: uint }
)

;; Challenges against oracle accuracy
(define-map challenges
  { challenge-id: uint }
  {
    challenger:    principal,
    oracle:        principal,
    submission-id: uint,
    reason-hash:   (buff 32),            ;; hash of off-chain evidence
    filed-at:      uint,
    expires-at:    uint,
    resolved:      bool,
    upheld:        bool,                 ;; true if challenge was upheld
    resolver:      (optional principal),
    resolved-at:   (optional uint),
    stake:         uint
  }
)

;; One open challenge per oracle at a time (oracle -> active challenge-id)
(define-map active-challenge
  { oracle: principal }
  { challenge-id: uint }
)

;; Authorized validators map
(define-map validators
  { validator: principal }
  { authorized: bool, added-at: uint }
)

;; Per-feed aggregate stats
(define-map feed-stats
  { feed-id: (string-ascii 32) }
  {
    total-submissions: uint,
    total-oracles:     uint,
    last-updated:      uint
  }
)

;; Protocol allowlist - protocols that consume trusted oracle lists
(define-map protocols
  { protocol: principal }
  { registered: bool, min-score: uint, added-at: uint }
)

;; -----------------------------------------------
;; Private Helpers
;; -----------------------------------------------

(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-validator (addr principal))
  (default-to false
    (get authorized (map-get? validators { validator: addr }))
  )
)

(define-private (oracle-exists (oracle principal))
  (is-some (map-get? oracles { oracle: oracle }))
)

(define-private (oracle-active (oracle principal))
  (match (map-get? oracles { oracle: oracle })
    data (and (get active data) (not (get suspended data)))
    false
  )
)

;; Compute composite score from component scores and current weights
(define-private (compute-composite (acc uint) (up uint) (rel uint))
  (let (
    (aw     (var-get accuracy-weight))
    (uw     (var-get uptime-weight))
    (rw     (var-get reliability-weight))
    (a-part (/ (* acc aw) WEIGHT-DENOM))
    (u-part (/ (* up  uw) WEIGHT-DENOM))
    (r-part (/ (* rel rw) WEIGHT-DENOM))
  )
    (+ a-part (+ u-part r-part))
  )
)

;; Clamp a value to MAX-SCORE
(define-private (clamp-score (v uint))
  (if (> v MAX-SCORE) MAX-SCORE v)
)

;; Apply a penalty to a score, flooring at 0
(define-private (apply-penalty (score uint) (penalty uint))
  (if (>= score penalty) (- score penalty) u0)
)

;; Compute accuracy score from correct and total validated counts (in basis points)
(define-private (calc-accuracy (correct uint) (total uint))
  (if (is-eq total u0)
    MAX-SCORE
    (/ (* correct MAX-SCORE) total)
  )
)

;; Compute uptime score based on missed windows vs total windows since registration
(define-private (calc-uptime (missed uint) (registered-at uint))
  (let (
    (elapsed       (- stacks-block-height registered-at))
    (total-windows (if (> elapsed u0) (/ elapsed UPTIME-WINDOW) u1))
  )
    (if (>= missed total-windows)
      u0
      (/ (* (- total-windows missed) MAX-SCORE) total-windows)
    )
  )
)

;; -----------------------------------------------
;; Admin Functions
;; -----------------------------------------------

;; Add an authorized validator
(define-public (add-validator (validator principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-validator validator)) ERR-INVALID-PARAMS)
    (map-set validators { validator: validator }
      { authorized: true, added-at: stacks-block-height }
    )
    (var-set validator-count (+ (var-get validator-count) u1))
    (ok true)
  )
)

;; Remove an authorized validator
(define-public (remove-validator (validator principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (asserts! (is-validator validator) ERR-NOT-VALIDATOR)
    (map-set validators { validator: validator }
      { authorized: false, added-at: u0 }
    )
    (var-set validator-count (- (var-get validator-count) u1))
    (ok true)
  )
)

;; Update scoring weights - must sum to WEIGHT-DENOM
(define-public (set-weights (acc-w uint) (up-w uint) (rel-w uint))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (+ acc-w (+ up-w rel-w)) WEIGHT-DENOM) ERR-INVALID-WEIGHT)
    (var-set accuracy-weight    acc-w)
    (var-set uptime-weight      up-w)
    (var-set reliability-weight rel-w)
    (ok true)
  )
)

;; Suspend a misbehaving oracle (contract owner only)
(define-public (suspend-oracle (oracle principal) (reason-hash (buff 32)))
  (let (
    (data (unwrap! (map-get? oracles { oracle: oracle }) ERR-NOT-REGISTERED))
  )
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (map-set oracles { oracle: oracle }
      (merge data { suspended: true })
    )
    (ok true)
  )
)

;; Reinstate a suspended oracle
(define-public (reinstate-oracle (oracle principal))
  (let (
    (data (unwrap! (map-get? oracles { oracle: oracle }) ERR-NOT-REGISTERED))
  )
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (map-set oracles { oracle: oracle }
      (merge data { suspended: false })
    )
    (ok true)
  )
)

;; Register a consuming protocol with its minimum acceptable oracle score
(define-public (register-protocol (protocol principal) (min-score uint))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (asserts! (<= min-score MAX-SCORE) ERR-INVALID-SCORE)
    (map-set protocols { protocol: protocol }
      { registered: true, min-score: min-score, added-at: stacks-block-height }
    )
    (ok true)
  )
)

;; -----------------------------------------------
;; Oracle Registration
;; -----------------------------------------------

;; Register a new oracle. Caller locks a STX stake.
(define-public (register-oracle
    (name          (string-ascii 64))
    (endpoint-hash (buff 32))
    (description   (string-ascii 256))
    (data-types    (string-ascii 128))
    (website-hash  (buff 32))
    (stake-amount  uint)
  )
  (let (
    (caller tx-sender)
  )
    (asserts! (not (oracle-exists caller)) ERR-ALREADY-REGISTERED)
    (asserts! (>= stake-amount MIN-STAKE)  ERR-INVALID-PARAMS)
    ;; Lock stake in contract
    (try! (stx-transfer? stake-amount caller (as-contract tx-sender)))
    (map-set oracles { oracle: caller }
      {
        name:                name,
        endpoint-hash:       endpoint-hash,
        registered-at:       stacks-block-height,
        stake:               stake-amount,
        active:              true,
        suspended:           false,
        last-ping:           stacks-block-height,
        ping-count:          u0,
        missed-windows:      u0,
        accuracy-score:      MAX-SCORE,
        uptime-score:        MAX-SCORE,
        reliability-score:   MAX-SCORE,
        composite-score:     MAX-SCORE,
        total-submissions:   u0,
        correct-submissions: u0,
        total-validations:   u0,
        owner:               caller
      }
    )
    (map-set oracle-meta { oracle: caller }
      {
        description:  description,
        data-types:   data-types,
        website-hash: website-hash,
        updated-at:   stacks-block-height
      }
    )
    (var-set total-oracles (+ (var-get total-oracles) u1))
    (ok true)
  )
)

;; Oracle deregistration - returns stake if no open challenges
(define-public (deregister-oracle)
  (let (
    (caller tx-sender)
    (data   (unwrap! (map-get? oracles { oracle: caller }) ERR-NOT-REGISTERED))
  )
    (asserts! (is-eq (get owner data) caller)
              ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? active-challenge { oracle: caller }))
              ERR-CHALLENGE-ALREADY-OPEN)
    ;; Return stake
    (try! (as-contract (stx-transfer? (get stake data) tx-sender caller)))
    (map-set oracles { oracle: caller }
      (merge data { active: false, stake: u0 })
    )
    (var-set total-oracles (- (var-get total-oracles) u1))
    (ok true)
  )
)

;; Update oracle metadata (oracle owner only)
(define-public (update-oracle-meta
    (description  (string-ascii 256))
    (data-types   (string-ascii 128))
    (website-hash (buff 32))
  )
  (let (
    (caller tx-sender)
    (data   (unwrap! (map-get? oracles { oracle: caller }) ERR-NOT-REGISTERED))
  )
    (asserts! (is-eq (get owner data) caller) ERR-NOT-AUTHORIZED)
    (map-set oracle-meta { oracle: caller }
      {
        description:  description,
        data-types:   data-types,
        website-hash: website-hash,
        updated-at:   stacks-block-height
      }
    )
    (ok true)
  )
)

;; -----------------------------------------------
;; Uptime Tracking
;; -----------------------------------------------

;; Oracle submits a heartbeat ping to record uptime.
;; Should be called at least once per UPTIME-WINDOW blocks.
(define-public (ping-uptime)
  (let (
    (caller    tx-sender)
    (data      (unwrap! (map-get? oracles { oracle: caller }) ERR-NOT-REGISTERED))
    (last-ping (get last-ping data))
    (elapsed   (- stacks-block-height last-ping))
    ;; Count missed windows since last ping
    (missed-now  (if (> elapsed UPTIME-WINDOW)
                   (/ elapsed UPTIME-WINDOW)
                   u0))
    (new-missed  (+ (get missed-windows data) missed-now))
    (new-pings   (+ (get ping-count data) u1))
    (new-uptime  (calc-uptime new-missed (get registered-at data)))
    (new-composite (compute-composite
                    (get accuracy-score data)
                    new-uptime
                    (get reliability-score data)))
  )
    (asserts! (get active data)          ERR-NOT-REGISTERED)
    (asserts! (not (get suspended data)) ERR-ORACLE-SUSPENDED)
    (map-set oracles { oracle: caller }
      (merge data {
        last-ping:       stacks-block-height,
        ping-count:      new-pings,
        missed-windows:  new-missed,
        uptime-score:    new-uptime,
        composite-score: new-composite
      })
    )
    (ok new-uptime)
  )
)

;; -----------------------------------------------
;; Data Submission
;; -----------------------------------------------

;; Oracle records a data submission on-chain (value stored as hash for efficiency)
(define-public (submit-data
    (feed-id    (string-ascii 32))
    (value-hash (buff 32))
  )
  (let (
    (caller     tx-sender)
    (data       (unwrap! (map-get? oracles { oracle: caller }) ERR-NOT-REGISTERED))
    (sub-id     (+ (var-get total-submissions) u1))
    (oracle-seq (get total-submissions data))
  )
    (asserts! (oracle-active caller) ERR-ORACLE-SUSPENDED)
    (map-set submissions { submission-id: sub-id }
      {
        oracle:       caller,
        feed-id:      feed-id,
        value-hash:   value-hash,
        submitted-at: stacks-block-height,
        validated:    false,
        correct:      false,
        validator:    none,
        validated-at: none
      }
    )
    ;; Update rolling index for oracle
    (map-set oracle-submission-index
      { oracle: caller, seq: (mod oracle-seq ROLLING-WINDOW) }
      { submission-id: sub-id }
    )
    ;; Update oracle submission counter
    (map-set oracles { oracle: caller }
      (merge data { total-submissions: (+ oracle-seq u1) })
    )
    ;; Update feed stats
    (match (map-get? feed-stats { feed-id: feed-id })
      fs (map-set feed-stats { feed-id: feed-id }
           (merge fs {
             total-submissions: (+ (get total-submissions fs) u1),
             last-updated:      stacks-block-height
           })
         )
      (map-set feed-stats { feed-id: feed-id }
        {
          total-submissions: u1,
          total-oracles:     u1,
          last-updated:      stacks-block-height
        }
      )
    )
    (var-set total-submissions sub-id)
    (ok sub-id)
  )
)

;; -----------------------------------------------
;; Validation
;; -----------------------------------------------

;; Authorized validator marks a submission as correct or incorrect.
;; This is the primary mechanism for updating accuracy scores.
(define-public (validate-submission
    (submission-id uint)
    (correct       bool)
  )
  (let (
    (caller tx-sender)
    (sub    (unwrap! (map-get? submissions { submission-id: submission-id })
                     ERR-SUBMISSION-NOT-FOUND))
    (oracle (get oracle sub))
    (data   (unwrap! (map-get? oracles { oracle: oracle }) ERR-NOT-REGISTERED))
  )
    (asserts! (is-validator caller)       ERR-NOT-VALIDATOR)
    (asserts! (not (is-eq caller oracle)) ERR-SELF-VALIDATE)
    (asserts! (not (get validated sub))   ERR-ALREADY-VALIDATED)
    ;; Mark submission validated
    (map-set submissions { submission-id: submission-id }
      (merge sub {
        validated:    true,
        correct:      correct,
        validator:    (some caller),
        validated-at: (some stacks-block-height)
      })
    )
    ;; Recompute oracle scores
    (let (
      (new-correct (if correct
                     (+ (get correct-submissions data) u1)
                     (get correct-submissions data)))
      (new-total-v (+ (get total-validations data) u1))
      (new-accuracy (calc-accuracy new-correct new-total-v))
      ;; Reliability: fraction of total submissions that have been validated
      (new-reliability
        (if (is-eq (get total-submissions data) u0)
          MAX-SCORE
          (/ (* new-total-v MAX-SCORE) (get total-submissions data))
        )
      )
      (new-composite (compute-composite
                      new-accuracy
                      (get uptime-score data)
                      (clamp-score new-reliability)))
    )
      (map-set oracles { oracle: oracle }
        (merge data {
          correct-submissions: new-correct,
          total-validations:   new-total-v,
          accuracy-score:      new-accuracy,
          reliability-score:   (clamp-score new-reliability),
          composite-score:     new-composite
        })
      )
      (ok true)
    )
  )
)

;; Bulk validate up to 5 submissions in one transaction
(define-public (bulk-validate
    (s1 (optional { id: uint, correct: bool }))
    (s2 (optional { id: uint, correct: bool }))
    (s3 (optional { id: uint, correct: bool }))
    (s4 (optional { id: uint, correct: bool }))
    (s5 (optional { id: uint, correct: bool }))
  )
  (begin
    (asserts! (is-validator tx-sender) ERR-NOT-VALIDATOR)
    (match s1 v1 (try! (validate-submission (get id v1) (get correct v1))) true)
    (match s2 v2 (try! (validate-submission (get id v2) (get correct v2))) true)
    (match s3 v3 (try! (validate-submission (get id v3) (get correct v3))) true)
    (match s4 v4 (try! (validate-submission (get id v4) (get correct v4))) true)
    (match s5 v5 (try! (validate-submission (get id v5) (get correct v5))) true)
    (ok true)
  )
)

;; -----------------------------------------------
;; Challenges
;; -----------------------------------------------

;; File a challenge against an oracle for a specific submission.
;; Challenger locks a stake; if upheld, oracle accuracy is penalized.
(define-public (file-challenge
    (oracle        principal)
    (submission-id uint)
    (reason-hash   (buff 32))
  )
  (let (
    (caller      tx-sender)
    (chall-id    (+ (var-get total-challenges) u1))
    (oracle-data (unwrap! (map-get? oracles { oracle: oracle }) ERR-NOT-REGISTERED))
    (sub         (unwrap! (map-get? submissions { submission-id: submission-id })
                           ERR-SUBMISSION-NOT-FOUND))
  )
    (asserts! (is-none (map-get? active-challenge { oracle: oracle }))
              ERR-CHALLENGE-ALREADY-OPEN)
    (asserts! (is-eq (get oracle sub) oracle) ERR-INVALID-PARAMS)
    ;; Lock challenger stake
    (try! (stx-transfer? CHALLENGE-STAKE caller (as-contract tx-sender)))
    (map-set challenges { challenge-id: chall-id }
      {
        challenger:    caller,
        oracle:        oracle,
        submission-id: submission-id,
        reason-hash:   reason-hash,
        filed-at:      stacks-block-height,
        expires-at:    (+ stacks-block-height CHALLENGE-WINDOW),
        resolved:      false,
        upheld:        false,
        resolver:      none,
        resolved-at:   none,
        stake:         CHALLENGE-STAKE
      }
    )
    (map-set active-challenge { oracle: oracle } { challenge-id: chall-id })
    (var-set total-challenges chall-id)
    (ok chall-id)
  )
)

;; Resolve a challenge. Only authorized validators or contract owner may resolve.
;;
;; upheld = true  -> challenge valid; oracle accuracy penalized;
;;                   challenger gets stake back + 10% of oracle stake as reward.
;; upheld = false -> challenge dismissed; challenger forfeits stake to oracle.
(define-public (resolve-challenge
    (challenge-id uint)
    (upheld       bool)
  )
  (let (
    (caller tx-sender)
    (chall  (unwrap! (map-get? challenges { challenge-id: challenge-id })
                     ERR-CHALLENGE-NOT-FOUND))
    (oracle (get oracle chall))
    (data   (unwrap! (map-get? oracles { oracle: oracle }) ERR-NOT-REGISTERED))
  )
    (asserts! (or (is-validator caller) (is-contract-owner)) ERR-NOT-AUTHORIZED)
    (asserts! (not (get resolved chall))                     ERR-ALREADY-VALIDATED)
    (asserts! (<= stacks-block-height (get expires-at chall)) ERR-CHALLENGE-EXPIRED)
    (if upheld
      ;; Challenge upheld: penalize oracle, reward challenger
      (let (
        (new-accuracy  (apply-penalty (get accuracy-score data) CHALLENGE-PENALTY))
        (new-composite (compute-composite
                        new-accuracy
                        (get uptime-score data)
                        (get reliability-score data)))
        ;; Challenger gets stake back + 10% of oracle stake as reward
        (reward (/ (get stake data) u10))
      )
        (map-set oracles { oracle: oracle }
          (merge data {
            accuracy-score:  new-accuracy,
            composite-score: new-composite,
            stake:           (if (>= (get stake data) reward)
                               (- (get stake data) reward)
                               u0)
          })
        )
        (try! (as-contract (stx-transfer?
                (+ (get stake chall) reward)
                tx-sender
                (get challenger chall))))
        true
      )
      ;; Challenge dismissed: forfeit challenger stake to oracle
      (begin
        (try! (as-contract (stx-transfer?
                (get stake chall)
                tx-sender
                oracle)))
        true
      )
    )
    ;; Mark challenge resolved
    (map-set challenges { challenge-id: challenge-id }
      (merge chall {
        resolved:    true,
        upheld:      upheld,
        resolver:    (some caller),
        resolved-at: (some stacks-block-height)
      })
    )
    (map-delete active-challenge { oracle: oracle })
    (ok true)
  )
)

;; Expire a challenge that was never resolved within the window.
;; Returns challenger stake with no penalty to oracle.
(define-public (expire-challenge (challenge-id uint))
  (let (
    (chall  (unwrap! (map-get? challenges { challenge-id: challenge-id })
                     ERR-CHALLENGE-NOT-FOUND))
    (oracle (get oracle chall))
  )
    (asserts! (not (get resolved chall))                     ERR-ALREADY-VALIDATED)
    (asserts! (> stacks-block-height (get expires-at chall)) ERR-WINDOW-CLOSED)
    ;; Return challenger stake
    (try! (as-contract (stx-transfer?
            (get stake chall)
            tx-sender
            (get challenger chall))))
    (map-set challenges { challenge-id: challenge-id }
      (merge chall {
        resolved:    true,
        upheld:      false,
        resolved-at: (some stacks-block-height)
      })
    )
    (map-delete active-challenge { oracle: oracle })
    (ok true)
  )
)

;; -----------------------------------------------
;; Score Refresh (permissionless)
;; -----------------------------------------------

;; Recalculate and persist composite score for any oracle.
;; Callable by anyone - useful to update after weight changes or
;; to account for uptime decay when an oracle has not pinged recently.
(define-public (refresh-score (oracle principal))
  (let (
    (data        (unwrap! (map-get? oracles { oracle: oracle }) ERR-NOT-REGISTERED))
    (elapsed     (- stacks-block-height (get last-ping data)))
    (new-missed  (+ (get missed-windows data)
                    (if (> elapsed UPTIME-WINDOW) (/ elapsed UPTIME-WINDOW) u0)))
    (new-uptime  (calc-uptime new-missed (get registered-at data)))
    (new-composite (compute-composite
                    (get accuracy-score data)
                    new-uptime
                    (get reliability-score data)))
  )
    (map-set oracles { oracle: oracle }
      (merge data {
        missed-windows:  new-missed,
        uptime-score:    new-uptime,
        composite-score: new-composite
      })
    )
    (ok new-composite)
  )
)

;; -----------------------------------------------
;; Read-Only Queries
;; -----------------------------------------------

;; Get full oracle profile
(define-read-only (get-oracle (oracle principal))
  (map-get? oracles { oracle: oracle })
)

;; Get oracle metadata
(define-read-only (get-oracle-meta (oracle principal))
  (map-get? oracle-meta { oracle: oracle })
)

;; Get composite score for an oracle (returns 0 if not found)
(define-read-only (get-composite-score (oracle principal))
  (default-to u0
    (get composite-score (map-get? oracles { oracle: oracle }))
  )
)

;; Get individual score components for an oracle
(define-read-only (get-score-breakdown (oracle principal))
  (match (map-get? oracles { oracle: oracle })
    data (ok {
      accuracy-score:    (get accuracy-score data),
      uptime-score:      (get uptime-score data),
      reliability-score: (get reliability-score data),
      composite-score:   (get composite-score data)
    })
    ERR-NOT-REGISTERED
  )
)

;; Check if an oracle meets a minimum composite score threshold
(define-read-only (meets-threshold (oracle principal) (min-score uint))
  (>= (get-composite-score oracle) min-score)
)

;; Get a submission record
(define-read-only (get-submission (submission-id uint))
  (map-get? submissions { submission-id: submission-id })
)

;; Get a challenge record
(define-read-only (get-challenge (challenge-id uint))
  (map-get? challenges { challenge-id: challenge-id })
)

;; Get the active challenge for an oracle (if any)
(define-read-only (get-active-challenge (oracle principal))
  (map-get? active-challenge { oracle: oracle })
)

;; Get current scoring weights
(define-read-only (get-weights)
  {
    accuracy-weight:    (var-get accuracy-weight),
    uptime-weight:      (var-get uptime-weight),
    reliability-weight: (var-get reliability-weight)
  }
)

;; Get global statistics
(define-read-only (get-stats)
  {
    total-oracles:     (var-get total-oracles),
    total-submissions: (var-get total-submissions),
    total-challenges:  (var-get total-challenges),
    validator-count:   (var-get validator-count)
  }
)

;; Get feed-level aggregated stats
(define-read-only (get-feed-stats (feed-id (string-ascii 32)))
  (map-get? feed-stats { feed-id: feed-id })
)

;; Check if a principal is a registered validator
(define-read-only (is-authorized-validator (addr principal))
  (is-validator addr)
)

;; Check if a protocol is registered
(define-read-only (get-protocol (protocol principal))
  (map-get? protocols { protocol: protocol })
)

;; Get oracle submission by rolling index position (0 to ROLLING-WINDOW - 1)
(define-read-only (get-oracle-submission-at (oracle principal) (seq uint))
  (match (map-get? oracle-submission-index { oracle: oracle, seq: seq })
    idx (map-get? submissions { submission-id: (get submission-id idx) })
    none
  )
)

;; Simulate composite score given component scores and current weights
(define-read-only (simulate-composite (acc uint) (up uint) (rel uint))
  (compute-composite acc up rel)
)

;; Get uptime health summary for an oracle
(define-read-only (get-uptime-health (oracle principal))
  (match (map-get? oracles { oracle: oracle })
    data
    (let (
      (elapsed       (- stacks-block-height (get last-ping data)))
      (windows-since (if (> elapsed UPTIME-WINDOW) (/ elapsed UPTIME-WINDOW) u0))
    )
      (ok {
        last-ping:         (get last-ping data),
        ping-count:        (get ping-count data),
        missed-windows:    (get missed-windows data),
        blocks-since-ping: elapsed,
        windows-overdue:   windows-since,
        uptime-score:      (get uptime-score data)
      })
    )
    ERR-NOT-REGISTERED
  )
)
