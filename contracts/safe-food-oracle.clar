;; SafeFood: Blockchain Food Safety Oracle
;; Single-contract implementation with no traits or cross-contract calls
;; Records sensor attestations for food batches and computes compliance status

;; ------------------------------
;; Constants and error codes
;; ------------------------------
(define-constant ERR-NOT-INITIALIZED (err u100))
(define-constant ERR-ALREADY-INIT (err u101))
(define-constant ERR-NOT-OWNER (err u102))
(define-constant ERR-NOT-AUDITOR (err u103))
(define-constant ERR-SENSOR-NOT-FOUND (err u104))
(define-constant ERR-SENSOR-INACTIVE (err u105))
(define-constant ERR-BATCH-EXISTS (err u106))
(define-constant ERR-BATCH-NOT-FOUND (err u107))
(define-constant ERR-BATCH-CLOSED (err u108))
(define-constant ERR-INVALID-RANGE (err u109))
(define-constant ERR-OUT-OF-BOUNDS (err u110))
(define-constant ERR-UNAUTHORIZED (err u111))
(define-constant ERR-ALREADY-CERTIFIED (err u112))
(define-constant ERR-NOT-CERTIFIED (err u113))

(define-constant MAX-META-LEN u128)
(define-constant MAX-LOC-LEN u64)
(define-constant MAX-PROD-LEN u64)

;; Status codes: 0 unknown, 1 ok, 2 warning, 3 violation, 4 certified, 5 closed
(define-constant STATUS-UNKNOWN u0)
(define-constant STATUS-OK u1)
(define-constant STATUS-WARNING u2)
(define-constant STATUS-VIOLATION u3)
(define-constant STATUS-CERTIFIED u4)
(define-constant STATUS-CLOSED u5)

;; Risk scoring parameters
(define-constant MILD-TEMP-MARGIN 2)     ;; +/- 2 degrees is mild
(define-constant SEVERE-TEMP-MARGIN 5)   ;; +/- 5 degrees is severe
(define-constant MILD-HUMID-MARGIN u5)   ;; +/- 5% is mild
(define-constant SEVERE-HUMID-MARGIN u12) ;; +/- 12% is severe
(define-constant RISK-MAX 100)
(define-constant RISK-MIN -100)
(define-constant CERTIFY-MIN-GOOD u5)    ;; at least 5 good readings to certify

;; ------------------------------
;; Data variables
;; ------------------------------
(define-data-var contract-owner (optional principal) none)

;; ------------------------------
;; Data maps
;; ------------------------------
;; Sensors keyed by principal
(define-map sensors
  { who: principal }
  {
    meta: (string-utf8 128),
    location: (string-utf8 64),
    active: bool,
    registered-at: uint
  }
)

;; Batches keyed by batch-id (uint)
(define-map batches
  { id: uint }
  {
    product: (string-utf8 64),
    producer: principal,
    temp-min: int,
    temp-max: int,
    humid-min: uint,
    humid-max: uint,
    open: bool,
    created-at: uint,
    certified: bool,
    certified-by: (optional principal),
    certification-at: (optional uint),
    risk-score: int
  }
)

;; Batch metrics keyed by batch-id (uint)
(define-map batch-metrics
  { id: uint }
  {
    count: uint,
    good-count: uint,
    bad-count: uint,
    had-violation: bool,
    last-in-range: bool,
    last-temp: int,
    last-humid: uint,
    last-ts: uint,
    min-temp: int,
    max-temp: int,
    min-humid: uint,
    max-humid: uint
  }
)

;; Readings keyed by (batch-id, index)
(define-map readings
  { id: uint, idx: uint }
  {
    sensor: principal,
    temp: int,
    humid: uint,
    ts: uint,
    in-range: bool,
    temp-dev: uint,
    humid-dev: uint
  }
)

;; Auditors set keyed by principal
(define-map auditors { who: principal } { is: bool })

;; ------------------------------
;; Utilities
;; ------------------------------
(define-read-only (is-owner (who principal))
  (match (var-get contract-owner)
    owner (is-eq owner who)
    false
  )
)

(define-read-only (require-owner)
  (if (is-owner tx-sender)
      (ok true)
      ERR-NOT-OWNER))

(define-read-only (is-auditor (who principal))
  (default-to false (get is (map-get? auditors { who: who })))
)

(define-read-only (require-auditor)
  (if (or (is-owner tx-sender) (is-auditor tx-sender))
      (ok true)
      ERR-NOT-AUDITOR))

(define-read-only (sensor-exists (who principal))
  (is-some (map-get? sensors { who: who }))
)

(define-read-only (get-now)
  ;; Placeholder timestamp; real time should be provided by transaction args
  u0
)

(define-read-only (clamp-int (x int) (lo int) (hi int))
  (if (< x lo) lo (if (> x hi) hi x))
)

(define-read-only (clamp-risk (r int))
  (clamp-int r RISK-MIN RISK-MAX)
)

(define-read-only (abs-int (x int))
  (if (>= x 0) (to-uint x) (to-uint (* -1 x)))
)

(define-read-only (uabs-diff-int (a int) (b int))
  (abs-int (- a b))
)

(define-read-only (u-greater (a uint) (b uint)) (> (to-int a) (to-int b)))

;; ------------------------------
;; Initialization
;; ------------------------------
(define-public (initialize)
  (begin
    (if (is-some (var-get contract-owner))
        ERR-ALREADY-INIT
        (begin
          (var-set contract-owner (some tx-sender))
          (ok true)
        )
    )
  )
)

;; ------------------------------
;; Auditor management
;; ------------------------------
(define-public (add-auditor (who principal))
  (begin
    (asserts! (is-ok (require-owner)) ERR-NOT-OWNER)
    (map-set auditors { who: who } { is: true })
    (ok true)
  )
)

(define-public (remove-auditor (who principal))
  (begin
    (asserts! (is-ok (require-owner)) ERR-NOT-OWNER)
    (map-delete auditors { who: who })
    (ok true)
  )
)

;; ------------------------------
;; Sensor management
;; ------------------------------
(define-public (register-sensor (meta (string-utf8 128)) (location (string-utf8 64)))
  (let ((exists (sensor-exists tx-sender)))
    (if exists
        (begin
          (map-set sensors { who: tx-sender }
            {
              meta: meta,
              location: location,
              active: true,
              registered-at: (get-now)
            }
          )
          (ok true)
        )
        (begin
          (map-insert sensors { who: tx-sender }
            {
              meta: meta,
              location: location,
              active: true,
              registered-at: (get-now)
            }
          )
          (ok true)
        )
    )
  )
)

(define-public (deactivate-sensor)
  (match (map-get? sensors { who: tx-sender })
    sensor-data
      (begin
        (map-set sensors { who: tx-sender }
          {
            meta: (get meta sensor-data),
            location: (get location sensor-data),
            active: false,
            registered-at: (get registered-at sensor-data)
          }
        )
        (ok true)
      )
    ERR-SENSOR-NOT-FOUND
  )
)

(define-public (update-sensor-meta (meta (string-utf8 128)) (location (string-utf8 64)))
  (match (map-get? sensors { who: tx-sender })
    sensor-data
      (begin
        (map-set sensors { who: tx-sender }
          {
            meta: meta,
            location: location,
            active: (get active sensor-data),
            registered-at: (get registered-at sensor-data)
          }
        )
        (ok true)
      )
    ERR-SENSOR-NOT-FOUND
  )
)

;; ------------------------------
;; Batch lifecycle
;; ------------------------------
(define-public (create-batch
  (batch-id uint)
  (product (string-utf8 64))
  (temp-min int)
  (temp-max int)
  (humid-min uint)
  (humid-max uint))
  (begin
    (asserts! (<= temp-min temp-max) ERR-INVALID-RANGE)
    (asserts! (<= (to-int humid-min) (to-int humid-max)) ERR-INVALID-RANGE)
    (if (is-some (map-get? batches { id: batch-id }))
        ERR-BATCH-EXISTS
        (begin
          (map-insert batches { id: batch-id }
            {
              product: product,
              producer: tx-sender,
              temp-min: temp-min,
              temp-max: temp-max,
              humid-min: humid-min,
              humid-max: humid-max,
              open: true,
              created-at: (get-now),
              certified: false,
              certified-by: none,
              certification-at: none,
              risk-score: 0
            }
          )
          (map-insert batch-metrics { id: batch-id }
            {
              count: u0,
              good-count: u0,
              bad-count: u0,
              had-violation: false,
              last-in-range: false,
              last-temp: 0,
              last-humid: u0,
              last-ts: u0,
              min-temp: 0,
              max-temp: 0,
              min-humid: u0,
              max-humid: u0
            }
          )
          (ok true)
        )
    )
  )
)

(define-public (close-batch (batch-id uint))
  (match (map-get? batches { id: batch-id })
    b
      (if (or (is-owner tx-sender) (is-eq tx-sender (get producer b)))
          (begin
            (map-set batches { id: batch-id }
              (merge b { open: false })
            )
            (ok true)
          )
          ERR-UNAUTHORIZED)
    ERR-BATCH-NOT-FOUND
  )
)

;; ------------------------------
;; Readings and risk computation
;; ------------------------------
(define-private (in-range?
  (temp int) (humid uint)
  (tmin int) (tmax int) (hmin uint) (hmax uint))
  (and (<= tmin temp) (<= temp tmax) (<= hmin humid) (<= humid hmax))
)

(define-private (temp-deviation (temp int) (tmin int) (tmax int))
  (if (< temp tmin)
      (uabs-diff-int temp tmin)
      (if (> temp tmax)
          (uabs-diff-int temp tmax)
          u0))
)

(define-private (humid-deviation (humid uint) (hmin uint) (hmax uint))
  (if (< humid hmin)
      (- hmin humid)
      (if (> humid hmax)
          (- humid hmax)
          u0))
)

(define-private (risk-delta (tdev uint) (hdev uint))
  (let (
        (t-severe (>= (to-int tdev) SEVERE-TEMP-MARGIN))
        (t-mild (>= (to-int tdev) MILD-TEMP-MARGIN))
        (h-severe (>= hdev SEVERE-HUMID-MARGIN))
        (h-mild (>= hdev MILD-HUMID-MARGIN))
       )
    (if (or t-severe h-severe)
        -2
        (if (or t-mild h-mild)
            0
            1))
  )
)

(define-public (submit-reading (batch-id uint) (temp int) (humid uint) (ts uint))
  (begin
    ;; sensor must be active
    (match (map-get? sensors { who: tx-sender })
      s (asserts! (get active s) ERR-SENSOR-INACTIVE)
      (asserts! false ERR-SENSOR-NOT-FOUND)
    )

    ;; batch must exist and be open
    (match (map-get? batches { id: batch-id })
      b
        (if (get open b)
            (let (
                  (tmin (get temp-min b))
                  (tmax (get temp-max b))
                  (hmin (get humid-min b))
                  (hmax (get humid-max b))
                  (ok-range (in-range? temp humid tmin tmax hmin hmax))
                  (tdev (temp-deviation temp tmin tmax))
                  (hdev (humid-deviation humid hmin hmax))
                 )
              (let ((m (default-to { count: u0, good-count: u0, bad-count: u0, had-violation: false, last-in-range: false, last-temp: 0, last-humid: u0, last-ts: u0, min-temp: 0, max-temp: 0, min-humid: u0, max-humid: u0 } (map-get? batch-metrics { id: batch-id }))))
                (let (
                      (next-idx (+ (get count m) u1))
                      (delta (risk-delta tdev hdev))
                      (new-risk (clamp-risk (+ (get risk-score b) delta)))
                      (new-good (if ok-range (+ (get good-count m) u1) (get good-count m)))
                      (new-bad (if ok-range (get bad-count m) (+ (get bad-count m) u1)))
                      (new-had-viol (or (get had-violation m) (<= new-risk -4)))
                      (new-min-temp (if (or (is-eq (get count m) u0) (< temp (get min-temp m))) temp (get min-temp m)))
                      (new-max-temp (if (or (is-eq (get count m) u0) (> temp (get max-temp m))) temp (get max-temp m)))
                      (new-min-humid (if (or (is-eq (get count m) u0) (< humid (get min-humid m))) humid (get min-humid m)))
                      (new-max-humid (if (or (is-eq (get count m) u0) (> humid (get max-humid m))) humid (get max-humid m)))
                     )
                  (begin
                    (map-set batches { id: batch-id }
                      (merge b { risk-score: new-risk })
                    )
                    (map-set batch-metrics { id: batch-id }
                      {
                        count: next-idx,
                        good-count: new-good,
                        bad-count: new-bad,
                        had-violation: new-had-viol,
                        last-in-range: ok-range,
                        last-temp: temp,
                        last-humid: humid,
                        last-ts: ts,
                        min-temp: new-min-temp,
                        max-temp: new-max-temp,
                        min-humid: new-min-humid,
                        max-humid: new-max-humid
                      }
                    )
                    (map-insert readings { id: batch-id, idx: next-idx }
                      { sensor: tx-sender, temp: temp, humid: humid, ts: ts, in-range: ok-range, temp-dev: tdev, humid-dev: hdev }
                    )
                    (ok next-idx)
                  )
                )
              )
            )
            ERR-BATCH-CLOSED
        )
      ERR-BATCH-NOT-FOUND
    )
  )
)

;; ------------------------------
;; Certification
;; ------------------------------
(define-public (certify-batch (batch-id uint))
  (begin
    (asserts! (is-ok (require-auditor)) ERR-NOT-AUDITOR)
    (match (map-get? batches { id: batch-id })
      b (if (get certified b)
            ERR-ALREADY-CERTIFIED
            (let ((m (default-to { count: u0, good-count: u0, bad-count: u0, had-violation: false, last-in-range: false, last-temp: 0, last-humid: u0, last-ts: u0, min-temp: 0, max-temp: 0, min-humid: u0, max-humid: u0 } (map-get? batch-metrics { id: batch-id }))))
              (if (and (>= (to-int (get good-count m)) 5) (not (get had-violation m)))
                  (begin
                    (map-set batches { id: batch-id }
                      (merge b { certified: true, certified-by: (some tx-sender), certification-at: (some (get-now)) })
                    )
                    (ok true)
                  )
                  (err u200)
              )
            )
        )
      ERR-BATCH-NOT-FOUND
    )
  )
)

(define-public (revoke-certification (batch-id uint))
  (begin
    (asserts! (is-ok (require-auditor)) ERR-NOT-AUDITOR)
    (match (map-get? batches { id: batch-id })
      b (if (not (get certified b))
            ERR-NOT-CERTIFIED
            (begin
              (map-set batches { id: batch-id }
                (merge b { certified: false, certified-by: none, certification-at: none })
              )
              (ok true)
            )
        )
      ERR-BATCH-NOT-FOUND
    )
  )
)

;; ------------------------------
;; Views
;; ------------------------------
(define-read-only (get-sensor (who principal))
  (map-get? sensors { who: who })
)

(define-read-only (get-batch (batch-id uint))
  (map-get? batches { id: batch-id })
)

(define-read-only (get-batch-metrics (batch-id uint))
  (map-get? batch-metrics { id: batch-id })
)

(define-read-only (get-reading (batch-id uint) (index uint))
  (map-get? readings { id: batch-id, idx: index })
)

(define-read-only (get-last-reading (batch-id uint))
  (match (map-get? batch-metrics { id: batch-id })
    m (if (is-eq (get count m) u0)
          none
          (map-get? readings { id: batch-id, idx: (get count m) }))
    none
  )
)

(define-read-only (get-batch-status (batch-id uint))
  (match (map-get? batches { id: batch-id })
    b
      (let ((m (map-get? batch-metrics { id: batch-id })))
        (if (not (get open b))
            STATUS-CLOSED
            (if (get certified b)
                STATUS-CERTIFIED
                (let ((risk (get risk-score b)))
                  (match m mm
                    (if (<= risk -4)
                        STATUS-VIOLATION
                        (if (and (> risk -4) (< risk 0))
                            STATUS-WARNING
                            (if (is-eq (get count mm) u0)
                                STATUS-UNKNOWN
                                STATUS-OK)))
                    STATUS-UNKNOWN)))))
    STATUS-UNKNOWN
  )
)

(define-read-only (get-stats (batch-id uint))
  (match (map-get? batch-metrics { id: batch-id })
    m (some {
          count: (get count m),
          good: (get good-count m),
          bad: (get bad-count m),
          had-violation: (get had-violation m),
          last-in-range: (get last-in-range m),
          last-temp: (get last-temp m),
          last-humid: (get last-humid m),
          last-ts: (get last-ts m),
          min-temp: (get min-temp m),
          max-temp: (get max-temp m),
          min-humid: (get min-humid m),
          max-humid: (get max-humid m)
        })
    none
  )
)
