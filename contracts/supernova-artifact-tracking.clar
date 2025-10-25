;; supernova-tracking-core

;; ========================================
;; SYSTEM RESPONSE CODES
;; ========================================
(define-constant ERR_ARTIFACT_MISSING (err u301))
(define-constant ERR_ARTIFACT_EXISTS (err u302))
(define-constant ERR_INVALID_ID (err u303))
(define-constant ERR_METRIC_BOUNDS (err u304))
(define-constant ERR_NO_AUTH (err u305))
(define-constant ERR_BAD_SOURCE (err u306))
(define-constant ERR_OP_BLOCKED (err u307))
(define-constant ERR_FORBIDDEN (err u308))
(define-constant ERR_BAD_CREDS (err u309))
(define-constant ERR_PRINCIPAL_CHECK (err u310))
(define-constant ERR_ALREADY_MONITORED (err u311))
(define-constant ERR_NOT_MONITORED (err u312))

;; ========================================
;; AUTHORITY PRINCIPAL
;; ========================================
(define-constant CONTRACT_OWNER tx-sender)

;; ========================================
;; STATE VARIABLES
;; ========================================
(define-data-var artifact-sequence uint u0)

;; ========================================
;; DATA STRUCTURES
;; ========================================

(define-map artifact-records
  { artifact-id: uint }
  {
    label: (string-ascii 64),
    custodian: principal,
    mass-grams: uint,
    inception-height: uint,
    source-zone: (string-ascii 32),
    technical-spec: (string-ascii 128),
    tags: (list 10 (string-ascii 32))
  }
)

(define-map custodian-watchlist
  { watcher: principal, artifact-id: uint }
  {
    tracked-since: uint,
    last-update: uint
  }
)

(define-map access-permissions
  { artifact-id: uint, requestor: principal }
  {
    is-authorized: bool,
    authorized-by: principal,
    auth-timestamp: uint
  }
)

;; ========================================
;; VALIDATION HELPERS
;; ========================================

(define-private (artifact-registered? (id uint))
  (is-some (map-get? artifact-records { artifact-id: id }))
)

(define-private (is-custodian? (id uint) (addr principal))
  (match (map-get? artifact-records { artifact-id: id })
    rec (is-eq (get custodian rec) addr)
    false
  )
)

(define-private (valid-address? (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (has-access? (id uint) (addr principal))
  (match (map-get? access-permissions { artifact-id: id, requestor: addr })
    perm (get is-authorized perm)
    false
  )
)

(define-private (is-watched? (id uint) (addr principal))
  (is-some (map-get? custodian-watchlist { watcher: addr, artifact-id: id }))
)

(define-private (get-artifact-mass (id uint))
  (default-to u0 
    (get mass-grams 
      (map-get? artifact-records { artifact-id: id })
    )
  )
)

;; ========================================
;; TAG VALIDATION
;; ========================================

(define-private (valid-tag? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (valid-tag-list? (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter valid-tag? tags)) (len tags))
  )
)

;; ========================================
;; READ-ONLY FUNCTIONS
;; ========================================

(define-read-only (check-watchlist-status (id uint))
  (ok (is-watched? id tx-sender))
)

(define-read-only (check-access-status (id uint) (addr principal))
  (ok (has-access? id addr))
)

;; ========================================
;; PUBLIC FUNCTIONS - CORE OPERATIONS
;; ========================================

(define-public (catalog-new-artifact (name (string-ascii 64)) (weight uint) (zone (string-ascii 32)) 
                                     (specs (string-ascii 128)) (categories (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get artifact-sequence) u1))
    )
    (asserts! (> (len name) u0) ERR_INVALID_ID)
    (asserts! (< (len name) u65) ERR_INVALID_ID)
    (asserts! (> weight u0) ERR_METRIC_BOUNDS)
    (asserts! (< weight u1000000000) ERR_METRIC_BOUNDS)
    (asserts! (> (len zone) u0) ERR_BAD_SOURCE)
    (asserts! (< (len zone) u33) ERR_BAD_SOURCE)
    (asserts! (> (len specs) u0) ERR_INVALID_ID)
    (asserts! (< (len specs) u129) ERR_INVALID_ID)
    (asserts! (valid-tag-list? categories) ERR_INVALID_ID)

    (map-insert artifact-records
      { artifact-id: next-id }
      {
        label: name,
        custodian: tx-sender,
        mass-grams: weight,
        inception-height: block-height,
        source-zone: zone,
        technical-spec: specs,
        tags: categories
      }
    )

    (map-insert access-permissions
      { artifact-id: next-id, requestor: tx-sender }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        auth-timestamp: block-height
      }
    )

    (var-set artifact-sequence next-id)
    (ok next-id)
  )
)

(define-public (modify-artifact-data (id uint) (new-name (string-ascii 64)) (new-weight uint) 
                                     (new-zone (string-ascii 32)) (new-specs (string-ascii 128)) 
                                     (new-categories (list 10 (string-ascii 32))))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (is-eq (get custodian rec) tx-sender) ERR_NO_AUTH)
    (asserts! (> (len new-name) u0) ERR_INVALID_ID)
    (asserts! (< (len new-name) u65) ERR_INVALID_ID)
    (asserts! (> new-weight u0) ERR_METRIC_BOUNDS)
    (asserts! (< new-weight u1000000000) ERR_METRIC_BOUNDS)
    (asserts! (> (len new-zone) u0) ERR_BAD_SOURCE)
    (asserts! (< (len new-zone) u33) ERR_BAD_SOURCE)
    (asserts! (> (len new-specs) u0) ERR_INVALID_ID)
    (asserts! (< (len new-specs) u129) ERR_INVALID_ID)
    (asserts! (valid-tag-list? new-categories) ERR_INVALID_ID)

    (map-set artifact-records
      { artifact-id: id }
      (merge rec { 
        label: new-name, 
        mass-grams: new-weight, 
        source-zone: new-zone, 
        technical-spec: new-specs, 
        tags: new-categories 
      })
    )
    (ok true)
  )
)

(define-public (reassign-custodian (id uint) (new-owner principal))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (is-custodian? id tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_BAD_CREDS)
    (asserts! (valid-address? new-owner) ERR_PRINCIPAL_CHECK)

    (map-set artifact-records
      { artifact-id: id }
      (merge rec { custodian: new-owner })
    )

    (map-set access-permissions
      { artifact-id: id, requestor: new-owner }
      {
        is-authorized: true,
        authorized-by: tx-sender,
        auth-timestamp: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-artifact-record (id uint))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (is-eq (get custodian rec) tx-sender) ERR_NO_AUTH)

    (map-delete artifact-records { artifact-id: id })
    (ok true)
  )
)

;; ========================================
;; ACCESS CONTROL
;; ========================================

(define-public (authorize-access (id uint) (user principal))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (is-custodian? id tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq user tx-sender)) ERR_BAD_CREDS)

    (map-set access-permissions
      { artifact-id: id, requestor: user }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        auth-timestamp: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-access (id uint) (user principal))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
      (perm (unwrap! (map-get? access-permissions { artifact-id: id, requestor: user }) ERR_NO_AUTH))
    )
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (is-custodian? id tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq user tx-sender)) ERR_BAD_CREDS)

    (map-delete access-permissions { artifact-id: id, requestor: user })

    (if (is-watched? id user)
      (map-delete custodian-watchlist { watcher: user, artifact-id: id })
      true
    )
    (ok true)
  )
)

(define-public (purge-all-access (id uint))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (is-custodian? id tx-sender) ERR_NO_AUTH)

    (map-set access-permissions
      { artifact-id: id, requestor: tx-sender }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        auth-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; WATCHLIST MANAGEMENT
;; ========================================

(define-public (add-to-watchlist (id uint))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (has-access? id tx-sender) ERR_FORBIDDEN)
    (asserts! (not (is-watched? id tx-sender)) ERR_ALREADY_MONITORED)

    (map-insert custodian-watchlist
      { watcher: tx-sender, artifact-id: id }
      {
        tracked-since: block-height,
        last-update: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-from-watchlist (id uint))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (is-watched? id tx-sender) ERR_NOT_MONITORED)

    (map-delete custodian-watchlist { watcher: tx-sender, artifact-id: id })
    (ok true)
  )
)

;; ========================================
;; AUDIT AND VERIFICATION
;; ========================================

(define-public (log-artifact-event (id uint) (event-type (string-ascii 32)) (event-notes (string-ascii 96)))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (has-access? id tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len event-type) u0) ERR_INVALID_ID)
    (asserts! (< (len event-type) u33) ERR_INVALID_ID)
    (asserts! (> (len event-notes) u0) ERR_INVALID_ID)
    (asserts! (< (len event-notes) u97) ERR_INVALID_ID)

    (map-set access-permissions
      { artifact-id: id, requestor: tx-sender }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        auth-timestamp: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-artifact-state (id uint))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
      (owner-perm (map-get? access-permissions { artifact-id: id, requestor: (get custodian rec) }))
    )
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (is-custodian? id tx-sender) ERR_NO_AUTH)

    (asserts! (is-some owner-perm) ERR_FORBIDDEN)
    (asserts! (and (> (len (get label rec)) u0) (< (len (get label rec)) u65)) ERR_INVALID_ID)
    (asserts! (and (> (get mass-grams rec) u0) (< (get mass-grams rec) u1000000000)) ERR_METRIC_BOUNDS)
    (asserts! (and (> (len (get source-zone rec)) u0) (< (len (get source-zone rec)) u33)) ERR_BAD_SOURCE)
    (asserts! (and (> (len (get technical-spec rec)) u0) (< (len (get technical-spec rec)) u129)) ERR_INVALID_ID)
    (asserts! (valid-tag-list? (get tags rec)) ERR_INVALID_ID)

    (ok true)
  )
)

(define-public (perform-security-check (id uint) (code uint) (op-type (string-ascii 32)))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
      (perm (unwrap! (map-get? access-permissions { artifact-id: id, requestor: tx-sender }) ERR_FORBIDDEN))
      (hash-val (+ id block-height (get mass-grams rec)))
    )
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (has-access? id tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len op-type) u0) ERR_INVALID_ID)
    (asserts! (< (len op-type) u33) ERR_INVALID_ID)
    (asserts! (> code u0) ERR_BAD_CREDS)

    (asserts! (is-eq (mod hash-val u1000) (mod code u1000)) ERR_BAD_CREDS)

    (map-set access-permissions
      { artifact-id: id, requestor: tx-sender }
      (merge perm { auth-timestamp: block-height })
    )

    (ok hash-val)
  )
)

;; ========================================
;; ADMIN OPERATIONS
;; ========================================

(define-public (force-custodian-change (id uint) (emergency-owner principal) (reason (string-ascii 64)))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NO_AUTH)
    (asserts! (artifact-registered? id) ERR_ARTIFACT_MISSING)
    (asserts! (valid-address? emergency-owner) ERR_PRINCIPAL_CHECK)
    (asserts! (> (len reason) u0) ERR_INVALID_ID)
    (asserts! (< (len reason) u65) ERR_INVALID_ID)
    (asserts! (not (is-eq emergency-owner (get custodian rec))) ERR_BAD_CREDS)

    (map-set artifact-records
      { artifact-id: id }
      (merge rec { custodian: emergency-owner })
    )

    (map-set access-permissions
      { artifact-id: id, requestor: emergency-owner }
      {
        is-authorized: true,
        authorized-by: CONTRACT_OWNER,
        auth-timestamp: block-height
      }
    )
    (ok true)
  )
)

