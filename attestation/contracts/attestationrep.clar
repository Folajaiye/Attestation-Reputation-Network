;; Attestation & Reputation Network
;; Weighted attestations with revocation and schema support

;; Errors
(define-constant ERR_UNAUTHORIZED (err u200))
(define-constant ERR_INVALID_INPUT (err u201))
(define-constant ERR_NOT_FOUND (err u202))
(define-constant ERR_DUPLICATE (err u203))

(define-constant ADMIN tx-sender)

(define-data-var next-schema-id uint u1)

;; Issuers (attestors)
(define-map issuers
  { issuer: principal }
  {
    name: (string-ascii 80),
    tier: uint, ;; 1..3
    is-active: bool,
    added-at: uint
  }
)

;; Schemas
(define-map schemas
  { schema-id: uint }
  {
    name: (string-ascii 64),
    description: (string-ascii 160),
    range-max: uint ;; max score
  }
)

;; Attestations
(define-map attestations
  { subject: principal, issuer: principal, schema-id: uint }
  {
    score: uint,
    uri: (string-ascii 120),
    hash: (string-ascii 64),
    issued-at: uint,
    revoked: bool
  }
)

;; Validation
(define-private (is-valid-principal (p principal))
  (not (is-eq p 'SP000000000000000000002Q6VF78))
)

(define-private (is-len (s (string-ascii 160)) (max uint))
  (and (> (len s) u0) (<= (len s) max))
)

(define-private (is-valid-schema-id (id uint))
  (and (> id u0) (< id (var-get next-schema-id)))
)

;; Admin: add issuer
(define-public (add-issuer (issuer principal) (name (string-ascii 80)) (tier uint))
  (begin
    (asserts! (is-eq tx-sender ADMIN) ERR_UNAUTHORIZED)
    (asserts! (is-valid-principal issuer) ERR_INVALID_INPUT)
    (asserts! (is-len name u80) ERR_INVALID_INPUT)
    (asserts! (and (>= tier u1) (<= tier u3)) ERR_INVALID_INPUT)
    (ok (map-set issuers { issuer: issuer } { name: name, tier: tier, is-active: true, added-at: stacks-block-height }))
  )
)

;; Admin: add schema
(define-public (add-schema (name (string-ascii 64)) (description (string-ascii 160)) (range-max uint))
  (let ((sid (var-get next-schema-id)))
    (asserts! (is-eq tx-sender ADMIN) ERR_UNAUTHORIZED)
    (asserts! (is-len name u64) ERR_INVALID_INPUT)
    (asserts! (is-len description u160) ERR_INVALID_INPUT)
    (asserts! (> range-max u0) ERR_INVALID_INPUT)
    (map-set schemas { schema-id: sid } { name: name, description: description, range-max: range-max })
    (var-set next-schema-id (+ sid u1))
    (ok sid)
  )
)

;; Issue attestation
(define-public (issue-attestation
  (subject principal)
  (schema-id uint)
  (score uint)
  (uri (string-ascii 120))
  (hash (string-ascii 64)))
  (let (
        (subj (begin (asserts! (is-valid-principal subject) ERR_INVALID_INPUT) subject))
        (sid (begin (asserts! (is-valid-schema-id schema-id) ERR_INVALID_INPUT) schema-id))
        (iss (unwrap! (map-get? issuers { issuer: tx-sender }) ERR_UNAUTHORIZED))
        (sch (unwrap! (map-get? schemas { schema-id: schema-id }) ERR_NOT_FOUND))
      )
    (asserts! (get is-active iss) ERR_UNAUTHORIZED)
    (asserts! (<= score (get range-max sch)) ERR_INVALID_INPUT)
    (asserts! (is-len uri u120) ERR_INVALID_INPUT)
    (asserts! (is-len hash u64) ERR_INVALID_INPUT)
    (ok (map-set attestations { subject: subj, issuer: tx-sender, schema-id: sid }
          { score: score, uri: uri, hash: hash, issued-at: stacks-block-height, revoked: false }))
  )
)

;; Revoke attestation
(define-public (revoke-attestation (subject principal) (schema-id uint))
  (let (
        (subj (begin (asserts! (is-valid-principal subject) ERR_INVALID_INPUT) subject))
        (sid (begin (asserts! (is-valid-schema-id schema-id) ERR_INVALID_INPUT) schema-id))
        (a (unwrap! (map-get? attestations { subject: subj, issuer: tx-sender, schema-id: sid }) ERR_NOT_FOUND))
      )
    (ok (map-set attestations { subject: subj, issuer: tx-sender, schema-id: sid } (merge a { revoked: true })))
  )
)

;; RO: get attestation
(define-read-only (get-attestation (subject principal) (issuer principal) (schema-id uint))
  (map-get? attestations { subject: subject, issuer: issuer, schema-id: schema-id })
)
