;; Emergency Alert Notification - Alert Broadcaster
;; Broadcast emergency alerts, target geographic areas, verify authenticity, track acknowledgments

;; Constants
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-input (err u104))

;; Data Variables
(define-data-var alert-nonce uint u0)

;; Data Maps
(define-map alerts
  { alert-id: uint }
  {
    issuer: principal,
    alert-type: (string-ascii 20),
    severity: (string-ascii 20),
    title: (string-utf8 200),
    message: (string-utf8 1000),
    latitude: int,
    longitude: int,
    radius-km: uint,
    issued-at: uint,
    expires-at: uint,
    is-active: bool
  }
)

(define-map acknowledgments
  { alert-id: uint, user: principal }
  { acknowledged-at: uint, location-lat: int, location-lon: int }
)

(define-map authorized-issuers
  { issuer: principal }
  { organization: (string-utf8 200), authorized-at: uint }
)

;; Read-only functions
(define-read-only (get-alert (alert-id uint))
  (map-get? alerts { alert-id: alert-id })
)

(define-read-only (is-authorized-issuer (issuer principal))
  (is-some (map-get? authorized-issuers { issuer: issuer }))
)

(define-read-only (check-acknowledgment (alert-id uint) (user principal))
  (map-get? acknowledgments { alert-id: alert-id, user: user })
)

;; Public functions
(define-public (authorize-issuer (issuer principal) (organization (string-utf8 200)))
  (ok (map-set authorized-issuers
    { issuer: issuer }
    { organization: organization, authorized-at: block-height }
  ))
)

(define-public (broadcast-alert
  (alert-type (string-ascii 20))
  (severity (string-ascii 20))
  (title (string-utf8 200))
  (message (string-utf8 1000))
  (latitude int)
  (longitude int)
  (radius-km uint)
  (expires-at uint)
)
  (let
    ((alert-id (var-get alert-nonce)))
    (asserts! (is-authorized-issuer tx-sender) err-unauthorized)
    (asserts! (> expires-at block-height) err-invalid-input)
    (map-set alerts
      { alert-id: alert-id }
      {
        issuer: tx-sender,
        alert-type: alert-type,
        severity: severity,
        title: title,
        message: message,
        latitude: latitude,
        longitude: longitude,
        radius-km: radius-km,
        issued-at: block-height,
        expires-at: expires-at,
        is-active: true
      }
    )
    (var-set alert-nonce (+ alert-id u1))
    (ok alert-id)
  )
)

(define-public (acknowledge-alert (alert-id uint) (location-lat int) (location-lon int))
  (let
    ((alert-data (unwrap! (map-get? alerts { alert-id: alert-id }) err-not-found)))
    (asserts! (get is-active alert-data) err-invalid-input)
    (ok (map-set acknowledgments
      { alert-id: alert-id, user: tx-sender }
      { acknowledged-at: block-height, location-lat: location-lat, location-lon: location-lon }
    ))
  )
)

(define-public (deactivate-alert (alert-id uint))
  (let
    ((alert-data (unwrap! (map-get? alerts { alert-id: alert-id }) err-not-found)))
    (asserts! (is-eq tx-sender (get issuer alert-data)) err-unauthorized)
    (ok (map-set alerts
      { alert-id: alert-id }
      (merge alert-data { is-active: false })
    ))
  )
)
