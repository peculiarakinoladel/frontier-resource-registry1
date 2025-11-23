;; Frontier-Archive-Mechanism - Suggests boundary management and record-keeping


;; Primary system controller
(define-constant PRIMARY_CONTROLLER tx-sender)

;; Incremental resource identifier
(define-data-var resource-sequence uint u0)

;; Resource registry storage
(define-map resource-registry
  { resource-id: uint }
  {
    label-text: (string-ascii 64),
    controller-principal: principal,
    metric-value: uint,
    genesis-height: uint,
    spatial-coordinates: (string-ascii 32),
    description-text: (string-ascii 128),
    classification-markers: (list 10 (string-ascii 32))
  }
)

;; Authorization tracking registry
(define-map authorization-registry
  { resource-id: uint, authorized-principal: principal }
  { 
    authorization-status: bool,
    issuer-principal: principal,
    grant-height: uint
  }
)

;; Monitoring subscription registry
(define-map monitoring-registry
  { monitor-principal: principal, tracked-resource: uint }
  {
    registration-height: uint,
    last-update-height: uint
  }
)

;; System response codes
(define-constant STATUS_RESOURCE_MISSING (err u301))
(define-constant STATUS_RESOURCE_DUPLICATE (err u302))
(define-constant STATUS_LABEL_MALFORMED (err u303))
(define-constant STATUS_VALUE_OUT_OF_RANGE (err u304))
(define-constant STATUS_UNAUTHORIZED_ACTION (err u305))
(define-constant STATUS_COORDINATES_INVALID (err u306))
(define-constant STATUS_TRANSACTION_PREVENTED (err u307))
(define-constant STATUS_PERMISSION_UNAVAILABLE (err u308))
(define-constant STATUS_VALIDATION_ERROR (err u309))
(define-constant STATUS_PRINCIPAL_MALFORMED (err u310))
(define-constant STATUS_MONITOR_DUPLICATE (err u311))
(define-constant STATUS_MONITOR_MISSING (err u312))

;; Validates individual classification marker format
(define-private (validate-marker-structure (marker (string-ascii 32)))
  (and 
    (> (len marker) u0)
    (< (len marker) u33)
  )
)

;; Validates complete classification marker set
(define-private (validate-marker-set (markers (list 10 (string-ascii 32))))
  (and
    (> (len markers) u0)
    (<= (len markers) u10)
    (is-eq (len (filter validate-marker-structure markers)) (len markers))
  )
)

;; Verifies resource existence in registry
(define-private (resource-exists? (resource-id uint))
  (is-some (map-get? resource-registry { resource-id: resource-id }))
)

;; Confirms principal has controller rights
(define-private (is-resource-controller? (resource-id uint) (principal-addr principal))
  (match (map-get? resource-registry { resource-id: resource-id })
    resource-data (is-eq (get controller-principal resource-data) principal-addr)
    false
  )
)

;; Validates principal address format
(define-private (valid-principal-format? (principal-addr principal))
  (not (is-eq principal-addr 'ST000000000000000000002AMW42H))
)

;; Verifies active authorization status
(define-private (has-active-authorization? (resource-id uint) (principal-addr principal))
  (match (map-get? authorization-registry { resource-id: resource-id, authorized-principal: principal-addr })
    auth-data (get authorization-status auth-data)
    false
  )
)

;; Checks monitoring subscription existence
(define-private (monitoring-active? (resource-id uint) (principal-addr principal))
  (is-some (map-get? monitoring-registry { monitor-principal: principal-addr, tracked-resource: resource-id }))
)

;; Public read function for authorization verification
(define-read-only (query-authorization-status (resource-id uint) (principal-addr principal))
  (ok (has-active-authorization? resource-id principal-addr))
)

;; Registers new resource with complete metadata
(define-public (register-new-resource (label (string-ascii 64)) (metric uint) (coordinates (string-ascii 32)) 
                                      (description (string-ascii 128)) (markers (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get resource-sequence) u1))
    )
    (asserts! (> (len label) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len label) u65) STATUS_LABEL_MALFORMED)
    (asserts! (> metric u0) STATUS_VALUE_OUT_OF_RANGE)
    (asserts! (< metric u1000000000) STATUS_VALUE_OUT_OF_RANGE)
    (asserts! (> (len coordinates) u0) STATUS_COORDINATES_INVALID)
    (asserts! (< (len coordinates) u33) STATUS_COORDINATES_INVALID)
    (asserts! (> (len description) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len description) u129) STATUS_LABEL_MALFORMED)
    (asserts! (validate-marker-set markers) STATUS_LABEL_MALFORMED)

    (map-insert resource-registry
      { resource-id: next-id }
      {
        label-text: label,
        controller-principal: tx-sender,
        metric-value: metric,
        genesis-height: block-height,
        spatial-coordinates: coordinates,
        description-text: description,
        classification-markers: markers
      }
    )
    (map-insert authorization-registry
      { resource-id: next-id, authorized-principal: tx-sender }
      { 
        authorization-status: true,
        issuer-principal: tx-sender,
        grant-height: block-height
      }
    )
    (var-set resource-sequence next-id)
    (ok next-id)
  )
)

;; Updates existing resource metadata
(define-public (update-resource-metadata (resource-id uint) (new-label (string-ascii 64)) (new-metric uint) 
                                         (new-coordinates (string-ascii 32)) (new-description (string-ascii 128)) 
                                         (new-markers (list 10 (string-ascii 32))))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_MISSING))
    )
    (asserts! (resource-exists? resource-id) STATUS_RESOURCE_MISSING)
    (asserts! (is-eq (get controller-principal resource-data) tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (> (len new-label) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len new-label) u65) STATUS_LABEL_MALFORMED)
    (asserts! (> new-metric u0) STATUS_VALUE_OUT_OF_RANGE)
    (asserts! (< new-metric u1000000000) STATUS_VALUE_OUT_OF_RANGE)
    (asserts! (> (len new-coordinates) u0) STATUS_COORDINATES_INVALID)
    (asserts! (< (len new-coordinates) u33) STATUS_COORDINATES_INVALID)
    (asserts! (> (len new-description) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len new-description) u129) STATUS_LABEL_MALFORMED)
    (asserts! (validate-marker-set new-markers) STATUS_LABEL_MALFORMED)

    (map-set resource-registry
      { resource-id: resource-id }
      (merge resource-data { 
        label-text: new-label, 
        metric-value: new-metric, 
        spatial-coordinates: new-coordinates, 
        description-text: new-description, 
        classification-markers: new-markers 
      })
    )
    (ok true)
  )
)

;; Transfers controller rights to new principal
(define-public (transfer-controller-rights (resource-id uint) (new-controller principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_MISSING))
    )
    (asserts! (resource-exists? resource-id) STATUS_RESOURCE_MISSING)
    (asserts! (is-resource-controller? resource-id tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq new-controller tx-sender)) STATUS_VALIDATION_ERROR)
    (asserts! (valid-principal-format? new-controller) STATUS_PRINCIPAL_MALFORMED)

    (map-set resource-registry
      { resource-id: resource-id }
      (merge resource-data { controller-principal: new-controller })
    )
    (map-set authorization-registry
      { resource-id: resource-id, authorized-principal: new-controller }
      {
        authorization-status: true,
        issuer-principal: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Grants authorization to specified principal
(define-public (grant-resource-authorization (resource-id uint) (recipient-principal principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_MISSING))
    )
    (asserts! (resource-exists? resource-id) STATUS_RESOURCE_MISSING)
    (asserts! (is-resource-controller? resource-id tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient-principal tx-sender)) STATUS_VALIDATION_ERROR)

    (map-set authorization-registry
      { resource-id: resource-id, authorized-principal: recipient-principal }
      { 
        authorization-status: true,
        issuer-principal: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Revokes authorization from specified principal
(define-public (revoke-resource-authorization (resource-id uint) (target-principal principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_MISSING))
      (auth-data (unwrap! (map-get? authorization-registry { resource-id: resource-id, authorized-principal: target-principal }) STATUS_UNAUTHORIZED_ACTION))
    )
    (asserts! (resource-exists? resource-id) STATUS_RESOURCE_MISSING)
    (asserts! (is-resource-controller? resource-id tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq target-principal tx-sender)) STATUS_VALIDATION_ERROR)

    (map-delete authorization-registry { resource-id: resource-id, authorized-principal: target-principal })
    (if (monitoring-active? resource-id target-principal)
      (map-delete monitoring-registry { monitor-principal: target-principal, tracked-resource: resource-id })
      true
    )
    (ok true)
  )
)

;; Enables monitoring subscription for authorized principal
(define-public (enable-resource-monitoring (resource-id uint))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_MISSING))
    )
    (asserts! (resource-exists? resource-id) STATUS_RESOURCE_MISSING)
    (asserts! (has-active-authorization? resource-id tx-sender) STATUS_PERMISSION_UNAVAILABLE)
    (asserts! (not (monitoring-active? resource-id tx-sender)) STATUS_MONITOR_DUPLICATE)

    (map-insert monitoring-registry
      { monitor-principal: tx-sender, tracked-resource: resource-id }
      {
        registration-height: block-height,
        last-update-height: block-height
      }
    )
    (ok true)
  )
)

;; Performs comprehensive resource validation
(define-public (validate-resource-integrity (resource-id uint))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_MISSING))
      (controller-auth (map-get? authorization-registry { resource-id: resource-id, authorized-principal: (get controller-principal resource-data) }))
    )
    (asserts! (resource-exists? resource-id) STATUS_RESOURCE_MISSING)
    (asserts! (is-resource-controller? resource-id tx-sender) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (is-some controller-auth) STATUS_PERMISSION_UNAVAILABLE)
    (asserts! (and (> (len (get label-text resource-data)) u0) (< (len (get label-text resource-data)) u65)) STATUS_LABEL_MALFORMED)
    (asserts! (and (> (get metric-value resource-data) u0) (< (get metric-value resource-data) u1000000000)) STATUS_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get spatial-coordinates resource-data)) u0) (< (len (get spatial-coordinates resource-data)) u33)) STATUS_COORDINATES_INVALID)
    (asserts! (and (> (len (get description-text resource-data)) u0) (< (len (get description-text resource-data)) u129)) STATUS_LABEL_MALFORMED)
    (asserts! (validate-marker-set (get classification-markers resource-data)) STATUS_LABEL_MALFORMED)
    (ok true)
  )
)

;; Executes challenge-response protocol
(define-public (execute-challenge-protocol (resource-id uint) (challenge-value uint) (protocol-identifier (string-ascii 32)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_MISSING))
      (auth-data (unwrap! (map-get? authorization-registry { resource-id: resource-id, authorized-principal: tx-sender }) STATUS_PERMISSION_UNAVAILABLE))
      (computed-result (+ resource-id block-height (get metric-value resource-data)))
    )
    (asserts! (resource-exists? resource-id) STATUS_RESOURCE_MISSING)
    (asserts! (has-active-authorization? resource-id tx-sender) STATUS_PERMISSION_UNAVAILABLE)
    (asserts! (> (len protocol-identifier) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len protocol-identifier) u33) STATUS_LABEL_MALFORMED)
    (asserts! (> challenge-value u0) STATUS_VALIDATION_ERROR)
    (asserts! (is-eq (mod computed-result u1000) (mod challenge-value u1000)) STATUS_VALIDATION_ERROR)

    (map-set authorization-registry
      { resource-id: resource-id, authorized-principal: tx-sender }
      (merge auth-data { grant-height: block-height })
    )
    (ok computed-result)
  )
)

;; Records operational activity logs
(define-public (record-operation-log (resource-id uint) (operation-category (string-ascii 32)) (operation-metadata (string-ascii 96)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_MISSING))
    )
    (asserts! (resource-exists? resource-id) STATUS_RESOURCE_MISSING)
    (asserts! (has-active-authorization? resource-id tx-sender) STATUS_PERMISSION_UNAVAILABLE)
    (asserts! (> (len operation-category) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len operation-category) u33) STATUS_LABEL_MALFORMED)
    (asserts! (> (len operation-metadata) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len operation-metadata) u97) STATUS_LABEL_MALFORMED)

    (map-set authorization-registry
      { resource-id: resource-id, authorized-principal: tx-sender }
      { 
        authorization-status: true,
        issuer-principal: tx-sender,
        grant-height: block-height
      }
    )
    (ok block-height)
  )
)

;; Administrative override for controller reassignment
(define-public (administrative-controller-override (resource-id uint) (override-controller principal) (override-rationale (string-ascii 64)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_MISSING))
    )
    (asserts! (is-eq tx-sender PRIMARY_CONTROLLER) STATUS_UNAUTHORIZED_ACTION)
    (asserts! (resource-exists? resource-id) STATUS_RESOURCE_MISSING)
    (asserts! (valid-principal-format? override-controller) STATUS_PRINCIPAL_MALFORMED)
    (asserts! (> (len override-rationale) u0) STATUS_LABEL_MALFORMED)
    (asserts! (< (len override-rationale) u65) STATUS_LABEL_MALFORMED)
    (asserts! (not (is-eq override-controller (get controller-principal resource-data))) STATUS_VALIDATION_ERROR)

    (map-set resource-registry
      { resource-id: resource-id }
      (merge resource-data { controller-principal: override-controller })
    )
    (map-set authorization-registry
      { resource-id: resource-id, authorized-principal: override-controller }
      {
        authorization-status: true,
        issuer-principal: PRIMARY_CONTROLLER,
        grant-height: block-height
      }
    )
    (ok true)
  )
)


