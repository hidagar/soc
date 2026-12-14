# Modelos y campos

Generado desde el código por `python docs/tools/generate_reference.py`. No es telemetría ni una declaración de permisos efectivos.

Inventario estático de clases Django y campos declarados; no incluye campos ID automáticos ni tablas estándar de auth/sessions. Consultar constraints, clean/save, manager y migraciones para semántica y borrado. `blank` no significa `null`; un campo cifrado no debe mostrarse como dato de diagnóstico.

## UserInvitation

Fuente: [core/access_models.py](../../core/access_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `user` | OneToOneField | → settings.AUTH_USER_MODEL; on_delete=models.CASCADE |
| `recipient` | EmailField |  |
| `token_hash` | CharField | max_length=64 |
| `encrypted_token` | TextField | blank=True |
| `created_at` | DateTimeField |  |
| `expires_at` | DateTimeField |  |
| `accepted_at` | DateTimeField | null=True |
| `sent_at` | DateTimeField | null=True |
| `attempted_at` | DateTimeField | null=True |
| `status` | CharField | max_length=16 |
| `error` | CharField | max_length=240; blank=True |
| `provider_id` | CharField | max_length=180; blank=True |
## SecureLogChannel

Fuente: [core/access_models.py](../../core/access_models.py).

Ámbito declarado: `'client_scope_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `id` | UUIDField | primary_key=True |
| `device` | OneToOneField | → 'core.Device'; on_delete=models.PROTECT |
| `client_scope_id` | PositiveBigIntegerField |  |
| `source_identity` | GenericIPAddressField | unique=True |
| `token_hash` | CharField | max_length=64 |
| `encrypted_token` | TextField |  |
| `enabled` | BooleanField |  |
| `receiver_ready` | BooleanField |  |
| `created_at` | DateTimeField |  |
| `last_received_at` | DateTimeField | null=True |
| `last_transport_ip` | GenericIPAddressField | null=True |
## SecureLogReceipt

Fuente: [core/access_models.py](../../core/access_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `channel` | ForeignKey | → SecureLogChannel; on_delete=models.CASCADE |
| `batch_id` | UUIDField |  |
| `digest` | CharField | max_length=64 |
| `received_at` | DateTimeField | db_index=True |
| `bytes_count` | PositiveIntegerField |  |
| `messages_count` | PositiveIntegerField |  |
| `status` | CharField | max_length=16; db_index=True |
| `encrypted_payload` | TextField | blank=True |
| `forwarded_count` | PositiveIntegerField |  |
| `inflight_index` | PositiveIntegerField | null=True |
| `attempts` | PositiveIntegerField |  |
| `attempted_at` | DateTimeField | null=True |
| `next_attempt_at` | DateTimeField | null=True; db_index=True |
| `forwarded_at` | DateTimeField | null=True |
| `error` | CharField | max_length=240; blank=True |
| `transport_version` | PositiveSmallIntegerField |  |
| `confirmed_at` | DateTimeField | null=True |
## SecureLogMessage

Fuente: [core/access_models.py](../../core/access_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `uid` | CharField | max_length=64; primary_key=True |
| `receipt` | ForeignKey | → SecureLogReceipt; on_delete=models.CASCADE |
| `position` | PositiveSmallIntegerField |  |
| `frame_digest` | CharField | max_length=64 |
| `status` | CharField | max_length=16; db_index=True |
| `attempts` | PositiveSmallIntegerField |  |
| `sent_at` | DateTimeField | null=True |
| `next_attempt_at` | DateTimeField | null=True; db_index=True |
| `processed_at` | DateTimeField | null=True |
| `indexed_at` | DateTimeField | null=True |
| `projected_at` | DateTimeField | null=True |
| `rule_level` | PositiveSmallIntegerField | null=True |
| `decoder` | CharField | max_length=120; blank=True |
| `encrypted_event` | TextField | blank=True |
| `error` | CharField | max_length=240; blank=True |
## AssistantSettings

Fuente: [core/assistant_models.py](../../core/assistant_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `enabled` | BooleanField |  |
| `url` | CharField | max_length=200 |
| `model` | CharField | max_length=100 |
| `remote` | BooleanField |  |
| `encrypted_token` | TextField | blank=True |
| `timeout` | PositiveSmallIntegerField |  |
| `context_chars` | PositiveIntegerField |  |
| `test_requested_at` | DateTimeField | null=True; blank=True |
| `tested_at` | DateTimeField | null=True; blank=True |
| `test_seconds` | FloatField | null=True; blank=True |
| `test_tokens_per_second` | FloatField | null=True; blank=True |
| `test_error` | CharField | max_length=250; blank=True |
| `updated_at` | DateTimeField |  |
| `updated_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## AssistantDraft

Fuente: [core/assistant_models.py](../../core/assistant_models.py).

Ámbito declarado: `'incident__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.CASCADE |
| `kind` | CharField | max_length=12 |
| `status` | CharField | max_length=10 |
| `model` | CharField | max_length=100; blank=True |
| `context_sha256` | CharField | max_length=64; blank=True |
| `context_chars` | PositiveIntegerField |  |
| `text` | TextField | blank=True |
| `final_text` | TextField | blank=True |
| `error` | CharField | max_length=250; blank=True |
| `seconds` | FloatField | null=True; blank=True |
| `requested_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `requested_at` | DateTimeField |  |
| `finished_at` | DateTimeField | null=True; blank=True |
| `decided_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `decided_at` | DateTimeField | null=True; blank=True |
## AuditAnchor

Fuente: [core/audit_models.py](../../core/audit_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `created_at` | DateTimeField |  |
| `event_id` | PositiveBigIntegerField |  |
| `digest` | CharField | max_length=64 |
| `event_count` | PositiveBigIntegerField |  |
| `recipient` | EmailField | blank=True |
| `status` | CharField | max_length=12 |
| `error` | CharField | max_length=240; blank=True |
| `provider_id` | CharField | max_length=180; blank=True |
## Installation

Fuente: [core/central_models.py](../../core/central_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `name` | CharField | max_length=120 |
| `licensee` | CharField | max_length=120 |
| `contact_email` | EmailField | blank=True |
| `installation_id` | UUIDField | null=True; blank=True; unique=True |
| `notes` | TextField | blank=True |
| `active` | BooleanField |  |
| `created_at` | DateTimeField |  |
| `token_hash` | CharField | max_length=64; blank=True; db_index=True |
| `token_created_at` | DateTimeField | null=True; blank=True |
| `last_report_at` | DateTimeField | null=True; blank=True |
| `last_version` | CharField | max_length=20; blank=True |
| `last_license_state` | CharField | max_length=20; blank=True |
| `last_license_id` | CharField | max_length=40; blank=True |
| `last_counts` | JSONField | blank=True |
## IssuedLicense

Fuente: [core/central_models.py](../../core/central_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `installation` | ForeignKey | → Installation; on_delete=models.CASCADE |
| `license_id` | CharField | max_length=40; unique=True |
| `license_text` | TextField |  |
| `expires` | DateField |  |
| `modules` | JSONField |  |
| `max_clients` | PositiveIntegerField |  |
| `max_tenants` | PositiveIntegerField |  |
| `issued_at` | DateTimeField |  |
| `issued_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## ChatChannel

Fuente: [core/chat_models.py](../../core/chat_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `kind` | CharField | max_length=16 |
| `enabled` | BooleanField |  |
| `enabled_at` | DateTimeField | null=True; blank=True |
| `encrypted_target` | TextField | blank=True |
| `encrypted_secret` | TextField | blank=True |
| `chat_id` | CharField | max_length=64; blank=True |
| `label` | CharField | max_length=120; blank=True |
| `last_test_at` | DateTimeField | null=True; blank=True |
| `last_test_ok` | BooleanField | null=True |
| `last_test_error` | CharField | max_length=250; blank=True |
| `updated_at` | DateTimeField |  |
## ChatNotice

Fuente: [core/chat_models.py](../../core/chat_models.py).

Ámbito declarado: `'alert__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `alert` | ForeignKey | → 'core.UrgentAlert'; on_delete=models.CASCADE |
| `channel` | ForeignKey | → ChatChannel; on_delete=models.CASCADE |
| `status` | CharField | max_length=16; db_index=True |
| `attempts` | PositiveSmallIntegerField |  |
| `next_retry_at` | DateTimeField | null=True; blank=True |
| `last_attempt_at` | DateTimeField | null=True; blank=True |
| `sent_at` | DateTimeField | null=True; blank=True |
| `provider_id` | CharField | max_length=64; blank=True |
| `delivered_to` | JSONField | blank=True |
| `last_error` | CharField | max_length=250; blank=True |
| `created_at` | DateTimeField |  |
## WhatsAppSettings

Fuente: [core/chat_models.py](../../core/chat_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | OneToOneField | → 'core.Tenant'; on_delete=models.CASCADE; null=True; blank=True |
| `phone_number_id` | CharField | max_length=20; blank=True |
| `encrypted_token` | TextField | blank=True |
| `template_name` | CharField | max_length=100 |
| `language` | CharField | max_length=8 |
| `api_version` | CharField | max_length=8 |
| `service_name` | CharField | max_length=80 |
| `display_number` | CharField | max_length=40; blank=True |
| `verified_name` | CharField | max_length=120; blank=True |
| `last_check_at` | DateTimeField | null=True; blank=True |
| `last_check_ok` | BooleanField | null=True |
| `last_check_error` | CharField | max_length=250; blank=True |
| `updated_at` | DateTimeField |  |
## CompanySettings

Fuente: [core/company_models.py](../../core/company_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | OneToOneField | → 'core.Tenant'; on_delete=models.CASCADE; null=True; blank=True |
| `name` | CharField | max_length=80 |
| `short_name` | CharField | max_length=40 |
| `product_name` | CharField | max_length=60 |
| `support_email` | EmailField |  |
| `support_phone` | CharField | max_length=30; blank=True |
| `website` | URLField | blank=True |
| `legal_footer` | CharField | max_length=300; blank=True |
| `primary_color` | CharField | max_length=7 |
| `logo_dark` | BinaryField | blank=True; null=True |
| `logo_light` | BinaryField | blank=True; null=True |
| `updated_at` | DateTimeField |  |
| `updated_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## IntegrationSetting

Fuente: [core/company_models.py](../../core/company_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `name` | CharField | max_length=60 |
| `tenant` | ForeignKey | → 'core.Tenant'; on_delete=models.CASCADE; null=True; blank=True |
| `encrypted_value` | TextField |  |
| `updated_at` | DateTimeField |  |
| `updated_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## ComplianceSnapshot

Fuente: [core/compliance_models.py](../../core/compliance_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `period_start` | DateTimeField |  |
| `period_end` | DateTimeField |  |
| `created_at` | DateTimeField |  |
| `created_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `data` | JSONField |  |
| `digest` | CharField | max_length=64 |
| `published_at` | DateTimeField | null=True; blank=True |
## ConnectivityEvent

Fuente: [core/connectivity_models.py](../../core/connectivity_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `device` | ForeignKey | → 'core.Device'; on_delete=models.SET_NULL; null=True; blank=True |
| `kind` | CharField | max_length=16 |
| `observed_at` | DateTimeField | db_index=True |
| `event_key` | CharField | max_length=64; unique=True |
## EndpointAgent

Fuente: [core/endpoint_models.py](../../core/endpoint_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `agent_id` | CharField | max_length=16; db_index=True |
| `name` | CharField | max_length=120 |
| `ip` | GenericIPAddressField | null=True; blank=True |
| `status` | CharField | max_length=10; db_index=True |
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE; null=True; blank=True |
| `site` | ForeignKey | → 'core.Site'; on_delete=models.SET_NULL; null=True; blank=True |
| `assigned_at` | DateTimeField | null=True; blank=True |
| `assigned_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `retired_at` | DateTimeField | null=True; blank=True |
| `first_seen_at` | DateTimeField |  |
| `last_seen_at` | DateTimeField |  |
| `claimed_code` | CharField | max_length=40; blank=True; db_index=True |
| `defender_seen_at` | DateTimeField | null=True; blank=True |
| `health_at` | DateTimeField | null=True; blank=True |
| `realtime_enabled` | BooleanField | null=True; blank=True |
| `realtime_changed_at` | DateTimeField | null=True; blank=True |
| `scanning_disabled_at` | DateTimeField | null=True; blank=True |
| `signature_age_days` | PositiveIntegerField | null=True; blank=True |
| `signature_version` | CharField | max_length=40; blank=True |
| `quick_scan_age_days` | PositiveIntegerField | null=True; blank=True |
| `update_failed_at` | DateTimeField | null=True; blank=True |
| `platform` | CharField | max_length=10; blank=True |
| `auth_seen_at` | DateTimeField | null=True; blank=True |
| `sca_seen_at` | DateTimeField | null=True; blank=True |
| `fim_seen_at` | DateTimeField | null=True; blank=True |
## EndpointDetection

Fuente: [core/endpoint_models.py](../../core/endpoint_models.py).

Ámbito declarado: `'client_scope_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `agent` | ForeignKey | → EndpointAgent; on_delete=models.CASCADE |
| `client_scope_id` | PositiveBigIntegerField | db_index=True |
| `detection_key` | CharField | max_length=80 |
| `observed_at` | DateTimeField | db_index=True |
| `updated_at` | DateTimeField |  |
| `threat` | CharField | max_length=200 |
| `severity` | CharField | max_length=40; blank=True |
| `category` | CharField | max_length=80; blank=True |
| `action` | CharField | max_length=12 |
| `action_name` | CharField | max_length=80; blank=True |
| `path` | CharField | max_length=400; blank=True |
| `process` | CharField | max_length=260; blank=True |
| `user` | CharField | max_length=120; blank=True |
| `review` | CharField | max_length=10; db_index=True |
| `reviewed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `reviewed_at` | DateTimeField | null=True; blank=True |
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.SET_NULL; null=True; blank=True |
## EndpointVulnerability

Fuente: [core/endpoint_models.py](../../core/endpoint_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `agent` | ForeignKey | → EndpointAgent; on_delete=models.CASCADE |
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `cve` | CharField | max_length=40 |
| `package` | CharField | max_length=200 |
| `version` | CharField | max_length=120; blank=True |
| `severity` | CharField | max_length=10; db_index=True |
| `score` | FloatField | null=True; blank=True |
| `title` | CharField | max_length=300; blank=True |
| `published_at` | DateTimeField | null=True; blank=True |
| `detected_at` | DateTimeField | null=True; blank=True |
| `first_seen_at` | DateTimeField |  |
| `last_seen_at` | DateTimeField |  |
| `resolved_at` | DateTimeField | null=True; blank=True; db_index=True |
## EndpointAccessAlert

Fuente: [core/endpoint_models.py](../../core/endpoint_models.py).

Ámbito declarado: `'client_scope_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `agent` | ForeignKey | → EndpointAgent; on_delete=models.CASCADE |
| `client_scope_id` | PositiveBigIntegerField | db_index=True |
| `source_ip` | GenericIPAddressField | null=True; blank=True |
| `source_public` | BooleanField |  |
| `group_user` | CharField | max_length=120; blank=True |
| `users` | JSONField | blank=True |
| `first_at` | DateTimeField | db_index=True |
| `last_at` | DateTimeField | db_index=True |
| `failures` | PositiveIntegerField |  |
| `correlated` | BooleanField |  |
| `locked_out_at` | DateTimeField | null=True; blank=True |
| `succeeded_at` | DateTimeField | null=True; blank=True |
| `success_user` | CharField | max_length=120; blank=True |
| `kind` | CharField | max_length=10; db_index=True |
| `updated_at` | DateTimeField |  |
| `review` | CharField | max_length=10; db_index=True |
| `reviewed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `reviewed_at` | DateTimeField | null=True; blank=True |
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.SET_NULL; null=True; blank=True |
## EndpointAccessEvent

Fuente: [core/endpoint_models.py](../../core/endpoint_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `agent` | ForeignKey | → EndpointAgent; on_delete=models.CASCADE |
| `alert` | ForeignKey | → EndpointAccessAlert; on_delete=models.CASCADE |
| `event_id` | CharField | max_length=64 |
| `observed_at` | DateTimeField | db_index=True |
## EndpointPolicy

Fuente: [core/endpoint_models.py](../../core/endpoint_models.py).

Ámbito declarado: `'client_scope_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `agent` | ForeignKey | → EndpointAgent; on_delete=models.CASCADE |
| `client_scope_id` | PositiveBigIntegerField | db_index=True |
| `policy_id` | CharField | max_length=120 |
| `name` | CharField | max_length=200; blank=True |
| `score` | PositiveSmallIntegerField | null=True; blank=True |
| `passed` | PositiveIntegerField | null=True; blank=True |
| `failed` | PositiveIntegerField | null=True; blank=True |
| `invalid` | PositiveIntegerField | null=True; blank=True |
| `total` | PositiveIntegerField | null=True; blank=True |
| `scan_id` | CharField | max_length=40; blank=True |
| `scanned_at` | DateTimeField | null=True; blank=True |
| `first_seen_at` | DateTimeField |  |
| `updated_at` | DateTimeField |  |
## EndpointPolicyCheck

Fuente: [core/endpoint_models.py](../../core/endpoint_models.py).

Ámbito declarado: `'client_scope_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `agent` | ForeignKey | → EndpointAgent; on_delete=models.CASCADE |
| `client_scope_id` | PositiveBigIntegerField | db_index=True |
| `policy_id` | CharField | max_length=120 |
| `check_id` | CharField | max_length=20 |
| `title` | CharField | max_length=300 |
| `result` | CharField | max_length=16; db_index=True |
| `previous_result` | CharField | max_length=16; blank=True |
| `description` | TextField | blank=True |
| `rationale` | TextField | blank=True |
| `remediation` | TextField | blank=True |
| `compliance` | JSONField | blank=True |
| `first_seen_at` | DateTimeField |  |
| `observed_at` | DateTimeField |  |
| `changed_at` | DateTimeField | null=True; blank=True; db_index=True |
## EndpointFileChange

Fuente: [core/endpoint_models.py](../../core/endpoint_models.py).

Ámbito declarado: `'client_scope_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `agent` | ForeignKey | → EndpointAgent; on_delete=models.CASCADE |
| `client_scope_id` | PositiveBigIntegerField | db_index=True |
| `event_id` | CharField | max_length=64 |
| `observed_at` | DateTimeField | db_index=True |
| `path` | CharField | max_length=500 |
| `value_name` | CharField | max_length=200; blank=True |
| `registry` | BooleanField |  |
| `event` | CharField | max_length=10 |
| `category` | CharField | max_length=12; db_index=True |
| `sensitive` | BooleanField | db_index=True |
| `mode` | CharField | max_length=12; blank=True |
| `changed` | JSONField | blank=True |
| `sha256` | CharField | max_length=64; blank=True |
| `actor` | CharField | max_length=120; blank=True |
| `process` | CharField | max_length=260; blank=True |
| `review` | CharField | max_length=10; db_index=True |
| `reviewed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `reviewed_at` | DateTimeField | null=True; blank=True |
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.SET_NULL; null=True; blank=True |
## EndpointPolicyException

Fuente: [core/endpoint_models.py](../../core/endpoint_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `agent` | ForeignKey | → EndpointAgent; on_delete=models.CASCADE; null=True; blank=True |
| `policy_id` | CharField | max_length=120 |
| `check_id` | CharField | max_length=20 |
| `title` | CharField | max_length=300 |
| `reason` | TextField |  |
| `compensating` | TextField | blank=True |
| `review_months` | PositiveSmallIntegerField |  |
| `status` | CharField | max_length=10; db_index=True |
| `proposed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `proposed_at` | DateTimeField |  |
| `decided_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `decided_at` | DateTimeField | null=True; blank=True |
| `decision_note` | TextField | blank=True |
| `expires_at` | DateTimeField | null=True; blank=True |
| `revoked_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `revoked_at` | DateTimeField | null=True; blank=True |
## RunbookStep

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'incident__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.CASCADE |
| `position` | PositiveSmallIntegerField |  |
| `title` | CharField | max_length=220 |
| `done` | BooleanField |  |
| `evidence` | TextField | blank=True |
| `completed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `completed_at` | DateTimeField | null=True |
## ProtectionValidation

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `network` | ForeignKey | → 'core.NetworkCoverage'; on_delete=models.SET_NULL; null=True; blank=True |
| `test_ip` | GenericIPAddressField | null=True; blank=True |
| `network_snapshot` | JSONField | blank=True |
| `configuration_fingerprint` | CharField | max_length=64; blank=True |
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE |
| `engine` | CharField | max_length=16 |
| `networks` | CharField | max_length=500 |
| `expected_signature` | CharField | max_length=240 |
| `started_at` | DateTimeField |  |
| `expires_at` | DateTimeField |  |
| `evidence` | ForeignKey | → 'core.SecurityEvidence'; on_delete=models.SET_NULL; null=True; blank=True |
| `requested_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
## ZenarmorExportRequest

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → 'core.Device'; on_delete=models.CASCADE |
| `status` | CharField | max_length=24 |
| `requested_at` | DateTimeField |  |
| `checked_at` | DateTimeField | null=True |
| `confirmed_at` | DateTimeField | null=True |
| `requested_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `note` | TextField | blank=True |
| `encrypted_previous` | TextField | blank=True |
## CustomerTask

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'incident__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.PROTECT |
| `action` | OneToOneField | → 'core.IncidentAction'; on_delete=models.SET_NULL; null=True; blank=True |
| `title` | CharField | max_length=220 |
| `instructions` | TextField |  |
| `due_at` | DateTimeField | null=True; blank=True |
| `visible` | BooleanField |  |
| `status` | CharField | max_length=16 |
| `response` | TextField | blank=True |
| `submitted_at` | DateTimeField | null=True |
| `reviewed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `review_note` | TextField | blank=True |
| `reviewed_at` | DateTimeField | null=True |
| `updated_at` | DateTimeField |  |
## CustomerTaskEntry

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'task__incident__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `task` | ForeignKey | → CustomerTask; on_delete=models.CASCADE |
| `kind` | CharField | max_length=16 |
| `status` | CharField | max_length=16 |
| `text` | TextField |  |
| `author` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `created_at` | DateTimeField |  |
## DeliverySettings

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | OneToOneField | → 'core.Tenant'; on_delete=models.CASCADE; null=True; blank=True |
| `public_key` | TextField | blank=True |
| `enabled` | BooleanField |  |
| `ack_minutes` | PositiveIntegerField |  |
| `last_signed_at` | DateTimeField | null=True; blank=True |
| `last_matched_at` | DateTimeField | null=True; blank=True |
## AdvancedReview

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE |
| `note` | TextField | max_length=2000 |
| `valid_until` | DateTimeField |  |
| `baseline` | CharField | max_length=64 |
| `created_at` | DateTimeField |  |
| `reviewed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
## MailDispatch

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `token` | UUIDField | unique=True |
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE; null=True; blank=True |
| `report` | ForeignKey | → 'core.WeeklyReport'; on_delete=models.SET_NULL; null=True; blank=True |
| `urgent` | ForeignKey | → 'core.UrgentAlert'; on_delete=models.SET_NULL; null=True; blank=True |
| `recipient` | EmailField |  |
| `kind` | CharField | max_length=16 |
| `provider_id` | CharField | max_length=180; blank=True |
| `status` | CharField | max_length=16 |
| `event_at` | DateTimeField | null=True |
| `created_at` | DateTimeField |  |
## MailEvent

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'dispatch__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `event_hash` | CharField | max_length=64; unique=True |
| `dispatch` | ForeignKey | → MailDispatch; on_delete=models.CASCADE |
| `kind` | CharField | max_length=16 |
| `occurred_at` | DateTimeField |  |
## ConfigurationArchive

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `reviewed_at` | DateTimeField | null=True; blank=True |
| `reviewed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `review_note` | TextField | blank=True |
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE |
| `created_at` | DateTimeField |  |
| `status` | CharField | max_length=16 |
| `kind` | CharField | max_length=24 |
| `sha256` | CharField | max_length=64; blank=True |
| `summary` | JSONField |  |
| `changes` | JSONField |  |
| `note` | CharField | max_length=250; blank=True |
## ReportVersion

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'report__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `report` | ForeignKey | → 'core.WeeklyReport'; on_delete=models.CASCADE |
| `number` | PositiveIntegerField |  |
| `html` | TextField |  |
| `pdf` | BinaryField |  |
| `html_sha256` | CharField | max_length=64 |
| `pdf_sha256` | CharField | max_length=64 |
| `reason` | TextField | blank=True |
| `created_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `created_at` | DateTimeField |  |
## IpReputation

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `ip` | GenericIPAddressField | unique=True |
| `listed` | BooleanField | null=True |
| `list_origins` | JSONField | blank=True |
| `list_scenarios` | JSONField | blank=True |
| `listed_range` | CharField | max_length=64; blank=True |
| `lists_checked_at` | DateTimeField | null=True; blank=True |
| `lists_expires_at` | DateTimeField | null=True; blank=True |
| `cti_found` | BooleanField | null=True |
| `reputation` | CharField | max_length=16; blank=True |
| `confidence` | CharField | max_length=16; blank=True |
| `background_noise` | CharField | max_length=16; blank=True |
| `background_noise_score` | PositiveSmallIntegerField | null=True |
| `scores` | JSONField | blank=True |
| `behaviors` | JSONField | blank=True |
| `classifications` | JSONField | blank=True |
| `false_positives` | JSONField | blank=True |
| `cti_lists` | JSONField | blank=True |
| `as_name` | CharField | max_length=200; blank=True |
| `country` | CharField | max_length=2; blank=True |
| `first_seen` | CharField | max_length=40; blank=True |
| `last_seen` | CharField | max_length=40; blank=True |
| `cti_checked_at` | DateTimeField | null=True; blank=True |
| `cti_expires_at` | DateTimeField | null=True; blank=True |
| `fetched_at` | DateTimeField |  |
## BlocklistFeed

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | OneToOneField | → 'core.Client'; on_delete=models.CASCADE |
| `enabled` | BooleanField |  |
| `stopped` | BooleanField |  |
| `stopped_at` | DateTimeField | null=True; blank=True |
| `include_lists` | BooleanField |  |
| `include_cti` | BooleanField |  |
| `include_soc_detections` | BooleanField |  |
| `include_repeat_attackers` | BooleanField |  |
| `include_soc_reputation` | BooleanField |  |
| `outbound_enabled` | BooleanField |  |
| `include_c2_detections` | BooleanField |  |
| `include_qfeeds` | BooleanField |  |
| `include_qfeeds_c2` | BooleanField |  |
| `qfeeds_preventive` | BooleanField |  |
| `preventive_max` | PositiveIntegerField |  |
| `preventive_count` | PositiveIntegerField |  |
| `preventive_fetch_at` | DateTimeField | null=True; blank=True |
| `qfeeds_dns` | BooleanField |  |
| `dns_allowlist` | TextField | blank=True |
| `dns_count` | PositiveIntegerField |  |
| `dns_resolver` | BooleanField |  |
| `dns_fetch_at` | DateTimeField | null=True; blank=True |
| `outbound_entries` | JSONField | blank=True |
| `fetch_sources` | JSONField | blank=True |
| `allowlist` | TextField | blank=True |
| `max_entries` | PositiveIntegerField |  |
| `token_hash` | CharField | max_length=64; blank=True |
| `encrypted_token` | TextField | blank=True |
| `previous_token_hash` | CharField | max_length=64; blank=True |
| `token_rotated_at` | DateTimeField | null=True; blank=True |
| `previous_token_fetch_at` | DateTimeField | null=True; blank=True |
| `entries` | JSONField | blank=True |
| `generated_at` | DateTimeField | null=True; blank=True |
| `last_fetch_at` | DateTimeField | null=True; blank=True |
| `observation` | JSONField | blank=True |
| `updated_at` | DateTimeField |  |
## UnifiBlocklistBinding

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE |
| `direction` | CharField | max_length=8 |
| `site_id` | CharField | max_length=36 |
| `list_id` | CharField | max_length=36 |
| `list_name` | CharField | max_length=240 |
| `item_format` | CharField | max_length=8 |
| `enabled` | BooleanField |  |
| `pushed_fingerprint` | CharField | max_length=64; blank=True |
| `pushed_count` | PositiveIntegerField |  |
| `policies` | JSONField | blank=True |
| `policies_enabled` | BooleanField |  |
| `policies_enabled_at` | DateTimeField | null=True; blank=True |
| `synced_at` | DateTimeField | null=True; blank=True |
| `error` | CharField | max_length=240; blank=True |
| `error_at` | DateTimeField | null=True; blank=True |
| `created_at` | DateTimeField |  |
## ManualBlock

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE; null=True; blank=True |
| `network` | CharField | max_length=64 |
| `direction` | CharField | max_length=8 |
| `reason` | CharField | max_length=300 |
| `created_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `created_at` | DateTimeField |  |
| `expires_at` | DateTimeField |  |
| `revoked_at` | DateTimeField | null=True; blank=True |
| `revoked_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## CrowdsecBlocklist

Fuente: [core/improvement_models.py](../../core/improvement_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `blocklist_id` | CharField | max_length=40; unique=True |
| `name` | CharField | max_length=200 |
| `label` | CharField | max_length=200; blank=True |
| `description` | CharField | max_length=500; blank=True |
| `pricing_tier` | CharField | max_length=16; blank=True |
| `source` | CharField | max_length=16; blank=True |
| `categories` | JSONField | blank=True |
| `size` | PositiveIntegerField |  |
| `false_positives` | PositiveIntegerField |  |
| `top_scenarios` | JSONField | blank=True |
| `subscribed` | BooleanField |  |
| `subscribed_by` | CharField | max_length=16; blank=True |
| `pending_action` | CharField | max_length=16; blank=True |
| `requested_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `access` | CharField | max_length=16 |
| `hits` | PositiveIntegerField |  |
| `new_hits` | PositiveIntegerField |  |
| `allowed_hits` | PositiveIntegerField |  |
| `clients` | PositiveIntegerField |  |
| `method` | CharField | max_length=8; blank=True |
| `sample` | PositiveIntegerField |  |
| `score` | FloatField |  |
| `evaluated_at` | DateTimeField | null=True; blank=True |
| `seen_at` | DateTimeField |  |
| `error` | CharField | max_length=240; blank=True |
## LicenseState

Fuente: [core/license_models.py](../../core/license_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `installation_id` | UUIDField |  |
| `license_text` | TextField | blank=True |
| `uploaded_at` | DateTimeField | null=True; blank=True |
| `uploaded_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## M365App

Fuente: [core/m365_models.py](../../core/m365_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | OneToOneField | → 'core.Tenant'; on_delete=models.CASCADE |
| `client_id` | CharField | max_length=36 |
| `encrypted_secret` | TextField | blank=True |
| `secret_expires` | DateField | null=True; blank=True |
| `updated_at` | DateTimeField |  |
| `updated_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## M365Connection

Fuente: [core/m365_models.py](../../core/m365_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | OneToOneField | → 'core.Client'; on_delete=models.CASCADE |
| `ms_tenant_id` | UUIDField | null=True; blank=True; unique=True |
| `status` | CharField | max_length=10 |
| `consent_nonce` | CharField | max_length=40; blank=True |
| `assigned_at` | DateTimeField | null=True; blank=True |
| `subscribed_at` | DateTimeField | null=True; blank=True |
| `cursors` | JSONField | blank=True |
| `state` | JSONField | blank=True |
| `last_ok_at` | DateTimeField | null=True; blank=True |
| `last_error` | CharField | max_length=240; blank=True |
| `created_at` | DateTimeField |  |
## M365Detection

Fuente: [core/m365_models.py](../../core/m365_models.py).

Ámbito declarado: `'client_scope_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `connection` | ForeignKey | → M365Connection; on_delete=models.CASCADE |
| `client_scope_id` | PositiveBigIntegerField | db_index=True |
| `detection_key` | CharField | max_length=120 |
| `kind` | CharField | max_length=20 |
| `severity` | CharField | max_length=8 |
| `observed_at` | DateTimeField | db_index=True |
| `user` | CharField | max_length=254; blank=True |
| `ip` | GenericIPAddressField | null=True; blank=True |
| `country` | CharField | max_length=2; blank=True |
| `details` | JSONField | blank=True |
| `review` | CharField | max_length=10; db_index=True |
| `reviewed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `reviewed_at` | DateTimeField | null=True; blank=True |
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.SET_NULL; null=True; blank=True |
| `created_at` | DateTimeField |  |
## Client

Fuente: [core/models.py](../../core/models.py).

Ámbito declarado: `'pk'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `name` | CharField | max_length=180 |
| `code` | SlugField | max_length=50; unique=True |
| `tenant` | ForeignKey | → 'core.Tenant'; on_delete=models.PROTECT |
| `contact_email` | EmailField | blank=True |
| `report_email` | EmailField | blank=True |
| `weekly_reports_enabled` | BooleanField |  |
| `customer_live_map_enabled` | BooleanField |  |
| `customer_endpoints_enabled` | BooleanField |  |
| `customer_m365_enabled` | BooleanField |  |
| `customer_portal_detail_enabled` | BooleanField |  |
| `urgent_email` | EmailField | blank=True |
| `urgent_alerts_enabled` | BooleanField |  |
| `urgent_availability_enabled` | BooleanField |  |
| `task_notices_enabled` | BooleanField |  |
| `task_email` | EmailField | blank=True |
| `monthly_reports_enabled` | BooleanField |  |
| `monthly_email` | EmailField | blank=True |
| `vulnerability_notices_enabled` | BooleanField |  |
| `vulnerability_email` | EmailField | blank=True |
| `active` | BooleanField |  |
| `notes` | TextField | blank=True |
| `created_at` | DateTimeField |  |
## WeeklyReport

Fuente: [core/models.py](../../core/models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `coverage` | JSONField |  |
| `client` | ForeignKey | → Client; on_delete=models.CASCADE |
| `week_start` | DateField |  |
| `sources` | JSONField |  |
| `wazuh_alert_count` | PositiveIntegerField |  |
| `security_count` | PositiveIntegerField |  |
| `availability_count` | PositiveIntegerField |  |
| `other_high_count` | PositiveIntegerField |  |
| `allowed_count` | PositiveIntegerField |  |
| `blocked_count` | PositiveIntegerField |  |
| `notable_alerts` | JSONField |  |
| `findings` | JSONField |  |
| `details_limited` | BooleanField |  |
| `collected_at` | DateTimeField |  |
| `sent_at` | DateTimeField | null=True; blank=True |
| `sent_to` | EmailField | blank=True |
| `provider_message_id` | CharField | max_length=180; blank=True |
| `last_send_error` | CharField | max_length=250; blank=True |
## MailSettings

Fuente: [core/models.py](../../core/models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | OneToOneField | → 'core.Tenant'; on_delete=models.CASCADE; null=True; blank=True |
| `region` | CharField | max_length=10 |
| `encrypted_api_key` | TextField | blank=True |
| `from_email` | EmailField |  |
| `reply_to_email` | EmailField | blank=True |
| `report_copy_email` | EmailField | blank=True |
| `public_reports_url` | URLField | max_length=255; blank=True |
| `public_reports_verified` | BooleanField |  |
| `enabled` | BooleanField |  |
| `last_tested_at` | DateTimeField | null=True; blank=True |
| `last_test_ok` | BooleanField |  |
| `updated_at` | DateTimeField |  |
## ReportShare

Fuente: [core/models.py](../../core/models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `report` | OneToOneField | → WeeklyReport; on_delete=models.CASCADE |
| `nonce` | UUIDField | unique=True |
| `expires_at` | DateTimeField |  |
| `revoked` | BooleanField |  |
## UrgentMonitorCursor

Fuente: [core/models.py](../../core/models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `last_checked_at` | DateTimeField |  |
| `checkpoint` | JSONField | blank=True |
## SourceOwnership

Fuente: [core/models.py](../../core/models.py).

Ámbito declarado: `'client_scope_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `source` | GenericIPAddressField | db_index=True |
| `client_scope_id` | PositiveBigIntegerField | null=True; db_index=True |
| `valid_from` | DateTimeField |  |
| `valid_until` | DateTimeField | null=True; blank=True |
## UrgentAlert

Fuente: [core/models.py](../../core/models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `interpretation` | JSONField | blank=True |
| `acknowledged_at` | DateTimeField | null=True; blank=True |
| `acknowledged_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `client` | ForeignKey | → Client; on_delete=models.CASCADE |
| `event_uid` | CharField | max_length=64; unique=True |
| `fingerprint` | CharField | max_length=64; db_index=True |
| `kind` | CharField | max_length=24 |
| `status` | CharField | max_length=16; db_index=True |
| `observed_at` | DateTimeField |  |
| `created_at` | DateTimeField |  |
| `source_ip` | GenericIPAddressField | null=True; blank=True |
| `external_ip` | GenericIPAddressField | null=True; blank=True |
| `destination_ip` | GenericIPAddressField | null=True; blank=True |
| `destination_port` | CharField | max_length=16; blank=True |
| `site_name` | CharField | max_length=160; blank=True |
| `asset_name` | CharField | max_length=160; blank=True |
| `signature` | CharField | max_length=240; blank=True |
| `action` | CharField | max_length=32; blank=True |
| `rule_level` | PositiveSmallIntegerField |  |
| `recipient` | EmailField |  |
| `attempts` | PositiveSmallIntegerField |  |
| `next_retry_at` | DateTimeField | null=True; blank=True |
| `last_attempt_at` | DateTimeField | null=True; blank=True |
| `sent_at` | DateTimeField | null=True; blank=True |
| `provider_message_id` | CharField | max_length=180; blank=True |
| `last_error` | CharField | max_length=250; blank=True |
## Site

Fuente: [core/models.py](../../core/models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → Client; on_delete=models.PROTECT |
| `name` | CharField | max_length=160 |
| `code` | SlugField | max_length=50 |
| `address` | CharField | max_length=250; blank=True |
| `notes` | TextField | blank=True |
| `active` | BooleanField |  |
## Device

Fuente: [core/models.py](../../core/models.py).

Ámbito declarado: `'site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `site` | ForeignKey | → Site; on_delete=models.PROTECT |
| `name` | CharField | max_length=160 |
| `vendor` | CharField | max_length=20 |
| `model` | CharField | max_length=120; blank=True |
| `software_version` | CharField | max_length=120; blank=True |
| `vulnerability_product` | CharField | max_length=120; blank=True |
| `management_method` | CharField | max_length=16 |
| `log_method` | CharField | max_length=16 |
| `zenarmor_edition` | CharField | max_length=120; blank=True |
| `zenarmor_enabled` | BooleanField |  |
| `zenarmor_version` | CharField | max_length=120; blank=True |
| `management_address` | CharField | max_length=255; blank=True |
| `ssh_username` | CharField | max_length=120; blank=True |
| `serial_number` | CharField | max_length=120; blank=True |
| `inventory_checked_at` | DateTimeField | null=True; blank=True |
| `inventory_metadata` | JSONField | blank=True |
| `wazuh_identifier` | CharField | max_length=160; blank=True |
| `integration` | CharField | max_length=20 |
| `notes` | TextField | blank=True |
| `active` | BooleanField |  |
## UnifiCloudConnection

Fuente: [core/models.py](../../core/models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → Device; on_delete=models.CASCADE |
| `encrypted_api_key` | TextField |  |
| `remote_site_id` | CharField | max_length=160; blank=True |
| `remote_host_id` | CharField | max_length=200; blank=True |
| `remote_site_name` | CharField | max_length=200; blank=True |
| `last_checked_at` | DateTimeField | null=True; blank=True |
| `last_ok` | BooleanField |  |
## OpnsenseConnection

Fuente: [core/models.py](../../core/models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → Device; on_delete=models.CASCADE |
| `api_url` | URLField | max_length=255 |
| `encrypted_api_key` | TextField |  |
| `encrypted_api_secret` | TextField |  |
| `ca_certificate` | TextField | blank=True |
| `last_checked_at` | DateTimeField | null=True; blank=True |
| `last_ok` | BooleanField |  |
## HillstoneConnection

Fuente: [core/models.py](../../core/models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → Device; on_delete=models.CASCADE |
| `api_url` | URLField | max_length=255 |
| `username` | CharField | max_length=120 |
| `encrypted_password` | TextField |  |
| `ca_certificate` | TextField | blank=True |
| `last_checked_at` | DateTimeField | null=True; blank=True |
| `last_ok` | BooleanField |  |
## GdmsConnection

Fuente: [core/models.py](../../core/models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → Device; on_delete=models.CASCADE |
| `client_scope_id` | PositiveBigIntegerField |  |
| `region` | CharField | max_length=2 |
| `app_id` | CharField | max_length=120 |
| `encrypted_secret` | TextField |  |
| `restricted` | BooleanField |  |
| `username` | CharField | max_length=254; blank=True |
| `encrypted_password` | TextField | blank=True |
| `last_checked_at` | DateTimeField | null=True; blank=True |
| `last_ok` | BooleanField |  |
## SshConnection

Fuente: [core/models.py](../../core/models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → Device; on_delete=models.CASCADE |
| `hostname` | CharField | max_length=253 |
| `port` | PositiveIntegerField |  |
| `username` | CharField | max_length=120 |
| `encrypted_password` | TextField |  |
| `host_key_type` | CharField | max_length=80 |
| `host_key_base64` | TextField |  |
| `fingerprint` | CharField | max_length=80 |
| `last_checked_at` | DateTimeField | null=True; blank=True |
| `last_ok` | BooleanField |  |
## ExportConfiguration

Fuente: [core/models.py](../../core/models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → Device; on_delete=models.CASCADE |
| `destination` | GenericIPAddressField |  |
| `port` | PositiveIntegerField |  |
| `source_ip` | GenericIPAddressField | null=True; blank=True |
| `receiver_ready` | BooleanField |  |
| `status` | CharField | max_length=16 |
| `remote_identifier` | CharField | max_length=160; blank=True |
| `last_error` | TextField | blank=True |
| `configured_at` | DateTimeField | null=True; blank=True |
| `last_attempt_at` | DateTimeField | null=True; blank=True |
## FirewallOnboarding

Fuente: [core/models.py](../../core/models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → Device; on_delete=models.CASCADE |
| `method` | CharField | max_length=12 |
| `step` | PositiveSmallIntegerField |  |
| `verification_started_at` | DateTimeField | null=True; blank=True |
| `checked_at` | DateTimeField | null=True; blank=True |
| `verified_at` | DateTimeField | null=True; blank=True |
| `event_at` | DateTimeField | null=True; blank=True |
| `event_decoder` | CharField | max_length=120; blank=True |
| `event_rule` | CharField | max_length=24; blank=True |
| `zenarmor_event_at` | DateTimeField | null=True; blank=True |
| `verification_error` | CharField | max_length=250; blank=True |
| `created_at` | DateTimeField |  |
## Incident

Fuente: [core/models.py](../../core/models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `episode_key` | CharField | max_length=64; blank=True; db_index=True |
| `fingerprint` | CharField | max_length=96; blank=True; db_index=True |
| `occurrence_count` | PositiveIntegerField |  |
| `last_seen_at` | DateTimeField | null=True; blank=True |
| `recommendation` | TextField | blank=True |
| `client` | ForeignKey | → Client; on_delete=models.PROTECT |
| `site` | ForeignKey | → Site; on_delete=models.PROTECT; null=True; blank=True |
| `device` | ForeignKey | → Device; on_delete=models.PROTECT; null=True; blank=True |
| `title` | CharField | max_length=220 |
| `description` | TextField |  |
| `severity` | CharField | max_length=12 |
| `status` | CharField | max_length=16 |
| `owner` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `observed_at` | DateTimeField |  |
| `resolved_at` | DateTimeField | null=True; blank=True |
| `wazuh_alert_id` | CharField | max_length=180; blank=True |
| `actions` | TextField | blank=True |
| `acknowledged_at` | DateTimeField | null=True; blank=True |
| `investigated_at` | DateTimeField | null=True; blank=True |
| `sla_breaches` | JSONField | blank=True |
| `sla_waiting_since` | DateTimeField | null=True; blank=True |
| `sla_waited_seconds` | PositiveIntegerField |  |
| `sla_waited_work_minutes` | PositiveIntegerField |  |
| `created_at` | DateTimeField |  |
| `updated_at` | DateTimeField |  |
## MonthlyReport

Fuente: [core/monthly_models.py](../../core/monthly_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `month` | DateField |  |
| `soc_summary` | TextField | blank=True |
| `published_at` | DateTimeField | null=True; blank=True |
| `published_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `send_status` | CharField | max_length=12; blank=True |
| `send_error` | CharField | max_length=240; blank=True |
| `sent_to` | EmailField | blank=True |
| `provider_id` | CharField | max_length=180; blank=True |
| `attempted_at` | DateTimeField | null=True; blank=True |
| `sent_at` | DateTimeField | null=True; blank=True |
## MonthlyReportVersion

Fuente: [core/monthly_models.py](../../core/monthly_models.py).

Ámbito declarado: `'report__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `report` | ForeignKey | → MonthlyReport; on_delete=models.CASCADE |
| `number` | PositiveIntegerField |  |
| `html` | TextField |  |
| `pdf` | BinaryField |  |
| `html_sha256` | CharField | max_length=64 |
| `pdf_sha256` | CharField | max_length=64 |
| `reason` | TextField | blank=True |
| `created_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `created_at` | DateTimeField |  |
## MonthlyReportShare

Fuente: [core/monthly_models.py](../../core/monthly_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `report` | OneToOneField | → MonthlyReport; on_delete=models.CASCADE |
| `nonce` | UUIDField | unique=True |
| `expires_at` | DateTimeField |  |
| `revoked` | BooleanField |  |
## NetworkCheck

Fuente: [core/network_models.py](../../core/network_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → 'core.Device'; on_delete=models.CASCADE |
| `checked_at` | DateTimeField | null=True |
| `last_success_at` | DateTimeField | null=True |
| `status` | CharField | max_length=16 |
## NetworkCoverage

Fuente: [core/network_models.py](../../core/network_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE |
| `remote_id` | CharField | max_length=120 |
| `name` | CharField | max_length=180 |
| `interface` | CharField | max_length=120; blank=True |
| `physical_interface` | CharField | max_length=120; blank=True |
| `cidrs` | JSONField |  |
| `role` | CharField | max_length=20 |
| `enabled` | BooleanField | null=True |
| `inspection_selected` | BooleanField | null=True |
| `present` | BooleanField |  |
| `last_seen_at` | DateTimeField |  |
| `scope` | CharField | max_length=16 |
| `require_ips` | BooleanField |  |
| `require_zenarmor` | BooleanField |  |
| `review_note` | TextField | blank=True |
| `review_until` | DateTimeField | null=True; blank=True |
| `updated_at` | DateTimeField |  |
## CustomerNotice

Fuente: [core/notice_models.py](../../core/notice_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `task` | ForeignKey | → 'core.CustomerTask'; on_delete=models.CASCADE |
| `kind` | CharField | max_length=16 |
| `recipient` | EmailField |  |
| `status` | CharField | max_length=16 |
| `error` | CharField | max_length=240; blank=True |
| `provider_id` | CharField | max_length=180; blank=True |
| `created_at` | DateTimeField |  |
| `attempted_at` | DateTimeField | null=True |
| `sent_at` | DateTimeField | null=True |
## OnCallSettings

Fuente: [core/oncall_models.py](../../core/oncall_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | OneToOneField | → 'core.Tenant'; on_delete=models.CASCADE; null=True; blank=True |
| `enabled` | BooleanField |  |
| `mode` | CharField | max_length=8 |
| `first_minutes` | PositiveSmallIntegerField |  |
| `next_minutes` | PositiveSmallIntegerField |  |
| `updated_at` | DateTimeField |  |
| `updated_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## OnCallShift

Fuente: [core/oncall_models.py](../../core/oncall_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | ForeignKey | → 'core.Tenant'; on_delete=models.CASCADE |
| `user` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.CASCADE |
| `role` | CharField | max_length=8 |
| `starts_at` | DateTimeField |  |
| `ends_at` | DateTimeField |  |
| `note` | CharField | max_length=150; blank=True |
| `created_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `created_at` | DateTimeField |  |
## OnCallContact

Fuente: [core/oncall_models.py](../../core/oncall_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `user` | OneToOneField | → settings.AUTH_USER_MODEL; on_delete=models.CASCADE |
| `encrypted_telegram` | TextField | blank=True |
| `email` | EmailField | blank=True |
| `tested_at` | DateTimeField | null=True; blank=True |
| `test_error` | CharField | max_length=250; blank=True |
| `updated_at` | DateTimeField |  |
## AlertOnCall

Fuente: [core/oncall_models.py](../../core/oncall_models.py).

Ámbito declarado: `'alert__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `alert` | OneToOneField | → 'core.UrgentAlert'; on_delete=models.CASCADE |
| `primary` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `backup` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `primary_name` | CharField | max_length=150; blank=True |
| `backup_name` | CharField | max_length=150; blank=True |
| `created_at` | DateTimeField |  |
## OnCallPage

Fuente: [core/oncall_models.py](../../core/oncall_models.py).

Ámbito declarado: `'record__alert__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `record` | ForeignKey | → AlertOnCall; on_delete=models.CASCADE |
| `user` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `level` | PositiveSmallIntegerField |  |
| `channel` | CharField | max_length=10 |
| `status` | CharField | max_length=10 |
| `error` | CharField | max_length=250; blank=True |
| `created_at` | DateTimeField |  |
## IncidentAction

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'incident__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.PROTECT |
| `title` | CharField | max_length=240 |
| `description` | TextField | blank=True |
| `owner` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `responsible_party` | CharField | max_length=16 |
| `due_at` | DateTimeField | null=True; blank=True |
| `status` | CharField | max_length=20 |
| `resolution` | TextField | blank=True |
| `completed_at` | DateTimeField | null=True; blank=True |
| `created_at` | DateTimeField |  |
| `updated_at` | DateTimeField |  |
## ProtectionPolicy

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → 'core.Device'; on_delete=models.CASCADE |
| `require_ips` | BooleanField |  |
| `require_zenarmor` | BooleanField |  |
| `require_clamav` | BooleanField |  |
| `notes` | TextField | blank=True |
| `updated_at` | DateTimeField |  |
## ExposureCheck

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → 'core.Device'; on_delete=models.CASCADE |
| `external_interfaces` | JSONField | blank=True |
| `checked_at` | DateTimeField | null=True |
| `last_success_at` | DateTimeField | null=True |
| `requested_at` | DateTimeField | null=True |
| `status` | CharField | max_length=20 |
| `coverage` | JSONField |  |
| `notes` | TextField | blank=True |
## ExposureFinding

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE |
| `section` | CharField | max_length=20 |
| `remote_id` | CharField | max_length=180 |
| `kind` | CharField | max_length=30 |
| `title` | CharField | max_length=240 |
| `severity` | CharField | max_length=12 |
| `evidence` | JSONField |  |
| `recommendation` | TextField |  |
| `fingerprint` | CharField | max_length=64 |
| `history` | JSONField |  |
| `present` | BooleanField |  |
| `first_seen_at` | DateTimeField |  |
| `last_seen_at` | DateTimeField |  |
| `removed_at` | DateTimeField | null=True |
| `review` | CharField | max_length=20 |
| `review_note` | TextField | blank=True |
| `review_until` | DateTimeField | null=True |
| `reviewed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `reviewed_at` | DateTimeField | null=True |
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.SET_NULL; null=True; blank=True |
## StaffAccess

Fuente: [core/operations_models.py](../../core/operations_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `user` | OneToOneField | → settings.AUTH_USER_MODEL; on_delete=models.CASCADE |
| `clients` | ManyToManyField | → 'core.Client'; blank=True |
| `role` | CharField | max_length=16 |
| `all_clients` | BooleanField |  |
| `tenant` | ForeignKey | → 'core.Tenant'; on_delete=models.PROTECT |
## MfaProfile

Fuente: [core/operations_models.py](../../core/operations_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `user` | OneToOneField | → settings.AUTH_USER_MODEL; on_delete=models.CASCADE |
| `encrypted_secret` | TextField | blank=True |
| `enabled` | BooleanField |  |
| `last_counter` | BigIntegerField |  |
| `recovery_hashes` | JSONField |  |
| `version` | PositiveIntegerField |  |
| `updated_at` | DateTimeField |  |
## AuthAttempt

Fuente: [core/operations_models.py](../../core/operations_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `identifier` | CharField | max_length=64; db_index=True |
| `occurred_at` | DateTimeField | db_index=True |
## AuditEvent

Fuente: [core/operations_models.py](../../core/operations_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `actor` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `actor_name` | CharField | max_length=150; blank=True |
| `action` | CharField | max_length=100 |
| `object_type` | CharField | max_length=80; blank=True |
| `object_id` | CharField | max_length=80; blank=True |
| `details` | JSONField |  |
| `previous_hash` | CharField | max_length=64; blank=True |
| `digest` | CharField | max_length=64 |
| `tenant` | ForeignKey | → 'core.Tenant'; on_delete=models.SET_NULL; null=True; blank=True |
| `created_at` | DateTimeField |  |
## DeviceHealth

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → 'core.Device'; on_delete=models.CASCADE |
| `api_ok` | BooleanField | null=True |
| `checked_at` | DateTimeField | null=True |
| `protection_checked_at` | DateTimeField | null=True |
| `api_error` | CharField | max_length=240; blank=True |
| `certificate_expires` | DateTimeField | null=True |
| `engines` | JSONField |  |
| `issues` | JSONField |  |
| `inventory_checked_at` | DateTimeField | null=True |
| `expected_silence_minutes` | PositiveIntegerField |  |
| `maintenance_until` | DateTimeField | null=True; blank=True |
| `maintenance_reason` | CharField | max_length=200; blank=True |
| `status` | CharField | max_length=24 |
| `last_log_at` | DateTimeField | null=True |
| `security_verified_at` | DateTimeField | null=True |
| `security_evidence_uid` | CharField | max_length=64; blank=True |
| `updated_at` | DateTimeField |  |
## DeviceFeed

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE |
| `kind` | CharField | max_length=16 |
| `first_seen_at` | DateTimeField | null=True |
| `last_seen_at` | DateTimeField | null=True |
| `security_at` | DateTimeField | null=True |
| `event_count` | PositiveBigIntegerField |  |
## FeedBucket

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE |
| `kind` | CharField | max_length=16 |
| `hour` | DateTimeField |  |
| `event_count` | PositiveIntegerField |  |
## Asset

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `identified_at` | DateTimeField | null=True; blank=True |
| `identity_conflict` | BooleanField |  |
| `identity_history` | JSONField | blank=True |
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE |
| `ip` | GenericIPAddressField |  |
| `name` | CharField | max_length=160; blank=True |
| `discovered_name` | CharField | max_length=160; blank=True |
| `mac` | CharField | max_length=32; blank=True |
| `vlan` | CharField | max_length=40; blank=True |
| `critical` | BooleanField |  |
| `function` | CharField | max_length=160; blank=True |
| `owner_contact` | CharField | max_length=160; blank=True |
| `source` | CharField | max_length=24 |
| `first_seen_at` | DateTimeField |  |
| `last_seen_at` | DateTimeField |  |
## SecurityEvidence

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'client_scope_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `interpretation` | JSONField | blank=True |
| `client_scope_id` | PositiveBigIntegerField | null=True; db_index=True |
| `wazuh_published_at` | DateTimeField | null=True |
| `flow` | JSONField | blank=True |
| `identity` | JSONField | blank=True |
| `geography` | JSONField | blank=True |
| `uid` | CharField | max_length=64; primary_key=True |
| `device` | ForeignKey | → 'core.Device'; on_delete=models.PROTECT |
| `asset` | ForeignKey | → Asset; on_delete=models.SET_NULL; null=True; blank=True |
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.SET_NULL; null=True; blank=True |
| `observed_at` | DateTimeField | db_index=True |
| `engine` | CharField | max_length=16 |
| `category` | CharField | max_length=80; blank=True |
| `signature` | CharField | max_length=240 |
| `action` | CharField | max_length=24 |
| `source_ip` | GenericIPAddressField | null=True |
| `destination_ip` | GenericIPAddressField | null=True |
| `destination_port` | CharField | max_length=16; blank=True |
| `level` | PositiveSmallIntegerField |  |
| `wazuh_id` | CharField | max_length=180; blank=True |
| `recommendation` | TextField | blank=True |
## AttributionCatalog

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | OneToOneField | → 'core.Device'; on_delete=models.CASCADE |
| `checked_at` | DateTimeField | null=True |
| `last_success_at` | DateTimeField | null=True |
| `status` | CharField | max_length=16 |
| `data` | JSONField | blank=True |
| `fingerprint` | CharField | max_length=64; blank=True |
## IncidentUpdate

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'incident__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.CASCADE |
| `author` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `text` | TextField |  |
| `created_at` | DateTimeField |  |
## OperationalIssue

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE; null=True; blank=True |
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE; null=True; blank=True |
| `key` | CharField | max_length=120; unique=True |
| `title` | CharField | max_length=240 |
| `severity` | CharField | max_length=16 |
| `details` | TextField | blank=True |
| `active` | BooleanField |  |
| `opened_at` | DateTimeField |  |
| `checked_at` | DateTimeField |  |
| `resolved_at` | DateTimeField | null=True |
| `notified_at` | DateTimeField | null=True |
## WorkerState

Fuente: [core/operations_models.py](../../core/operations_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `name` | CharField | max_length=80; primary_key=True |
| `inode` | CharField | max_length=80; blank=True |
| `offset` | PositiveBigIntegerField |  |
| `last_run_at` | DateTimeField | null=True |
| `last_success_at` | DateTimeField | null=True |
| `error` | CharField | max_length=240; blank=True |
| `details` | JSONField |  |
## WazuhNodeReport

Fuente: [core/operations_models.py](../../core/operations_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `received_at` | DateTimeField | db_index=True |
| `issued_at` | DateTimeField | null=True |
| `ok` | BooleanField |  |
| `rejected` | CharField | max_length=240; blank=True |
| `actions` | JSONField |  |
## ChangePlan

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | ForeignKey | → 'core.Device'; on_delete=models.PROTECT |
| `template` | CharField | max_length=32 |
| `template_version` | CharField | max_length=16 |
| `title` | CharField | max_length=240 |
| `parameters` | JSONField |  |
| `preview` | JSONField |  |
| `status` | CharField | max_length=32 |
| `encrypted_backup` | TextField | blank=True |
| `remote_objects` | JSONField |  |
| `baseline_hash` | CharField | max_length=64; blank=True |
| `requested_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `approved_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `created_at` | DateTimeField |  |
| `updated_at` | DateTimeField |  |
| `result` | CharField | max_length=240; blank=True |
| `rollback_revision` | CharField | max_length=80; blank=True |
| `confirmation_deadline` | DateTimeField | null=True |
## VpnPeer

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `site` | OneToOneField | → 'core.Site'; on_delete=models.PROTECT |
| `address` | GenericIPAddressField | unique=True |
| `public_key` | CharField | max_length=64; unique=True |
| `encrypted_private_key` | TextField |  |
| `encrypted_preshared_key` | TextField |  |
| `enabled` | BooleanField |  |
| `status` | CharField | max_length=24 |
| `handshake_at` | DateTimeField | null=True |
| `transport` | JSONField | blank=True |
| `created_at` | DateTimeField |  |
## RecoverySettings

Fuente: [core/operations_models.py](../../core/operations_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `transport` | CharField | max_length=16 |
| `vm_backup` | JSONField | blank=True |
| `hostname` | CharField | max_length=253; blank=True |
| `port` | PositiveIntegerField |  |
| `username` | CharField | max_length=120; blank=True |
| `encrypted_password` | TextField | blank=True |
| `host_key_type` | CharField | max_length=80; blank=True |
| `host_key_base64` | TextField | blank=True |
| `fingerprint` | CharField | max_length=100; blank=True |
| `remote_path` | CharField | max_length=255; blank=True |
| `enabled` | BooleanField |  |
| `verified` | BooleanField |  |
| `retention_days` | PositiveIntegerField |  |
| `evidence_days` | PositiveIntegerField |  |
| `operational_email` | EmailField |  |
| `notify_enabled` | BooleanField |  |
## BackupRun

Fuente: [core/operations_models.py](../../core/operations_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `created_at` | DateTimeField |  |
| `status` | CharField | max_length=24 |
| `filename` | CharField | max_length=180; blank=True |
| `sha256` | CharField | max_length=64; blank=True |
| `size` | PositiveBigIntegerField |  |
| `external_verified` | BooleanField |  |
| `restore_tested_at` | DateTimeField | null=True |
| `details` | JSONField |  |
| `error` | CharField | max_length=240; blank=True |
## CustomerPublication

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `title` | CharField | max_length=220 |
| `summary` | TextField |  |
| `next_steps` | TextField | blank=True |
| `status` | CharField | max_length=20 |
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.SET_NULL; null=True; blank=True |
| `weekly_report` | ForeignKey | → 'core.WeeklyReport'; on_delete=models.SET_NULL; null=True; blank=True |
| `visible` | BooleanField |  |
| `created_at` | DateTimeField |  |
| `updated_at` | DateTimeField |  |
## DeviceObservation

Fuente: [core/operations_models.py](../../core/operations_models.py).

Ámbito declarado: `'device__site__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE |
| `observed_at` | DateTimeField |  |
| `snapshot` | JSONField |  |
| `changes` | JSONField |  |
## SecurityPlan

Fuente: [core/plan_models.py](../../core/plan_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | OneToOneField | → 'core.Client'; on_delete=models.CASCADE |
| `analyst` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `summary` | TextField | blank=True; max_length=1500 |
| `review_months` | PositiveSmallIntegerField |  |
| `next_review` | DateField | null=True; blank=True |
| `published` | BooleanField |  |
| `updated_at` | DateTimeField |  |
| `updated_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## PlanItem

Fuente: [core/plan_models.py](../../core/plan_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `title` | CharField | max_length=200 |
| `detail` | TextField | blank=True; max_length=2000 |
| `internal_note` | TextField | blank=True; max_length=2000 |
| `measure` | CharField | max_length=24; blank=True |
| `owner` | CharField | max_length=16 |
| `owner_name` | CharField | max_length=120; blank=True |
| `priority` | CharField | max_length=8 |
| `due_date` | DateField | null=True; blank=True |
| `status` | CharField | max_length=16 |
| `visible` | BooleanField |  |
| `created_at` | DateTimeField |  |
| `created_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `updated_at` | DateTimeField |  |
| `completed_at` | DateTimeField | null=True; blank=True |
## PlanItemChange

Fuente: [core/plan_models.py](../../core/plan_models.py).

Ámbito declarado: `'item__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `item` | ForeignKey | → PlanItem; on_delete=models.CASCADE |
| `at` | DateTimeField |  |
| `author` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `text` | CharField | max_length=600 |
| `note` | TextField | blank=True; max_length=2000 |
## PlanReview

Fuente: [core/plan_models.py](../../core/plan_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `reviewed_at` | DateTimeField |  |
| `reviewer` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `reviewer_name` | CharField | max_length=150; blank=True |
| `summary` | TextField | max_length=3000 |
| `internal_note` | TextField | blank=True; max_length=3000 |
| `snapshot` | JSONField |  |
| `next_review` | DateField | null=True; blank=True |
## PolicyProposal

Fuente: [core/policy_models.py](../../core/policy_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE; null=True; blank=True |
| `exposure` | ForeignKey | → 'core.ExposureFinding'; on_delete=models.SET_NULL; null=True; blank=True |
| `kind` | CharField | max_length=24 |
| `key` | CharField | max_length=160 |
| `status` | CharField | max_length=16; db_index=True |
| `confidence` | CharField | max_length=8 |
| `title` | CharField | max_length=220 |
| `evidence` | JSONField |  |
| `change` | TextField |  |
| `risk` | TextField |  |
| `customer_title` | CharField | max_length=220; blank=True |
| `customer_text` | TextField | blank=True; max_length=3000 |
| `customer_summary` | JSONField | blank=True |
| `planned_for` | DateTimeField | null=True; blank=True |
| `created_at` | DateTimeField |  |
| `updated_at` | DateTimeField |  |
| `evaluated_at` | DateTimeField |  |
| `offered_at` | DateTimeField | null=True; blank=True |
| `offered_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `decided_at` | DateTimeField | null=True; blank=True |
| `decided_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `decision_note` | TextField | blank=True; max_length=2000 |
| `applied_at` | DateTimeField | null=True; blank=True |
| `applied_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `applied_note` | CharField | max_length=500; blank=True |
| `change_plan` | ForeignKey | → 'core.ChangePlan'; on_delete=models.SET_NULL; null=True; blank=True |
| `verified_at` | DateTimeField | null=True; blank=True |
| `verification` | JSONField | blank=True |
| `dismissed_reason` | CharField | max_length=240; blank=True |
| `notice_status` | CharField | max_length=16; blank=True |
| `notice_recipient` | EmailField | blank=True |
| `notice_error` | CharField | max_length=240; blank=True |
| `notice_attempted_at` | DateTimeField | null=True; blank=True |
| `notice_sent_at` | DateTimeField | null=True; blank=True |
| `provider_id` | CharField | max_length=180; blank=True |
| `soc_notified_at` | DateTimeField | null=True; blank=True |
| `reminded_at` | DateTimeField | null=True; blank=True |
## CustomerRequest

Fuente: [core/request_models.py](../../core/request_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `site` | ForeignKey | → 'core.Site'; on_delete=models.SET_NULL; null=True; blank=True |
| `created_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `contact_email` | EmailField | blank=True |
| `kind` | CharField | max_length=16 |
| `subject` | CharField | max_length=160 |
| `urgent` | BooleanField |  |
| `status` | CharField | max_length=16; db_index=True |
| `owner` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.SET_NULL; null=True; blank=True |
| `created_at` | DateTimeField |  |
| `updated_at` | DateTimeField |  |
| `first_response_at` | DateTimeField | null=True; blank=True |
| `resolved_at` | DateTimeField | null=True; blank=True |
| `soc_notified_at` | DateTimeField | null=True; blank=True |
| `waiting_since` | DateTimeField | null=True; blank=True |
| `waited_seconds` | PositiveIntegerField |  |
| `waited_work_minutes` | PositiveIntegerField |  |
| `sla_breaches` | JSONField | blank=True |
## CustomerRequestEntry

Fuente: [core/request_models.py](../../core/request_models.py).

Ámbito declarado: `'request__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `request` | ForeignKey | → CustomerRequest; on_delete=models.CASCADE |
| `kind` | CharField | max_length=16 |
| `author` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `text` | TextField |  |
| `status` | CharField | max_length=16; blank=True |
| `created_at` | DateTimeField |  |
| `notice_status` | CharField | max_length=16; blank=True |
| `notice_error` | CharField | max_length=240; blank=True |
| `notice_attempted_at` | DateTimeField | null=True; blank=True |
| `notice_sent_at` | DateTimeField | null=True; blank=True |
| `provider_id` | CharField | max_length=180; blank=True |
## CustomerRequestAttachment

Fuente: [core/request_models.py](../../core/request_models.py).

Ámbito declarado: `'entry__request__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `entry` | ForeignKey | → CustomerRequestEntry; on_delete=models.CASCADE |
| `name` | CharField | max_length=160 |
| `content_type` | CharField | max_length=80 |
| `size` | PositiveIntegerField |  |
| `sha256` | CharField | max_length=64 |
| `encrypted_data` | BinaryField |  |
| `uploaded_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `created_at` | DateTimeField |  |
| `scan_status` | CharField | max_length=12; db_index=True |
| `scan_result` | CharField | max_length=200; blank=True |
| `scan_engine` | CharField | max_length=120; blank=True |
| `scanned_at` | DateTimeField | null=True; blank=True |
## ResponsePlan

Fuente: [core/response_models.py](../../core/response_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | OneToOneField | → 'core.Client'; on_delete=models.CASCADE |
| `nis2_status` | CharField | max_length=16 |
| `authority` | CharField | max_length=200; blank=True |
| `authority_contact` | CharField | max_length=300; blank=True |
| `activation` | TextField | blank=True; max_length=3000 |
| `escalation` | TextField | blank=True; max_length=3000 |
| `communication` | TextField | blank=True; max_length=3000 |
| `recovery` | TextField | blank=True; max_length=3000 |
| `review_months` | PositiveSmallIntegerField |  |
| `next_review` | DateField | null=True; blank=True |
| `published` | BooleanField |  |
| `updated_at` | DateTimeField |  |
| `updated_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## CrisisContact

Fuente: [core/response_models.py](../../core/response_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `name` | CharField | max_length=150 |
| `role` | CharField | max_length=150 |
| `organization` | CharField | max_length=150; blank=True |
| `phone` | CharField | max_length=40; blank=True |
| `email` | EmailField | blank=True |
| `availability` | CharField | max_length=120; blank=True |
| `decides` | BooleanField |  |
| `position` | PositiveSmallIntegerField |  |
## CriticalAsset

Fuente: [core/response_models.py](../../core/response_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `name` | CharField | max_length=150 |
| `description` | CharField | max_length=300; blank=True |
| `impact` | CharField | max_length=8 |
| `recovery_target` | CharField | max_length=80; blank=True |
| `owner` | CharField | max_length=150; blank=True |
| `position` | PositiveSmallIntegerField |  |
## ResponsePlanVersion

Fuente: [core/response_models.py](../../core/response_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `number` | PositiveIntegerField |  |
| `note` | CharField | max_length=300; blank=True |
| `data` | JSONField |  |
| `digest` | CharField | max_length=64 |
| `created_at` | DateTimeField |  |
| `created_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## ResponseExercise

Fuente: [core/response_models.py](../../core/response_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `held_on` | DateField |  |
| `kind` | CharField | max_length=12 |
| `scenario` | CharField | max_length=300 |
| `participants` | CharField | max_length=500; blank=True |
| `result` | TextField | max_length=4000 |
| `internal_note` | TextField | blank=True; max_length=3000 |
| `visible` | BooleanField |  |
| `improvements` | ManyToManyField | → 'core.PlanItem'; blank=True |
| `created_at` | DateTimeField |  |
| `created_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## IncidentNotification

Fuente: [core/response_models.py](../../core/response_models.py).

Ámbito declarado: `'incident__client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `incident` | OneToOneField | → 'core.Incident'; on_delete=models.CASCADE |
| `significant` | CharField | max_length=8 |
| `reason` | TextField | blank=True; max_length=2000 |
| `aware_at` | DateTimeField |  |
| `early_warning_at` | DateTimeField | null=True; blank=True |
| `notification_at` | DateTimeField | null=True; blank=True |
| `final_at` | DateTimeField | null=True; blank=True |
| `reference` | CharField | max_length=120; blank=True |
| `decided_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `decided_at` | DateTimeField | null=True; blank=True |
| `updated_at` | DateTimeField |  |
## SecurityScore

Fuente: [core/score_models.py](../../core/score_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `day` | DateField |  |
| `score` | PositiveSmallIntegerField | null=True |
| `level` | CharField | max_length=12; blank=True |
| `factors` | JSONField | blank=True |
| `computed_at` | DateTimeField |  |
## SlaSettings

Fuente: [core/sla_models.py](../../core/sla_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | OneToOneField | → 'core.Tenant'; on_delete=models.CASCADE; null=True; blank=True |
| `enabled` | BooleanField |  |
| `enabled_at` | DateTimeField | null=True; blank=True |
| `requests_enabled` | BooleanField |  |
| `requests_enabled_at` | DateTimeField | null=True; blank=True |
| `requests_visible` | BooleanField |  |
| `request_response_minutes` | PositiveIntegerField |  |
| `request_resolve_minutes` | PositiveIntegerField |  |
| `request_urgent_response_minutes` | PositiveIntegerField |  |
| `request_urgent_resolve_minutes` | PositiveIntegerField |  |
| `business_hours_enabled` | BooleanField |  |
| `business_days` | CharField | max_length=20 |
| `business_start` | TimeField |  |
| `business_end` | TimeField |  |
| `business_holidays` | JSONField | blank=True |
| `business_urgent_requests` | BooleanField |  |
| `business_minor_incidents` | BooleanField |  |
| `pause_incidents_waiting` | BooleanField |  |
## SlaPolicy

Fuente: [core/sla_models.py](../../core/sla_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; null=True; blank=True; on_delete=models.CASCADE |
| `tenant` | ForeignKey | → 'core.Tenant'; null=True; blank=True; on_delete=models.CASCADE |
| `severity` | CharField | max_length=12 |
| `acknowledge_minutes` | PositiveIntegerField |  |
| `investigate_minutes` | PositiveIntegerField |  |
| `resolve_minutes` | PositiveIntegerField |  |
| `updated_at` | DateTimeField |  |
## SurfaceSettings

Fuente: [core/surface_models.py](../../core/surface_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | OneToOneField | → 'core.Client'; on_delete=models.CASCADE |
| `active` | BooleanField |  |
| `frequency_days` | PositiveSmallIntegerField |  |
| `requested_at` | DateTimeField | null=True; blank=True |
| `last_run_at` | DateTimeField | null=True; blank=True |
| `updated_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## SurfaceTarget

Fuente: [core/surface_models.py](../../core/surface_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `kind` | CharField | max_length=8 |
| `value` | CharField | max_length=253 |
| `label` | CharField | max_length=150; blank=True |
| `created_at` | DateTimeField |  |
| `created_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## SurfaceAuthorization

Fuente: [core/surface_models.py](../../core/surface_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `targets` | JSONField |  |
| `method` | CharField | max_length=8 |
| `granted_name` | CharField | max_length=150 |
| `granted_role` | CharField | max_length=150; blank=True |
| `granted_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `reference` | CharField | max_length=200; blank=True |
| `granted_at` | DateTimeField |  |
| `valid_until` | DateField |  |
| `recorded_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `revoked_at` | DateTimeField | null=True; blank=True |
| `revoked_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## SurfaceRun

Fuente: [core/surface_models.py](../../core/surface_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `started_at` | DateTimeField |  |
| `finished_at` | DateTimeField | null=True; blank=True |
| `complete` | BooleanField |  |
| `results` | JSONField |  |
## SurfaceFinding

Fuente: [core/surface_models.py](../../core/surface_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `target` | CharField | max_length=253 |
| `kind` | CharField | max_length=8 |
| `key` | CharField | max_length=40 |
| `title` | CharField | max_length=200 |
| `detail` | CharField | max_length=500; blank=True |
| `advice` | CharField | max_length=500; blank=True |
| `severity` | CharField | max_length=8 |
| `first_seen` | DateTimeField |  |
| `last_seen` | DateTimeField |  |
| `resolved_at` | DateTimeField | null=True; blank=True |
| `review` | CharField | max_length=10 |
| `reviewed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `reviewed_at` | DateTimeField | null=True; blank=True |
## MispSource

Fuente: [core/sweep_models.py](../../core/sweep_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | OneToOneField | → 'core.Tenant'; on_delete=models.CASCADE |
| `url` | URLField | max_length=255 |
| `encrypted_key` | TextField | blank=True |
| `ca_certificate` | TextField | blank=True |
| `tags` | CharField | max_length=300; blank=True |
| `days` | PositiveSmallIntegerField |  |
| `active` | BooleanField |  |
| `last_sync_at` | DateTimeField | null=True; blank=True |
| `last_ok_at` | DateTimeField | null=True; blank=True |
| `last_error` | CharField | max_length=240; blank=True |
| `last_count` | PositiveIntegerField |  |
| `ignored` | PositiveIntegerField |  |
| `updated_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `updated_at` | DateTimeField |  |
## SweepIndicator

Fuente: [core/sweep_models.py](../../core/sweep_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | ForeignKey | → 'core.Tenant'; on_delete=models.CASCADE |
| `source` | CharField | max_length=8 |
| `kind` | CharField | max_length=4 |
| `value` | CharField | max_length=64 |
| `label` | CharField | max_length=200; blank=True |
| `added_at` | DateTimeField |  |
| `seen_at` | DateTimeField |  |
| `added_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## SweepHit

Fuente: [core/sweep_models.py](../../core/sweep_models.py).

Ámbito declarado: `'client_scope_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client_scope_id` | PositiveBigIntegerField | db_index=True |
| `source` | CharField | max_length=8 |
| `indicator` | CharField | max_length=64 |
| `ip` | GenericIPAddressField |  |
| `label` | CharField | max_length=200; blank=True |
| `role` | CharField | max_length=12 |
| `events` | PositiveIntegerField |  |
| `allowed` | PositiveIntegerField |  |
| `first_seen` | DateTimeField |  |
| `last_seen` | DateTimeField |  |
| `review` | CharField | max_length=10; db_index=True |
| `reviewed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `reviewed_at` | DateTimeField | null=True; blank=True |
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.SET_NULL; null=True; blank=True |
| `created_at` | DateTimeField |  |
| `updated_at` | DateTimeField |  |
## Tenant

Fuente: [core/tenant_models.py](../../core/tenant_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `name` | CharField | max_length=120; unique=True |
| `slug` | SlugField | max_length=40; unique=True |
| `is_platform` | BooleanField |  |
| `active` | BooleanField |  |
| `public_origin` | URLField | max_length=200; blank=True |
| `operational_email` | EmailField | blank=True |
| `max_clients` | PositiveIntegerField |  |
| `max_staff` | PositiveIntegerField |  |
| `modules` | JSONField | null=True; blank=True |
| `time_zone` | CharField | max_length=64; blank=True |
| `home_countries` | CharField | max_length=80; blank=True |
| `created_at` | DateTimeField |  |
## ThreatIndicator

Fuente: [core/threat_intel_models.py](../../core/threat_intel_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `feed` | CharField | max_length=32 |
| `kind` | CharField | max_length=8 |
| `value` | CharField | max_length=253; db_index=True |
| `categories` | JSONField | blank=True |
## ThreatIntelMatch

Fuente: [core/threat_intel_models.py](../../core/threat_intel_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `ip` | GenericIPAddressField |  |
| `role` | CharField | max_length=12 |
| `feeds` | JSONField | blank=True |
| `categories` | JSONField | blank=True |
| `events` | PositiveIntegerField |  |
| `allowed` | PositiveIntegerField |  |
| `first_seen` | DateTimeField |  |
| `last_seen` | DateTimeField |  |
| `peers` | JSONField | blank=True |
| `crowdsec_listed` | BooleanField |  |
| `updated_at` | DateTimeField |  |
## ThreatIntelReview

Fuente: [core/threat_intel_models.py](../../core/threat_intel_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `ip` | GenericIPAddressField |  |
| `decision` | CharField | max_length=12 |
| `reason` | CharField | max_length=160; blank=True |
| `incident` | ForeignKey | → 'core.Incident'; on_delete=models.SET_NULL; null=True; blank=True |
| `reviewed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `reviewed_at` | DateTimeField |  |
## ThreatIntelLookup

Fuente: [core/threat_intel_models.py](../../core/threat_intel_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `value` | CharField | max_length=253; db_index=True |
| `status` | CharField | max_length=12 |
| `matched` | BooleanField |  |
| `result` | JSONField | blank=True |
| `error` | CharField | max_length=160; blank=True |
| `requested_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `requested_at` | DateTimeField |  |
| `done_at` | DateTimeField | null=True; blank=True |
## SocReputation

Fuente: [core/threat_intel_models.py](../../core/threat_intel_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `ip` | GenericIPAddressField | unique=True |
| `level` | CharField | max_length=12 |
| `score` | PositiveIntegerField |  |
| `clients` | PositiveIntegerField |  |
| `strong_clients` | PositiveIntegerField |  |
| `days` | PositiveIntegerField |  |
| `events` | PositiveIntegerField |  |
| `allowed` | PositiveIntegerField |  |
| `families` | JSONField | blank=True |
| `sources` | JSONField | blank=True |
| `note` | CharField | max_length=120; blank=True |
| `first_seen` | DateTimeField |  |
| `last_seen` | DateTimeField |  |
| `flagged_at` | DateTimeField | null=True; blank=True |
| `flagged_clients` | JSONField | blank=True |
| `later_clients` | JSONField | blank=True |
| `updated_at` | DateTimeField |  |
## VirusTotalSettings

Fuente: [core/virustotal_models.py](../../core/virustotal_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | OneToOneField | → 'core.Tenant'; on_delete=models.CASCADE; null=True; blank=True |
| `enabled` | BooleanField |  |
| `encrypted_key` | TextField | blank=True |
| `commercial_confirmed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `commercial_confirmed_at` | DateTimeField | null=True; blank=True |
| `daily_limit` | PositiveIntegerField |  |
| `cache_days` | PositiveSmallIntegerField |  |
| `last_error` | CharField | max_length=250; blank=True |
| `updated_at` | DateTimeField |  |
| `updated_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## VirusTotalLookup

Fuente: [core/virustotal_models.py](../../core/virustotal_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | ForeignKey | → 'core.Tenant'; on_delete=models.CASCADE |
| `kind` | CharField | max_length=8 |
| `value` | CharField | max_length=500 |
| `found` | BooleanField |  |
| `summary` | JSONField |  |
| `looked_up_at` | DateTimeField |  |
| `looked_up_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
## VirusTotalQuery

Fuente: [core/virustotal_models.py](../../core/virustotal_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `tenant` | ForeignKey | → 'core.Tenant'; on_delete=models.CASCADE |
| `user` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `kind` | CharField | max_length=8 |
| `value` | CharField | max_length=500 |
| `status` | CharField | max_length=12 |
| `at` | DateTimeField |  |
## VpnAccessEvent

Fuente: [core/vpn_security.py](../../core/vpn_security.py).

Ámbito declarado: `'client_scope_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `uid` | CharField | max_length=64; primary_key=True |
| `device` | ForeignKey | → 'core.Device'; on_delete=models.PROTECT |
| `client_scope_id` | PositiveBigIntegerField | db_index=True |
| `observed_at` | DateTimeField | db_index=True |
| `peer_ip` | GenericIPAddressField | null=True |
| `outcome` | CharField | max_length=12 |
| `protocol` | CharField | max_length=24 |
| `country` | CharField | max_length=2; blank=True |
## VulnerabilityRecord

Fuente: [core/vulnerability_models.py](../../core/vulnerability_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `cve_id` | CharField | max_length=24 |
| `product` | CharField | max_length=120; db_index=True |
| `severity` | CharField | max_length=10; blank=True |
| `score` | FloatField | null=True; blank=True |
| `kev_added` | DateField | null=True; blank=True |
| `published` | DateField | null=True; blank=True |
| `modified` | DateTimeField | null=True; blank=True |
| `summary` | TextField | blank=True |
| `ranges` | JSONField |  |
| `fixed_version` | CharField | max_length=60; blank=True |
| `references` | JSONField |  |
| `fetched_at` | DateTimeField |  |
## VulnerabilityAdvisory

Fuente: [core/vulnerability_models.py](../../core/vulnerability_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `cve_id` | CharField | max_length=24 |
| `note` | TextField | blank=True; max_length=1500 |
| `published_at` | DateTimeField |  |
| `published_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True |
| `notice_status` | CharField | max_length=16; blank=True |
| `notice_recipient` | EmailField | blank=True |
| `notice_error` | CharField | max_length=240; blank=True |
| `notice_attempted_at` | DateTimeField | null=True; blank=True |
| `notice_sent_at` | DateTimeField | null=True; blank=True |
| `provider_id` | CharField | max_length=180; blank=True |
## DeviceExposure

Fuente: [core/vulnerability_models.py](../../core/vulnerability_models.py).

Ámbito declarado: `'client_id'`. Ver manager/middleware para aplicación.

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `client` | ForeignKey | → 'core.Client'; on_delete=models.CASCADE |
| `device` | ForeignKey | → 'core.Device'; on_delete=models.CASCADE |
| `record` | ForeignKey | → VulnerabilityRecord; on_delete=models.CASCADE |
| `version` | CharField | max_length=120 |
| `first_seen` | DateTimeField |  |
| `last_seen` | DateTimeField |  |
| `resolved_at` | DateTimeField | null=True; blank=True |
| `resolved_version` | CharField | max_length=120; blank=True |
| `dismissed_at` | DateTimeField | null=True; blank=True |
| `dismissed_by` | ForeignKey | → settings.AUTH_USER_MODEL; on_delete=models.SET_NULL; null=True; blank=True |
| `dismiss_reason` | CharField | max_length=240; blank=True |
| `advisory` | ForeignKey | → VulnerabilityAdvisory; on_delete=models.SET_NULL; null=True; blank=True |
## EpssScore

Fuente: [core/vulnerability_models.py](../../core/vulnerability_models.py).

| Campo | Tipo | Relación / atributos declarados |
|---|---|---|
| `cve_id` | CharField | max_length=24; unique=True |
| `epss` | FloatField | null=True; blank=True |
| `percentile` | FloatField | null=True; blank=True |
| `scored_on` | DateField | null=True; blank=True |
| `fetched_at` | DateTimeField |  |
