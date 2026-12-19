# Variables de entorno: lectores reales

Generado desde el código por `python docs/tools/generate_reference.py`. No es telemetría ni una declaración de permisos efectivos.

Valores, formatos y secretos: [configuración](../configuration.md). Se enumeran lecturas literales, no toda configuración en archivos, base de datos, systemd o rutas fijas. No se imprimen valores del entorno.

| Variable | Lectores |
|---|---|
| `JAVA_HOME` | [core/wazuh5_sso.py](../../core/wazuh5_sso.py) |
| `SOC_ASN_DATABASE` | [core/asn.py](../../core/asn.py) |
| `SOC_BROWSER_CHROMIUM` | [core/test_browser.py](../../core/test_browser.py) |
| `SOC_BROWSER_TESTS` | [core/test_browser.py](../../core/test_browser.py) |
| `SOC_DNS_CONF_DIR` | [core/dns_sistema.py](../../core/dns_sistema.py) |
| `SOC_DNS_ZONE_DIR` | [core/dns_sistema.py](../../core/dns_sistema.py) |
| `SOC_GEOIP_DATABASE` | [core/m365.py](../../core/m365.py), [core/threat_map.py](../../core/threat_map.py), [core/vpn_security.py](../../core/vpn_security.py) |
| `SOC_INDEXER_ADMIN_URL` | [core/indexer_admin.py](../../core/indexer_admin.py), [core/test_wazuh5_loader.py](../../core/test_wazuh5_loader.py) |
| `SOC_INDEXER_CA` | [core/reporting.py](../../core/reporting.py) |
| `SOC_INDEXER_CERTS` | [core/wazuh5_sso.py](../../core/wazuh5_sso.py) |
| `SOC_INDEXER_PROJECTION_FILE` | [core/credenciales_indexador.py](../../core/credenciales_indexador.py) |
| `SOC_INDEXER_READER_FILE` | [core/credenciales_indexador.py](../../core/credenciales_indexador.py), [core/first_run.py](../../core/first_run.py), [core/reporting.py](../../core/reporting.py) |
| `SOC_INDEXER_URL` | [core/reporting.py](../../core/reporting.py) |
| `SOC_NATIVE_ENGINE_GATE` | [core/test_native_pipeline.py](../../core/test_native_pipeline.py) |
| `SOC_NODO_COPIAS_DIR` | [core/wazuh_node.py](../../core/wazuh_node.py) |
| `SOC_NODO_ESTADO_DIR` | [core/servicio_soc.py](../../core/servicio_soc.py) |
| `SOC_NODO_FIRMA_KEY` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_NODO_TOKEN_SHA256` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_ALLOWED_HOSTS` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_ATTACHMENTS_MAX_MB` | [core/request_attachments.py](../../core/request_attachments.py) |
| `SOC_PORTAL_CENTRAL_TOKEN` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_CENTRAL_URL` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_CLAMD_SOCKET` | [core/antivirus.py](../../core/antivirus.py) |
| `SOC_PORTAL_CSRF_ORIGINS` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_DB_ENGINE` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_DB_HOST` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_DB_NAME` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_DB_PASSWORD` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_DB_PORT` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_DB_SSLMODE` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_DB_TEST_NAME` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_DB_USER` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_DEBUG` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_DEMO` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_EXTRA_SYSLOG_IPS` | [core/provisioning.py](../../core/provisioning.py) |
| `SOC_PORTAL_HEARTBEAT_URL` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_HSTS_SECONDS` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_LICENSE_PUBLIC_KEYS` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_LICENSE_REQUIRED` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_LOGIN_IP_LIMIT` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_MAIL_KEY` | [core/mail_delivery.py](../../core/mail_delivery.py) |
| `SOC_PORTAL_MAP_HOME` | [core/threat_map.py](../../core/threat_map.py) |
| `SOC_PORTAL_MFA_REQUIRED` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_OPNSENSE_KEY` | [core/opnsense_api.py](../../core/opnsense_api.py) |
| `SOC_PORTAL_POLICY_HOME_COUNTRIES` | [core/regional.py](../../core/regional.py) |
| `SOC_PORTAL_PUBLIC_SYSLOG_IP` | [core/provisioning.py](../../core/provisioning.py) |
| `SOC_PORTAL_RECEIVER_IP` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_RECEIVER_PORT` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_SECRET_KEY` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_SETUP_TOKEN_HASH` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_SQLITE_PATH` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_SSH_KEY` | [core/ssh_connection.py](../../core/ssh_connection.py) |
| `SOC_PORTAL_TIME_ZONE` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_TRUSTED_PROXIES` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_UNIFI_KEY` | [core/unifi_cloud.py](../../core/unifi_cloud.py) |
| `SOC_PORTAL_UPDATE_URL` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_VAULT_KEYS` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_VENDOR` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PORTAL_VENDOR_KEY_FILE` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_PUBLIC_ORIGIN` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_REPORT_EMAIL_BACKEND` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_RSYSLOG_GATE` | [core/test_wazuh5_ingesta.py](../../core/test_wazuh5_ingesta.py) |
| `SOC_VULNERABILITY_INDEX` | [core/endpoint_vulnerabilities.py](../../core/endpoint_vulnerabilities.py) |
| `SOC_WAZUH_API_ADMIN_FILE` | [core/wazuh_api.py](../../core/wazuh_api.py) |
| `SOC_WAZUH_API_CA` | [core/wazuh_api.py](../../core/wazuh_api.py) |
| `SOC_WAZUH_API_FILE` | [core/wazuh_api.py](../../core/wazuh_api.py) |
| `SOC_WAZUH_API_URL` | [core/wazuh_api.py](../../core/wazuh_api.py) |
| `SOC_WAZUH_JWT_ISSUER` | [core/jwt_soc.py](../../core/jwt_soc.py) |
| `SOC_WAZUH_JWT_KEY` | [core/jwt_soc.py](../../core/jwt_soc.py), [socportal/settings.py](../../socportal/settings.py) |
| `SOC_WAZUH_PROXY_KEY` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_WAZUH_REMOTO` | [socportal/settings.py](../../socportal/settings.py) |
| `SOC_WAZUH_SECURITYADMIN` | [core/wazuh5_sso.py](../../core/wazuh5_sso.py) |
| `SOC_WAZUH_SSO_URL` | [core/wazuh_isolation.py](../../core/wazuh_isolation.py) |
| `SOC_WAZUH_VERSION` | [socportal/settings.py](../../socportal/settings.py) |
