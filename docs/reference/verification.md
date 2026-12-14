# Migraciones y pruebas

Generado desde el código por `python docs/tools/generate_reference.py`. No es telemetría ni una declaración de permisos efectivos.

Los nombres ayudan a navegar; un método presente no significa que se haya ejecutado ni que cubra todos los casos. Los decorators pueden omitir ensayos que exigen Linux/archivo/motor real.

## Módulos de pruebas

| Módulo | Métodos `test_*` declarados |
|---|---:|
| [core/test_access_onboarding.py](../../core/test_access_onboarding.py) | 20 |
| [core/test_action_tracking.py](../../core/test_action_tracking.py) | 8 |
| [core/test_advanced_expansion.py](../../core/test_advanced_expansion.py) | 6 |
| [core/test_antivirus.py](../../core/test_antivirus.py) | 5 |
| [core/test_asn.py](../../core/test_asn.py) | 5 |
| [core/test_asset_context.py](../../core/test_asset_context.py) | 15 |
| [core/test_assistant.py](../../core/test_assistant.py) | 7 |
| [core/test_audit_anchor.py](../../core/test_audit_anchor.py) | 9 |
| [core/test_audit_chain.py](../../core/test_audit_chain.py) | 7 |
| [core/test_audit_fixes.py](../../core/test_audit_fixes.py) | 11 |
| [core/test_audit_presentation.py](../../core/test_audit_presentation.py) | 10 |
| [core/test_blocklist.py](../../core/test_blocklist.py) | 12 |
| [core/test_blocklist_customer.py](../../core/test_blocklist_customer.py) | 4 |
| [core/test_blocklist_efficacy.py](../../core/test_blocklist_efficacy.py) | 4 |
| [core/test_blocklist_outbound.py](../../core/test_blocklist_outbound.py) | 4 |
| [core/test_blocklist_phase2.py](../../core/test_blocklist_phase2.py) | 7 |
| [core/test_blocklist_repeat.py](../../core/test_blocklist_repeat.py) | 2 |
| [core/test_browser.py](../../core/test_browser.py) | 5 |
| [core/test_business_hours.py](../../core/test_business_hours.py) | 7 |
| [core/test_cambio_wazuh5.py](../../core/test_cambio_wazuh5.py) | 9 |
| [core/test_campaigns.py](../../core/test_campaigns.py) | 6 |
| [core/test_central.py](../../core/test_central.py) | 8 |
| [core/test_change_control_lifecycle.py](../../core/test_change_control_lifecycle.py) | 11 |
| [core/test_chat_alerts.py](../../core/test_chat_alerts.py) | 20 |
| [core/test_chat_whatsapp_webhook.py](../../core/test_chat_whatsapp_webhook.py) | 13 |
| [core/test_client_services.py](../../core/test_client_services.py) | 6 |
| [core/test_client_timeline.py](../../core/test_client_timeline.py) | 3 |
| [core/test_company_settings.py](../../core/test_company_settings.py) | 10 |
| [core/test_compliance.py](../../core/test_compliance.py) | 8 |
| [core/test_connection_guide.py](../../core/test_connection_guide.py) | 6 |
| [core/test_connectivity.py](../../core/test_connectivity.py) | 5 |
| [core/test_continuity.py](../../core/test_continuity.py) | 22 |
| [core/test_copias_dos_maquinas.py](../../core/test_copias_dos_maquinas.py) | 9 |
| [core/test_crowdsec_catalog.py](../../core/test_crowdsec_catalog.py) | 9 |
| [core/test_customer_notices.py](../../core/test_customer_notices.py) | 12 |
| [core/test_customer_portal.py](../../core/test_customer_portal.py) | 8 |
| [core/test_customer_preview.py](../../core/test_customer_preview.py) | 5 |
| [core/test_customer_requests.py](../../core/test_customer_requests.py) | 9 |
| [core/test_customer_task_history.py](../../core/test_customer_task_history.py) | 7 |
| [core/test_dashboard_sources.py](../../core/test_dashboard_sources.py) | 1 |
| [core/test_database_concurrency.py](../../core/test_database_concurrency.py) | 3 |
| [core/test_database_engine.py](../../core/test_database_engine.py) | 5 |
| [core/test_database_transfer.py](../../core/test_database_transfer.py) | 5 |
| [core/test_demo.py](../../core/test_demo.py) | 6 |
| [core/test_deploy_envfile.py](../../core/test_deploy_envfile.py) | 2 |
| [core/test_device_inventory.py](../../core/test_device_inventory.py) | 13 |
| [core/test_device_mac.py](../../core/test_device_mac.py) | 7 |
| [core/test_dns_resolver.py](../../core/test_dns_resolver.py) | 10 |
| [core/test_durable_operations.py](../../core/test_durable_operations.py) | 22 |
| [core/test_email_auth.py](../../core/test_email_auth.py) | 6 |
| [core/test_endpoint_access.py](../../core/test_endpoint_access.py) | 24 |
| [core/test_endpoint_exceptions.py](../../core/test_endpoint_exceptions.py) | 7 |
| [core/test_endpoint_hardening.py](../../core/test_endpoint_hardening.py) | 12 |
| [core/test_endpoint_integrity.py](../../core/test_endpoint_integrity.py) | 10 |
| [core/test_endpoint_linux.py](../../core/test_endpoint_linux.py) | 8 |
| [core/test_endpoint_portal.py](../../core/test_endpoint_portal.py) | 4 |
| [core/test_endpoint_vulnerabilities.py](../../core/test_endpoint_vulnerabilities.py) | 8 |
| [core/test_endpoints.py](../../core/test_endpoints.py) | 23 |
| [core/test_epss.py](../../core/test_epss.py) | 8 |
| [core/test_event_contract.py](../../core/test_event_contract.py) | 16 |
| [core/test_exposure.py](../../core/test_exposure.py) | 13 |
| [core/test_exposure_context.py](../../core/test_exposure_context.py) | 8 |
| [core/test_exposure_ssh.py](../../core/test_exposure_ssh.py) | 3 |
| [core/test_form_scope.py](../../core/test_form_scope.py) | 4 |
| [core/test_gcc_connection_status.py](../../core/test_gcc_connection_status.py) | 3 |
| [core/test_gdms_cloud.py](../../core/test_gdms_cloud.py) | 12 |
| [core/test_grandstream_gcc.py](../../core/test_grandstream_gcc.py) | 4 |
| [core/test_guided_onboarding.py](../../core/test_guided_onboarding.py) | 7 |
| [core/test_hillstone_api.py](../../core/test_hillstone_api.py) | 14 |
| [core/test_hillstone_flow.py](../../core/test_hillstone_flow.py) | 7 |
| [core/test_hillstone_security.py](../../core/test_hillstone_security.py) | 8 |
| [core/test_improvements.py](../../core/test_improvements.py) | 24 |
| [core/test_indexer_tls.py](../../core/test_indexer_tls.py) | 4 |
| [core/test_instalar_wazuh5.py](../../core/test_instalar_wazuh5.py) | 5 |
| [core/test_installer.py](../../core/test_installer.py) | 13 |
| [core/test_interface.py](../../core/test_interface.py) | 6 |
| [core/test_interface_topology.py](../../core/test_interface_topology.py) | 12 |
| [core/test_investigation.py](../../core/test_investigation.py) | 11 |
| [core/test_ioc_sweep.py](../../core/test_ioc_sweep.py) | 11 |
| [core/test_key_rotation.py](../../core/test_key_rotation.py) | 4 |
| [core/test_licensing.py](../../core/test_licensing.py) | 10 |
| [core/test_listas_guiadas.py](../../core/test_listas_guiadas.py) | 5 |
| [core/test_log_redaction.py](../../core/test_log_redaction.py) | 6 |
| [core/test_login_ip_throttle.py](../../core/test_login_ip_throttle.py) | 5 |
| [core/test_m365.py](../../core/test_m365.py) | 13 |
| [core/test_mantenimiento.py](../../core/test_mantenimiento.py) | 7 |
| [core/test_menu_search.py](../../core/test_menu_search.py) | 5 |
| [core/test_monthly_report.py](../../core/test_monthly_report.py) | 15 |
| [core/test_multitenant.py](../../core/test_multitenant.py) | 13 |
| [core/test_multitenant_independence.py](../../core/test_multitenant_independence.py) | 16 |
| [core/test_multitenant_phase3.py](../../core/test_multitenant_phase3.py) | 13 |
| [core/test_n8n_recipe.py](../../core/test_n8n_recipe.py) | 4 |
| [core/test_native_pipeline.py](../../core/test_native_pipeline.py) | 1 |
| [core/test_navigation.py](../../core/test_navigation.py) | 3 |
| [core/test_network_coverage.py](../../core/test_network_coverage.py) | 20 |
| [core/test_onboarding.py](../../core/test_onboarding.py) | 16 |
| [core/test_oncall.py](../../core/test_oncall.py) | 4 |
| [core/test_operations.py](../../core/test_operations.py) | 32 |
| [core/test_policy_changes.py](../../core/test_policy_changes.py) | 6 |
| [core/test_policy_proposals.py](../../core/test_policy_proposals.py) | 10 |
| [core/test_portal_friendly.py](../../core/test_portal_friendly.py) | 5 |
| [core/test_portal_remoto.py](../../core/test_portal_remoto.py) | 13 |
| [core/test_propagation.py](../../core/test_propagation.py) | 8 |
| [core/test_protection.py](../../core/test_protection.py) | 14 |
| [core/test_public_panel.py](../../core/test_public_panel.py) | 3 |
| [core/test_qfeeds_api.py](../../core/test_qfeeds_api.py) | 10 |
| [core/test_qfeeds_distribution.py](../../core/test_qfeeds_distribution.py) | 33 |
| [core/test_qfeeds_plans.py](../../core/test_qfeeds_plans.py) | 18 |
| [core/test_receiver_transition.py](../../core/test_receiver_transition.py) | 3 |
| [core/test_recovery_coverage.py](../../core/test_recovery_coverage.py) | 14 |
| [core/test_recovery_postgresql.py](../../core/test_recovery_postgresql.py) | 3 |
| [core/test_red_portal_wazuh.py](../../core/test_red_portal_wazuh.py) | 6 |
| [core/test_regional.py](../../core/test_regional.py) | 6 |
| [core/test_release_and_receiver.py](../../core/test_release_and_receiver.py) | 5 |
| [core/test_report_freshness.py](../../core/test_report_freshness.py) | 4 |
| [core/test_report_sharing.py](../../core/test_report_sharing.py) | 8 |
| [core/test_report_versions.py](../../core/test_report_versions.py) | 8 |
| [core/test_reputacion_listas.py](../../core/test_reputacion_listas.py) | 6 |
| [core/test_reputation.py](../../core/test_reputation.py) | 39 |
| [core/test_request_attachments.py](../../core/test_request_attachments.py) | 8 |
| [core/test_request_sla.py](../../core/test_request_sla.py) | 6 |
| [core/test_response_plan.py](../../core/test_response_plan.py) | 5 |
| [core/test_retention.py](../../core/test_retention.py) | 5 |
| [core/test_review_2026_12.py](../../core/test_review_2026_12.py) | 7 |
| [core/test_roadmap_456.py](../../core/test_roadmap_456.py) | 22 |
| [core/test_roadmap_first.py](../../core/test_roadmap_first.py) | 20 |
| [core/test_salud_dos_maquinas.py](../../core/test_salud_dos_maquinas.py) | 8 |
| [core/test_security_plan.py](../../core/test_security_plan.py) | 7 |
| [core/test_security_review.py](../../core/test_security_review.py) | 6 |
| [core/test_security_score.py](../../core/test_security_score.py) | 9 |
| [core/test_service_development.py](../../core/test_service_development.py) | 18 |
| [core/test_service_metrics.py](../../core/test_service_metrics.py) | 4 |
| [core/test_servicio_soc.py](../../core/test_servicio_soc.py) | 17 |
| [core/test_servicio_soc_operacion.py](../../core/test_servicio_soc_operacion.py) | 15 |
| [core/test_servicio_soc_paneles.py](../../core/test_servicio_soc_paneles.py) | 9 |
| [core/test_servicio_soc_red.py](../../core/test_servicio_soc_red.py) | 18 |
| [core/test_session_policy.py](../../core/test_session_policy.py) | 1 |
| [core/test_site_client_context.py](../../core/test_site_client_context.py) | 4 |
| [core/test_site_delete.py](../../core/test_site_delete.py) | 8 |
| [core/test_sla.py](../../core/test_sla.py) | 17 |
| [core/test_sla_pause.py](../../core/test_sla_pause.py) | 4 |
| [core/test_smoke_routes.py](../../core/test_smoke_routes.py) | 2 |
| [core/test_soc_reputation.py](../../core/test_soc_reputation.py) | 6 |
| [core/test_sso_jwt.py](../../core/test_sso_jwt.py) | 8 |
| [core/test_surface.py](../../core/test_surface.py) | 7 |
| [core/test_syslog_adoption.py](../../core/test_syslog_adoption.py) | 10 |
| [core/test_text_encoding.py](../../core/test_text_encoding.py) | 1 |
| [core/test_threat_intel.py](../../core/test_threat_intel.py) | 15 |
| [core/test_threat_intel_review.py](../../core/test_threat_intel_review.py) | 7 |
| [core/test_threat_map.py](../../core/test_threat_map.py) | 11 |
| [core/test_traslado.py](../../core/test_traslado.py) | 9 |
| [core/test_unifi_api_schema.py](../../core/test_unifi_api_schema.py) | 4 |
| [core/test_unifi_blocklist.py](../../core/test_unifi_blocklist.py) | 22 |
| [core/test_unifi_dominios.py](../../core/test_unifi_dominios.py) | 8 |
| [core/test_unifi_policy_details.py](../../core/test_unifi_policy_details.py) | 12 |
| [core/test_unifi_zone_scope.py](../../core/test_unifi_zone_scope.py) | 18 |
| [core/test_updates.py](../../core/test_updates.py) | 9 |
| [core/test_ux.py](../../core/test_ux.py) | 4 |
| [core/test_virustotal.py](../../core/test_virustotal.py) | 4 |
| [core/test_vulnerabilities.py](../../core/test_vulnerabilities.py) | 16 |
| [core/test_wazuh5.py](../../core/test_wazuh5.py) | 26 |
| [core/test_wazuh5_agentes.py](../../core/test_wazuh5_agentes.py) | 20 |
| [core/test_wazuh5_aislamiento.py](../../core/test_wazuh5_aislamiento.py) | 3 |
| [core/test_wazuh5_copia.py](../../core/test_wazuh5_copia.py) | 4 |
| [core/test_wazuh5_equipos.py](../../core/test_wazuh5_equipos.py) | 8 |
| [core/test_wazuh5_https.py](../../core/test_wazuh5_https.py) | 6 |
| [core/test_wazuh5_ingesta.py](../../core/test_wazuh5_ingesta.py) | 11 |
| [core/test_wazuh5_lectura.py](../../core/test_wazuh5_lectura.py) | 6 |
| [core/test_wazuh5_loader.py](../../core/test_wazuh5_loader.py) | 11 |
| [core/test_wazuh5_paneles.py](../../core/test_wazuh5_paneles.py) | 5 |
| [core/test_wazuh5_sso.py](../../core/test_wazuh5_sso.py) | 7 |
| [core/test_wazuh_customer_isolation.py](../../core/test_wazuh_customer_isolation.py) | 10 |
| [core/test_wazuh_delivery.py](../../core/test_wazuh_delivery.py) | 22 |
| [core/test_wazuh_nginx.py](../../core/test_wazuh_nginx.py) | 6 |
| [core/test_wazuh_sso.py](../../core/test_wazuh_sso.py) | 7 |
| [core/test_wazuh_upgrade_script.py](../../core/test_wazuh_upgrade_script.py) | 6 |
| [core/test_work_queue.py](../../core/test_work_queue.py) | 8 |
| [core/test_zenarmor_export.py](../../core/test_zenarmor_export.py) | 9 |
| [core/test_zenarmor_onboarding.py](../../core/test_zenarmor_onboarding.py) | 8 |
| [core/test_zenarmor_scope.py](../../core/test_zenarmor_scope.py) | 15 |
| [core/testing_access.py](../../core/testing_access.py) | 0 |
| [core/tests.py](../../core/tests.py) | 52 |

## Migraciones

No editar migraciones aplicadas; ver dependencias/operaciones reales.

- [core/migrations/0001_initial.py](../../core/migrations/0001_initial.py)
- [core/migrations/0002_device_zenarmor_edition_device_zenarmor_version.py](../../core/migrations/0002_device_zenarmor_edition_device_zenarmor_version.py)
- [core/migrations/0003_unificloudconnection.py](../../core/migrations/0003_unificloudconnection.py)
- [core/migrations/0004_opnsenseconnection.py](../../core/migrations/0004_opnsenseconnection.py)
- [core/migrations/0005_device_connection_methods.py](../../core/migrations/0005_device_connection_methods.py)
- [core/migrations/0006_device_connection_permission.py](../../core/migrations/0006_device_connection_permission.py)
- [core/migrations/0007_device_ssh_username.py](../../core/migrations/0007_device_ssh_username.py)
- [core/migrations/0008_ssh_and_export.py](../../core/migrations/0008_ssh_and_export.py)
- [core/migrations/0009_weekly_reports.py](../../core/migrations/0009_weekly_reports.py)
- [core/migrations/0010_report_findings.py](../../core/migrations/0010_report_findings.py)
- [core/migrations/0011_mail_settings.py](../../core/migrations/0011_mail_settings.py)
- [core/migrations/0012_urgent_alerts.py](../../core/migrations/0012_urgent_alerts.py)
- [core/migrations/0013_mailsettings_public_reports_url_and_more.py](../../core/migrations/0013_mailsettings_public_reports_url_and_more.py)
- [core/migrations/0014_firewall_onboarding.py](../../core/migrations/0014_firewall_onboarding.py)
- [core/migrations/0015_zenarmor_onboarding.py](../../core/migrations/0015_zenarmor_onboarding.py)
- [core/migrations/0016_soc_operations.py](../../core/migrations/0016_soc_operations.py)
- [core/migrations/0017_soc_roles.py](../../core/migrations/0017_soc_roles.py)
- [core/migrations/0018_soc_incident_identity.py](../../core/migrations/0018_soc_incident_identity.py)
- [core/migrations/0019_security_geography.py](../../core/migrations/0019_security_geography.py)
- [core/migrations/0020_incident_actions.py](../../core/migrations/0020_incident_actions.py)
- [core/migrations/0021_exposure_review.py](../../core/migrations/0021_exposure_review.py)
- [core/migrations/0022_exposure_history.py](../../core/migrations/0022_exposure_history.py)
- [core/migrations/0023_protection_policy.py](../../core/migrations/0023_protection_policy.py)
- [core/migrations/0024_customer_intelligence_history.py](../../core/migrations/0024_customer_intelligence_history.py)
- [core/migrations/0025_exposure_alias_interfaces.py](../../core/migrations/0025_exposure_alias_interfaces.py)
- [core/migrations/0026_customer_map.py](../../core/migrations/0026_customer_map.py)
- [core/migrations/0027_operational_improvements.py](../../core/migrations/0027_operational_improvements.py)
- [core/migrations/0028_configuration_review.py](../../core/migrations/0028_configuration_review.py)
- [core/migrations/0029_network_coverage.py](../../core/migrations/0029_network_coverage.py)
- [core/migrations/0030_hillstone_connection.py](../../core/migrations/0030_hillstone_connection.py)
- [core/migrations/0031_hillstone_validation_engine.py](../../core/migrations/0031_hillstone_validation_engine.py)
- [core/migrations/0032_attribution_catalog_and_flow.py](../../core/migrations/0032_attribution_catalog_and_flow.py)
- [core/migrations/0033_zenarmor_export_request.py](../../core/migrations/0033_zenarmor_export_request.py)
- [core/migrations/0034_vm_recovery_method.py](../../core/migrations/0034_vm_recovery_method.py)
- [core/migrations/0035_delivery_coverage_customer_dashboards.py](../../core/migrations/0035_delivery_coverage_customer_dashboards.py)
- [core/migrations/0036_vpn_access_event.py](../../core/migrations/0036_vpn_access_event.py)
- [core/migrations/0037_user_invitations_secure_log_channels.py](../../core/migrations/0037_user_invitations_secure_log_channels.py)
- [core/migrations/0038_grandstream_gcc.py](../../core/migrations/0038_grandstream_gcc.py)
- [core/migrations/0039_unique_login_email.py](../../core/migrations/0039_unique_login_email.py)
- [core/migrations/0040_source_ownership_urgent_checkpoint.py](../../core/migrations/0040_source_ownership_urgent_checkpoint.py)
- [core/migrations/0041_gdms_cloud_connection.py](../../core/migrations/0041_gdms_cloud_connection.py)
- [core/migrations/0042_device_mac_identity.py](../../core/migrations/0042_device_mac_identity.py)
- [core/migrations/0043_automatic_device_inventory.py](../../core/migrations/0043_automatic_device_inventory.py)
- [core/migrations/0044_event_interpretation.py](../../core/migrations/0044_event_interpretation.py)
- [core/migrations/0045_durable_https_inbox.py](../../core/migrations/0045_durable_https_inbox.py)
- [core/migrations/0046_acknowledged_wazuh_delivery.py](../../core/migrations/0046_acknowledged_wazuh_delivery.py)
- [core/migrations/0047_export_receiver_defaults.py](../../core/migrations/0047_export_receiver_defaults.py)
- [core/migrations/0048_customer_task_history.py](../../core/migrations/0048_customer_task_history.py)
- [core/migrations/0049_report_versions.py](../../core/migrations/0049_report_versions.py)
- [core/migrations/0050_ip_reputation.py](../../core/migrations/0050_ip_reputation.py)
- [core/migrations/0051_customer_portal_detail.py](../../core/migrations/0051_customer_portal_detail.py)
- [core/migrations/0052_ip_reputation_sources.py](../../core/migrations/0052_ip_reputation_sources.py)
- [core/migrations/0053_blocklist_feed.py](../../core/migrations/0053_blocklist_feed.py)
- [core/migrations/0054_crowdsec_blocklists.py](../../core/migrations/0054_crowdsec_blocklists.py)
- [core/migrations/0055_crowdsec_list_sources.py](../../core/migrations/0055_crowdsec_list_sources.py)
- [core/migrations/0056_blocklist_token_grace.py](../../core/migrations/0056_blocklist_token_grace.py)
- [core/migrations/0057_evidence_indexes.py](../../core/migrations/0057_evidence_indexes.py)
- [core/migrations/0058_manual_blocks.py](../../core/migrations/0058_manual_blocks.py)
- [core/migrations/0059_outbound_blocklist.py](../../core/migrations/0059_outbound_blocklist.py)
- [core/migrations/0060_unifi_blocklist.py](../../core/migrations/0060_unifi_blocklist.py)
- [core/migrations/0061_unifi_policies.py](../../core/migrations/0061_unifi_policies.py)
- [core/migrations/0062_blocklist_repeat_unifi_efficacy.py](../../core/migrations/0062_blocklist_repeat_unifi_efficacy.py)
- [core/migrations/0063_sla_plazos_atencion.py](../../core/migrations/0063_sla_plazos_atencion.py)
- [core/migrations/0064_avisos_actuaciones_cliente.py](../../core/migrations/0064_avisos_actuaciones_cliente.py)
- [core/migrations/0065_inteligencia_qfeeds.py](../../core/migrations/0065_inteligencia_qfeeds.py)
- [core/migrations/0066_reputacion_propia.py](../../core/migrations/0066_reputacion_propia.py)
- [core/migrations/0067_informe_mensual.py](../../core/migrations/0067_informe_mensual.py)
- [core/migrations/0068_ancla_auditoria.py](../../core/migrations/0068_ancla_auditoria.py)
- [core/migrations/0069_indice_seguridad.py](../../core/migrations/0069_indice_seguridad.py)
- [core/migrations/0070_conexion_internet.py](../../core/migrations/0070_conexion_internet.py)
- [core/migrations/0071_avisos_chat.py](../../core/migrations/0071_avisos_chat.py)
- [core/migrations/0072_avisos_vulnerabilidad.py](../../core/migrations/0072_avisos_vulnerabilidad.py)
- [core/migrations/0073_solicitudes_cliente.py](../../core/migrations/0073_solicitudes_cliente.py)
- [core/migrations/0074_politicas_propuestas.py](../../core/migrations/0074_politicas_propuestas.py)
- [core/migrations/0075_plazos_solicitudes.py](../../core/migrations/0075_plazos_solicitudes.py)
- [core/migrations/0076_horario_laboral.py](../../core/migrations/0076_horario_laboral.py)
- [core/migrations/0077_pausa_incidencias.py](../../core/migrations/0077_pausa_incidencias.py)
- [core/migrations/0078_revision_qfeeds.py](../../core/migrations/0078_revision_qfeeds.py)
- [core/migrations/0079_qfeeds_planes_b_c.py](../../core/migrations/0079_qfeeds_planes_b_c.py)
- [core/migrations/0080_qfeeds_como_crowdsec.py](../../core/migrations/0080_qfeeds_como_crowdsec.py)
- [core/migrations/0081_recordatorio_politicas.py](../../core/migrations/0081_recordatorio_politicas.py)
- [core/migrations/0082_adjuntos_solicitudes.py](../../core/migrations/0082_adjuntos_solicitudes.py)
- [core/migrations/0083_antivirus_adjuntos.py](../../core/migrations/0083_antivirus_adjuntos.py)
- [core/migrations/0084_antivirus_equipos.py](../../core/migrations/0084_antivirus_equipos.py)
- [core/migrations/0085_aviso_urgente_equipos.py](../../core/migrations/0085_aviso_urgente_equipos.py)
- [core/migrations/0086_portal_antivirus.py](../../core/migrations/0086_portal_antivirus.py)
- [core/migrations/0087_qfeeds_clientes.py](../../core/migrations/0087_qfeeds_clientes.py)
- [core/migrations/0088_unifi_dominios.py](../../core/migrations/0088_unifi_dominios.py)
- [core/migrations/0089_descargas_listas.py](../../core/migrations/0089_descargas_listas.py)
- [core/migrations/0090_dns_del_soc.py](../../core/migrations/0090_dns_del_soc.py)
- [core/migrations/0091_unifi_preventiva_salida.py](../../core/migrations/0091_unifi_preventiva_salida.py)
- [core/migrations/0092_reputacion_en_listas.py](../../core/migrations/0092_reputacion_en_listas.py)
- [core/migrations/0093_vulnerabilidades_equipos.py](../../core/migrations/0093_vulnerabilidades_equipos.py)
- [core/migrations/0094_accesos_equipos.py](../../core/migrations/0094_accesos_equipos.py)
- [core/migrations/0095_configuracion_segura_equipos.py](../../core/migrations/0095_configuracion_segura_equipos.py)
- [core/migrations/0096_integridad_archivos_equipos.py](../../core/migrations/0096_integridad_archivos_equipos.py)
- [core/migrations/0097_agentes_linux.py](../../core/migrations/0097_agentes_linux.py)
- [core/migrations/0098_evidencias_cumplimiento.py](../../core/migrations/0098_evidencias_cumplimiento.py)
- [core/migrations/0099_excepciones_configuracion.py](../../core/migrations/0099_excepciones_configuracion.py)
- [core/migrations/0100_whatsapp_y_webhook.py](../../core/migrations/0100_whatsapp_y_webhook.py)
- [core/migrations/0101_ajustes_empresa.py](../../core/migrations/0101_ajustes_empresa.py)
- [core/migrations/0102_multiempresa.py](../../core/migrations/0102_multiempresa.py)
- [core/migrations/0103_multiempresa_fase2.py](../../core/migrations/0103_multiempresa_fase2.py)
- [core/migrations/0104_multiempresa_fase3.py](../../core/migrations/0104_multiempresa_fase3.py)
- [core/migrations/0105_licencia.py](../../core/migrations/0105_licencia.py)
- [core/migrations/0106_panel_central.py](../../core/migrations/0106_panel_central.py)
- [core/migrations/0107_datos_regionales.py](../../core/migrations/0107_datos_regionales.py)
- [core/migrations/0108_microsoft365.py](../../core/migrations/0108_microsoft365.py)
- [core/migrations/0109_m365_avisos_portal.py](../../core/migrations/0109_m365_avisos_portal.py)
- [core/migrations/0110_barrido_indicadores.py](../../core/migrations/0110_barrido_indicadores.py)
- [core/migrations/0111_plan_seguridad.py](../../core/migrations/0111_plan_seguridad.py)
- [core/migrations/0112_plan_respuesta.py](../../core/migrations/0112_plan_respuesta.py)
- [core/migrations/0113_superficie_externa.py](../../core/migrations/0113_superficie_externa.py)
- [core/migrations/0114_guardia_soc.py](../../core/migrations/0114_guardia_soc.py)
- [core/migrations/0115_asistente_ia.py](../../core/migrations/0115_asistente_ia.py)
- [core/migrations/0116_virustotal.py](../../core/migrations/0116_virustotal.py)
- [core/migrations/0117_wazuh_node_report.py](../../core/migrations/0117_wazuh_node_report.py)
- [core/migrations/0118_epss.py](../../core/migrations/0118_epss.py)
