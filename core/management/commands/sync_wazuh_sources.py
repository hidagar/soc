"""Run as root from a restricted systemd timer, never from a web request."""

import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from core.models import Device, ExportConfiguration
from core.provisioning import PORT


CONFIG_PATH = Path("/var/ossec/etc/ossec.conf")
REMOTE_BLOCK = re.compile(r"<remote>.*?</remote>", re.DOTALL)
AGENT_CONFIG = Path("/var/ossec/etc/ossec.conf")  # el agente 5.x del servidor (Wazuh 5 lleva el gestor a /var/wazuh-manager)
PROJECT_ROOT = Path(__file__).resolve().parents[3]
UNIFI_FILES = (
    (PROJECT_ROOT / "deploy/wazuh/soc_unifi_decoder.xml", Path("/var/ossec/etc/decoders/soc_unifi_decoder.xml")),
    (PROJECT_ROOT / "deploy/wazuh/soc_unifi_rules.xml", Path("/var/ossec/etc/rules/soc_unifi_rules.xml")),
)
ZENARMOR_FILES = (
    (PROJECT_ROOT / 'deploy/wazuh/soc_zenarmor_decoder.xml', Path('/var/ossec/etc/decoders/010_zenarmor.xml')),
    (PROJECT_ROOT / 'deploy/wazuh/soc_zenarmor_rules.xml', Path('/var/ossec/etc/rules/100_zenarmor.xml')),
)


def add_sources(contents, sources):
    def validate(document):
        without_declaration = re.sub(r"^\s*<\?xml[^>]+\?>", "", document, count=1)
        ET.fromstring("<soc-root>" + without_declaration + "</soc-root>")

    validate(contents)
    for match in REMOTE_BLOCK.finditer(contents):
        node = ET.fromstring(match.group())
        if node.findtext("connection", "").strip() != "syslog" or node.findtext("port", "").strip() != str(PORT):
            continue
        existing = {item.text.strip() for item in node.findall("allowed-ips") if item.text}
        additions = sorted(set(sources) - existing)
        if not additions:
            return contents, False
        addition = "".join(f"    <allowed-ips>{ip}</allowed-ips>\n" for ip in additions)
        replacement = match.group().replace("</remote>", addition + "  </remote>", 1)
        updated = contents[:match.start()] + replacement + contents[match.end():]
        validate(updated)
        return updated, True
    raise ValueError(f"No se encontró el receptor syslog UDP {PORT} en Wazuh.")


def _replace_file(path, data, previous_stat=None, user="wazuh", group_name="wazuh", mode=0o660):
    import pwd
    import grp
    if previous_stat is not None:
        owner, group = previous_stat.st_uid, previous_stat.st_gid
    else:
        owner, group = pwd.getpwnam(user).pw_uid, grp.getgrnam(group_name).gr_gid
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.soc-", delete=False) as handle:
        temp_path = Path(handle.name)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chown(temp_path, owner, group)
        os.chmod(temp_path, (previous_stat.st_mode & 0o777) if previous_stat else mode)
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


def _validate_xml_fragments(contents):
    ET.fromstring("<soc-root>" + contents + "</soc-root>")


def _systemctl(*args, timeout=90):
    return subprocess.run(["/usr/bin/systemctl", *args], capture_output=True, text=True, timeout=timeout)


def apply_rsyslog(sources):
    """Wazuh 5 (M22, 22.3): los emisores van a la configuración de rsyslog en lugar de `<allowed-ips>`.

    Como en Wazuh 4, la lista solo crece. Se valida con `rsyslogd -N1` (toda la configuración del sistema) y solo se
    reinicia rsyslog si el archivo cambia; ante cualquier fallo se restaura el anterior. El receptor queda listo solo
    si rsyslog y el agente están activos y el agente lee los archivos de los emisores.
    """
    from core import wazuh5_syslog
    path = Path(wazuh5_syslog.CONFIG)
    old_data = path.read_bytes() if path.exists() else None
    old_stat = path.stat() if path.exists() else None
    allowed = wazuh5_syslog.sources_in(old_data.decode("utf-8") if old_data else "") | set(sources)
    desired = wazuh5_syslog.render(allowed, PORT).encode("utf-8")
    if desired != old_data:
        if old_data is not None:
            shutil.copy2(path, path.with_name(f".{path.name}.soc-backup-{datetime.now(timezone.utc):%Y%m%d%H%M%S}"))
        try:
            _replace_file(path, desired, old_stat, user="root", group_name="root", mode=0o644)
            check = subprocess.run(["/usr/sbin/rsyslogd", "-N1"], capture_output=True, text=True, timeout=45)
            if check.returncode != 0:
                raise CommandError("rsyslog rechazó la configuración de los emisores.")
            if _systemctl("restart", "rsyslog").returncode != 0:
                raise CommandError("rsyslog no inició con la configuración nueva.")
        except (OSError, subprocess.TimeoutExpired, CommandError) as exc:
            _restore([(path, old_data, old_stat)])
            _systemctl("restart", "rsyslog")
            raise CommandError("No se pudo aplicar la configuración de rsyslog; se restauró la anterior.") from exc
    for unit, name in (("rsyslog", "rsyslog"), ("wazuh-agent", "El agente de Wazuh del servidor")):
        if _systemctl("is-active", unit, timeout=10).stdout.strip() != "active":
            raise CommandError(f"{name} no está activo; no se marca el receptor como listo.")
    agent = AGENT_CONFIG.read_text(encoding="utf-8") if AGENT_CONFIG.exists() else ""
    if f"<location>{wazuh5_syslog.DIRECTORY}/*.log</location>" not in agent:
        raise CommandError("El agente del servidor no lee los archivos de los emisores (deploy/wazuh5/ingesta).")


def _restore(changes):
    for path, old_data, old_stat in reversed(changes):
        if old_data is None:
            path.unlink(missing_ok=True)
        else:
            _replace_file(path, old_data, old_stat)


class Command(BaseCommand):
    help = "Sincroniza orígenes syslog y reglas UniFi y Zenarmor con Wazuh."

    def handle(self, *args, **options):
        if os.geteuid() != 0:
            raise CommandError("Este comando debe ejecutarse como root mediante systemd.")
        all_configs = list(ExportConfiguration.objects.filter(
            status=ExportConfiguration.Status.CONFIGURED,
        ).select_related("device"))
        configs = [row for row in all_configs if row.source_ip]
        from core.secure_logs import active_channels,ensure_local_guard
        channels=list(active_channels())
        if channels:ensure_local_guard()
        sources = []
        for config in configs:
            source = ipaddress.ip_address(config.source_ip)
            if source.version == 4:
                sources.append(str(source))
        sources.extend(channel.source_identity for channel in channels)
        from django.conf import settings
        if getattr(settings, "SOC_WAZUH_VERSION", 4) == 5:
            apply_rsyslog(sources)
        else:
            self.apply_wazuh4(all_configs, sources)
        from core.source_ownership import synchronize,desired
        ownership_before=desired()
        ExportConfiguration.objects.filter(pk__in=[row.pk for row in configs]).update(receiver_ready=True)
        from core.models import SecureLogChannel
        SecureLogChannel.objects.filter(pk__in=[channel.pk for channel in channels]).update(receiver_ready=True)
        synchronize(expected_before=ownership_before)
        from core.onboarding_verification import verify_pending_onboardings
        confirmed = verify_pending_onboardings()
        self.stdout.write(f"Asistente: {confirmed} equipo(s) verificados con eventos reales de Wazuh.")
        self.stdout.write(f"Receptor activo; {len(sources)} IP de origen registradas.")

    def apply_wazuh4(self, all_configs, sources):
        contents = CONFIG_PATH.read_text(encoding="utf-8")
        try:
            updated, changed = add_sources(contents, sources)
        except (ET.ParseError, ValueError) as exc:
            raise CommandError(str(exc)) from exc
        planned = []
        if changed:
            planned.append((CONFIG_PATH, updated.encode("utf-8")))
        # Prepared for all registered OPNsense receivers, including a later wizard upgrade.
        if any(row.device.vendor == Device.Vendor.OPNSENSE for row in all_configs):
            for source_path, destination_path in ZENARMOR_FILES:
                desired = source_path.read_bytes()
                _validate_xml_fragments(desired.decode('utf-8'))
                if not destination_path.exists() or destination_path.read_bytes() != desired:
                    planned.append((destination_path, desired))
        if any(row.device.vendor == Device.Vendor.UNIFI for row in all_configs):
            try:
                for source_path, destination_path in UNIFI_FILES:
                    desired = source_path.read_bytes()
                    _validate_xml_fragments(desired.decode("utf-8"))
                    if not destination_path.exists() or destination_path.read_bytes() != desired:
                        planned.append((destination_path, desired))
            except (OSError, UnicodeError, ET.ParseError) as exc:
                raise CommandError("No se pudieron preparar las reglas UniFi de Wazuh.") from exc
        changes = []
        try:
            for path, data in planned:
                old_data = path.read_bytes() if path.exists() else None
                old_stat = path.stat() if path.exists() else None
                if old_data is not None:
                    backup = path.with_name(f"{path.name}.soc-backup-{datetime.now(timezone.utc):%Y%m%d%H%M%S}")
                    shutil.copy2(path, backup)
                _replace_file(path, data, old_stat)
                changes.append((path, old_data, old_stat))
            if changes:
                check = subprocess.run(["/var/ossec/bin/wazuh-analysisd", "-t"], capture_output=True, text=True, timeout=45)
                if check.returncode != 0 or "duplicated" in (check.stdout + check.stderr).lower():
                    raise CommandError("Wazuh rechazó las reglas o detectó identificadores duplicados.")
                result = subprocess.run(["/usr/bin/systemctl", "restart", "wazuh-manager"], capture_output=True, timeout=90)
                if result.returncode != 0:
                    raise CommandError("Wazuh no inició con la configuración nueva.")
        except (OSError, subprocess.TimeoutExpired, CommandError) as exc:
            if changes:
                _restore(changes)
                subprocess.run(["/usr/bin/systemctl", "restart", "wazuh-manager"], capture_output=True, timeout=90)
            raise CommandError("No se pudo aplicar la configuración Wazuh; se restauró la anterior.") from exc
        active = subprocess.run(["/usr/bin/systemctl", "is-active", "wazuh-manager"], capture_output=True, text=True, timeout=10)
        if active.stdout.strip() != "active":
            raise CommandError("Wazuh no está activo; no se marca el receptor como listo.")
