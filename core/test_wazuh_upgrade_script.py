"""deploy/wazuh/actualizar_4_14.sh contra un servidor simulado: orden de los pasos y qué pasa cuando algo falla.

Los programas del sistema (systemctl, apt, curl, filebeat, la herramienta de seguridad del indexador y wazuh-control)
se sustituyen por versiones falsas que anotan cada llamada; el script se ejecuta de verdad con bash.
"""
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

SCRIPT = Path(settings.BASE_DIR) / 'deploy/wazuh/actualizar_4_14.sh'
REPO_LINE = 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main\n'

FAKES = {
    'systemctl': r'''#!/bin/bash
echo "systemctl $*" >> "$ESTADO/log"
cmd=$1; shift
case $cmd in
  is-active)
    quiet=0; [[ $1 == --quiet ]] && { quiet=1; shift; }
    rc=0
    for u in "$@"; do s=$(cat "$ESTADO/svc/${u%.service}" 2>/dev/null || echo inactive); [[ $quiet == 0 ]] && echo "$s"; [[ $s == active ]] || rc=3; done
    exit $rc ;;
  start) for u in "$@"; do n=${u%.service}; if [[ $n == soc-wazuh-https && $(cat "$ESTADO/pkg/wazuh-manager") != 4.14.8-1 && ! -f $ESTADO/motor-sincronizado ]]; then echo activating > "$ESTADO/svc/$n"; else echo active > "$ESTADO/svc/$n"; fi; done ;;
  stop) for u in "$@"; do echo inactive > "$ESTADO/svc/${u%.service}"; done ;;
esac
exit 0
''',
    'dpkg-query': r'''#!/bin/bash
cat "$ESTADO/pkg/${@: -1}" 2>/dev/null || exit 1
''',
    'apt-get': r'''#!/bin/bash
echo "apt-get $*" >> "$ESTADO/log"
for a in "$@"; do case $a in *=*-*) p=${a%%=*}; v=${a#*=}; echo -n "$v" > "$ESTADO/pkg/$p" ;; esac; done
exit 0
''',
    'apt-cache': r'''#!/bin/bash
echo " $2 | 4.14.11-1 | https://packages.wazuh.com/4.x/apt stable/main amd64 Packages"
echo " $2 | 4.14.8-1 | https://packages.wazuh.com/4.x/apt stable/main amd64 Packages"
''',
    'apt-mark': '#!/bin/bash\necho "apt-mark $*" >> "$ESTADO/log"\n',
    'filebeat': '#!/bin/bash\necho "filebeat $*" >> "$ESTADO/log"\n',
    'curl': r'''#!/bin/bash
args="$*"
out=""; prev=""
for a in "$@"; do [[ $prev == -o ]] && out=$a; prev=$a; done
if [[ -n $out ]]; then
  echo "descarga ${@: -1}" >> "$ESTADO/log"
  if [[ $out == *.tar.gz ]]; then tar czf "$out" -C "$ESTADO/modulo" wazuh; else echo '{}' > "$out"; fi
  exit 0
fi
[[ $(cat "$ESTADO/svc/wazuh-indexer") == active ]] || { echo "curl: (7) Failed to connect" >&2; exit 7; }
case $args in
  *_cluster/health*) echo '{"status":"green","unassigned_shards":0}' ;;
  *_security/api/internalusers*)
    if [[ -f $ESTADO/perdida && -f $ESTADO/aplicada ]]; then echo '{"admin":{"reserved":true}}';
    else echo '{"admin":{"reserved":true},"soc_portal_reader":{"reserved":false}}'; fi ;;
  *_security/api/rolesmapping*) echo '{"all_access":{},"soc_portal_reader":{},"soc_vulnerabilities_reader":{}}' ;;
  *_security/api/roles*) echo '{"all_access":{"static":true},"soc_portal_reader":{},"soc_vulnerabilities_reader":{}}' ;;
  *_cluster/settings*) echo "indexador asignación ${args##*enable\":\"}" >> "$ESTADO/log"; echo '{"acknowledged":true}' ;;
  *_flush*) echo "indexador flush" >> "$ESTADO/log"; echo '{}' ;;
  *) echo "curl inesperado: $args" >&2; exit 22 ;;
esac
''',
    'security-init': r'''#!/bin/bash
if [[ $* == *-backup* ]]; then
  echo "seguridad copia" >> "$ESTADO/log"
  dir=$(echo "$*" | sed -E 's/.*-backup ([^ ]+).*/\1/')
  if [[ -f $ESTADO/copia-incompleta ]]; then printf '_meta:\n  type: "internalusers"\nadmin:\n  reserved: true\n' > "$dir/internal_users.yml";
  else printf '_meta:\n  type: "internalusers"\nadmin:\n  reserved: true\n"soc_portal_reader":\n  hash: "x"\n' > "$dir/internal_users.yml"; fi
  printf 'soc_portal_reader:\n  cluster_permissions: []\nsoc_vulnerabilities_reader:\n  index_permissions: []\n' > "$dir/roles.yml"
  printf 'all_access:\n  users: []\nsoc_portal_reader:\n  users: []\nsoc_vulnerabilities_reader:\n  users: []\n' > "$dir/roles_mapping.yml"
else
  echo "seguridad aplicar" >> "$ESTADO/log"; touch "$ESTADO/aplicada"
fi
''',
    'sincronizar-motor': r'''#!/bin/bash
echo "motor sincronizado" >> "$ESTADO/log"
[[ -f $ESTADO/sincronizar-falla ]] && exit 1
touch "$ESTADO/motor-sincronizado"
''',
    'wazuh-control': r'''#!/bin/bash
v=$(cat "$ESTADO/pkg/wazuh-manager"); echo "WAZUH_VERSION=\"v${v%-*}\""; echo 'WAZUH_REVISION="rc1"'; echo 'WAZUH_TYPE="server"'
''',
}


class UpgradeScriptTests(SimpleTestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.state, self.root, self.bin = self.tmp / 'estado', self.tmp / 'raiz', self.tmp / 'bin'
        for d in ('svc', 'pkg', 'modulo/wazuh'):
            (self.state / d).mkdir(parents=True)
        (self.state / 'modulo/wazuh/module.yml').write_text('nuevo\n')
        (self.state / 'log').write_text('')
        for unit in ('wazuh-indexer', 'wazuh-manager', 'filebeat', 'wazuh-dashboard', 'soc-wazuh-https-db', 'soc-wazuh-https',
                     'soc-https-delivery.timer'):
            (self.state / 'svc' / unit).write_text('active')
        for pkg in ('wazuh-indexer', 'wazuh-manager', 'wazuh-dashboard'):
            (self.state / 'pkg' / pkg).write_text('4.14.8-1')
        for path, text in (('etc/wazuh-indexer/jvm.options', '-Xms4g\n'), ('etc/wazuh-indexer/certs/root-ca.pem', ''),
                           ('etc/wazuh-dashboard/opensearch_dashboards.yml', 'server.host: 0.0.0.0\n'),
                           ('etc/filebeat/filebeat.yml', 'output: {}\n'), ('usr/share/filebeat/module/wazuh/module.yml', 'viejo\n'),
                           ('var/ossec/etc/ossec.conf', '<ossec_config/>\n'), ('etc/apt/sources.list.d/wazuh.list', '#' + REPO_LINE)):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(text)
        (self.root / 'etc/wazuh-indexer/opensearch-security').mkdir()
        self.bin.mkdir()
        for name, body in FAKES.items():
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)

    def run_script(self, mode, answer='ACTUALIZAR\n', **env):
        env = {**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'ESTADO': str(self.state), 'SOC_WAZUH_RAIZ': str(self.root),
               'SOC_WAZUH_PRUEBA': '1', 'SOC_WAZUH_ESPERA': '0', 'SOC_WAZUH_MINIMO_GB': '0', 'SOC_WAZUH_TRABAJO': str(self.tmp / 'trabajo'),
               'SOC_WAZUH_BLOQUEO': str(self.tmp / 'bloqueo'), 'SOC_WAZUH_SECURITY_INIT': str(self.bin / 'security-init'),
               'SOC_WAZUH_CONTROL': str(self.bin / 'wazuh-control'), 'SOC_WAZUH_MOTOR_SINCRONIZAR': str(self.bin / 'sincronizar-motor'), **env}
        return subprocess.run(['bash', str(SCRIPT), mode], input=answer, env=env, capture_output=True, text=True, timeout=60)

    def log(self):
        return (self.state / 'log').read_text().splitlines()

    def position(self, text):
        lines = self.log()
        return next(i for i, line in enumerate(lines) if text in line)

    def service(self, unit):
        return (self.state / 'svc' / unit).read_text().strip()

    def test_upgrades_in_order_and_leaves_everything_running(self):
        result = self.run_script('--aplicar')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for pkg in ('wazuh-indexer', 'wazuh-manager', 'wazuh-dashboard'):
            self.assertEqual((self.state / 'pkg' / pkg).read_text(), '4.14.11-1')
        steps = ['seguridad copia', 'systemctl stop soc-wazuh-https-db.service soc-wazuh-https.service soc-https-delivery.timer',
                 'indexador asignación primaries', 'systemctl stop wazuh-indexer', 'wazuh-indexer=4.14.11-1', 'seguridad aplicar',
                 'indexador asignación all', 'wazuh-manager=4.14.11-1', 'descarga https://packages.wazuh.com/4.x/filebeat/wazuh-filebeat-0.5.tar.gz',
                 'filebeat setup --pipelines', 'wazuh-dashboard=4.14.11-1', 'motor sincronizado', 'systemctl start soc-wazuh-https-db.service',
                 'apt-mark hold']
        positions = [self.position(step) for step in steps]
        self.assertEqual(positions, sorted(positions))
        self.assertTrue(all('--force-confold' in line for line in self.log() if 'apt-get install' in line))  # se conserva vuestra configuración
        self.assertIn('v4.14.11/extensions/elasticsearch/7.x/wazuh-template.json', '\n'.join(self.log()))
        for unit in ('wazuh-indexer', 'wazuh-manager', 'filebeat', 'wazuh-dashboard', 'soc-wazuh-https', 'soc-https-delivery.timer'):
            self.assertEqual(self.service(unit), 'active', unit)
        self.assertEqual((self.root / 'etc/apt/sources.list.d/wazuh.list').read_text(), '#' + REPO_LINE)  # repositorio cerrado otra vez
        self.assertEqual((self.root / 'usr/share/filebeat/module/wazuh/module.yml').read_text(), 'nuevo\n')
        work = self.tmp / 'trabajo'
        self.assertEqual((work / 'jvm.options.old').read_text(), '-Xms4g\n')
        with tarfile.open(work / 'ossec-etc.tgz') as archive:
            self.assertIn('var/ossec/etc/ossec.conf', archive.getnames())
        self.assertTrue(list(work.glob('registro-*.log')))
        self.assertIn('Seguridad igual que antes', result.stdout)

    def test_an_incomplete_security_backup_stops_before_touching_anything(self):
        (self.state / 'copia-incompleta').touch()
        result = self.run_script('--aplicar')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('internal_users.yml → soc_portal_reader', result.stdout + result.stderr)
        self.assertIn('No se ha parado nada', result.stdout + result.stderr)
        self.assertFalse([line for line in self.log() if line.startswith('systemctl stop') or 'apt-get install' in line])
        self.assertEqual(self.service('soc-wazuh-https'), 'active')
        self.assertEqual((self.root / 'etc/apt/sources.list.d/wazuh.list').read_text(), '#' + REPO_LINE)

    def test_security_lost_after_the_upgrade_stops_and_starts_everything_again(self):
        (self.state / 'perdida').touch()
        result = self.run_script('--aplicar')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no coincide con la de antes', result.stdout + result.stderr)
        self.assertNotIn('wazuh-manager=4.14.11-1', '\n'.join(self.log()))  # no sigue con el gestor
        for unit in ('wazuh-indexer', 'wazuh-manager', 'filebeat', 'wazuh-dashboard', 'soc-wazuh-https', 'soc-https-delivery.timer'):
            self.assertEqual(self.service(unit), 'active', unit)
        self.assertIn('restaurar el snapshot', result.stdout + result.stderr)

    def test_check_mode_and_cancel_change_nothing(self):
        result = self.run_script('--comprobar')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Listo para --aplicar', result.stdout)
        self.assertIn('soc_portal_reader', result.stdout)
        result = self.run_script('--aplicar', answer='no\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Cancelado', result.stdout + result.stderr)
        changes = [line for line in self.log() if line.split()[:2] in (['systemctl', 'stop'], ['systemctl', 'start'])
                   or line.startswith(('apt-get', 'apt-mark', 'seguridad', 'indexador'))]
        self.assertEqual(changes, [])
        self.assertEqual((self.root / 'etc/apt/sources.list.d/wazuh.list').read_text(), '#' + REPO_LINE)

    def test_never_goes_to_wazuh_5_and_stops_if_wazuh_is_down(self):
        result = self.run_script('--aplicar', SOC_WAZUH_OBJETIVO='5.0.0-1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Wazuh 5 no es compatible', result.stderr)
        (self.state / 'svc/wazuh-manager').write_text('inactive')
        result = self.run_script('--aplicar')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse([line for line in self.log() if 'apt-get install' in line or line.startswith('seguridad')])

    def test_an_engine_that_does_not_start_is_reported_without_undoing_the_upgrade(self):
        (self.state / 'sincronizar-falla').touch()  # como el 17/12: el perfil privado no se pudo sincronizar
        result = self.run_script('--aplicar')
        self.assertNotEqual(result.returncode, 0)
        out = result.stdout + result.stderr
        self.assertIn('Wazuh está actualizado, pero falta esto', out)
        self.assertIn('soc-wazuh-https.service está «activating»', out)
        self.assertEqual((self.state / 'pkg/wazuh-manager').read_text(), '4.14.11-1')
        self.assertIn('apt-mark hold', '\n'.join(self.log()))  # el bloqueo se aplica igual
        self.assertEqual(self.service('wazuh-manager'), 'active')
