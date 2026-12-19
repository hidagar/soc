"""deploy/wazuh5/instalar_wazuh5.sh contra una VM simulada (M23, S.5b): pasos del asistente, huella, archivos del SOC,
alta del agente con token y retención de paquetes. Los programas del sistema y el asistente de Wazuh son falsos y
anotan cada llamada; el script se ejecuta de verdad con bash, sin red y sin root."""
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

SCRIPT = Path(settings.BASE_DIR) / 'deploy/wazuh5/instalar_wazuh5.sh'
PASSWORD = 'Contraseña-API-de-prueba.1'
TOKEN = 'eyJ0b2tlbi1kZS1wcnVlYmEi'
ASSISTANT = r'''#!/bin/bash
# Asistente falso: anota sus argumentos y deja lo que dejaría el oficial.
echo "asistente $*" >> "$ESTADO/log"
case "$1" in
  -g) mkdir -p wazuh-install-files wazuh-ca
      printf 'WAZUH_INDEXER_ADMIN_PASSWORD=otra\nWAZUH_MANAGER_API_PASSWORD=%s\n' "$CONTRASENA" > wazuh-install-files/credentials.env
      cp config.yml wazuh-install-files/ && echo clave > wazuh-ca/root-ca.key
      tar -cf wazuh-install-files.tar wazuh-install-files && rm -r wazuh-install-files ;;
  -wi) mkdir -p "$SOC_WAZUH5_RAIZ/etc/wazuh-indexer" ;;
  -wm) mkdir -p "$SOC_WAZUH5_RAIZ/etc/wazuh-manager" ;;
  -wd) mkdir -p "$SOC_WAZUH5_RAIZ/etc/wazuh-dashboard" ;;
esac
[ -f "$ESTADO/falla-$1" ] && exit 1
exit 0
'''
FAKES = {
    'curl': r'''#!/bin/bash
out=''; prev=''; for a in "$@"; do [[ $prev == -o ]] && out=$a; prev=$a; done
url=${@: -1}; [[ $url == -o ]] && url=${@: -3:1}
for a in "$@"; do [[ $a == https://* ]] && url=$a; done
echo "descarga $url" >> "$ESTADO/log"
case $url in
  */installation-assistant/*) cp "$ESTADO/asistente" "$out" ;;
  */GPG-KEY-WAZUH) echo 'clave armada' > "$out" ;;
  *) exit 22 ;;
esac
''',
    'gpg': r'''#!/bin/bash
if [[ $* == *--show-keys* ]]; then echo "fpr:::::::::$(cat "$ESTADO/huella"):"; else cat; fi
''',
    'apt-get': r'''#!/bin/bash
echo "apt-get $*${WAZUH_ENROLLMENT_TOKEN:+ (con token)}" >> "$ESTADO/log"
[[ -n ${WAZUH_ENROLLMENT_TOKEN:-} && $WAZUH_ENROLLMENT_TOKEN != "$TOKEN" ]] && echo "token distinto" >> "$ESTADO/log"
if [[ $* == *wazuh-agent=* ]]; then mkdir -p "$SOC_WAZUH5_RAIZ/var/ossec/etc"; echo '<ossec_config/>' > "$SOC_WAZUH5_RAIZ/var/ossec/etc/ossec.conf"; fi
exit 0
''',
    'apt-mark': '#!/bin/bash\necho "apt-mark $*" >> "$ESTADO/log"\n',
    'systemctl': '#!/bin/bash\necho "systemctl $*" >> "$ESTADO/log"\n',
    'chown': '#!/bin/bash\nexit 0\n',
    'ip': '#!/bin/bash\necho "2: eth0    inet $(cat "$ESTADO/ip")/24 brd 172.20.10.255 scope global eth0"\n',
    'nproc': '#!/bin/bash\necho 4\n',
    'df': '#!/bin/bash\necho "Filesystem 1024-blocks Used Available Capacity Mounted"; echo "/dev/sda1 300000000 1000 200000000 1% /"\n',
    'authd': '#!/bin/bash\necho "authd $*" >> "$ESTADO/log"\necho "$TOKEN"\necho "detalles del token" >&2\n',
}


class InstallerTests(SimpleTestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root, self.state, self.bin = self.tmp / 'raiz', self.tmp / 'estado', self.tmp / 'bin'
        for folder in (self.root / 'etc/systemd/system', self.state, self.bin):
            folder.mkdir(parents=True)
        for name, body in FAKES.items():
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        (self.state / 'asistente').write_text(ASSISTANT)
        (self.state / 'ip').write_text('172.20.10.20')
        (self.state / 'huella').write_text('0DCFCA5547B19D2A6099506096B3EE5F29111145')
        (self.state / 'log').write_text('')
        (self.tmp / 'os-release').write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
        (self.tmp / 'meminfo').write_text('MemTotal:       16000000 kB\n')
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_script(self, *args, assistant_sha=None):
        env = {'PATH': f'{self.bin}:/usr/bin:/bin', 'ESTADO': str(self.state), 'SOC_WAZUH5_RAIZ': str(self.root),
               'SOC_OS_RELEASE': str(self.tmp / 'os-release'), 'SOC_MEMINFO': str(self.tmp / 'meminfo'),
               'SOC_WAZUH5_AUTHD': str(self.bin / 'authd'), 'CONTRASENA': PASSWORD, 'TOKEN': TOKEN, 'HOME': str(self.tmp)}
        return subprocess.run(['bash', str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60)

    def log(self):
        return (self.state / 'log').read_text().splitlines()

    def sha(self):
        import hashlib
        return hashlib.sha256(ASSISTANT.encode()).hexdigest()

    def test_install_step_by_step_with_the_final_ip_and_leaves_the_soc_files(self):
        result = self.run_script('--aplicar', '--ip', '172.20.10.20', '--nombre', 'wazuh-soc', '--sha256', self.sha(), '--si')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        steps = [line for line in self.log() if line.startswith('asistente')]
        self.assertEqual(steps, ['asistente -g -id', 'asistente -wi indexer -id', 'asistente -s -id',
                                 'asistente -wm manager -id', 'asistente -wd dashboard -id'], 'por pasos, nunca -a')
        config = (self.root / 'root/wazuh5-instalacion/config.yml').read_text()
        for group in ('indexer', 'manager', 'dashboard'):
            self.assertIn(f'  {group}:\n    - name: {group}\n      ip:\n        - "172.20.10.20"\n        - "127.0.0.1"\n'
                          '      dns:\n        - "wazuh-soc"\n', config)
        tar = self.root / 'home/deploy/soc-setup/wazuh-install-files.tar'
        self.assertEqual(oct(tar.stat().st_mode & 0o777), '0o600')
        self.assertTrue((self.root / 'etc/soc-nodo/wazuh-ca/root-ca.key').is_file())
        admin = self.root / 'etc/soc-nodo/api-admin.json'
        self.assertEqual(json.loads(admin.read_text()), {'username': 'wazuh', 'password': PASSWORD})
        self.assertEqual(oct(admin.stat().st_mode & 0o777), '0o600')
        self.assertIn('authd --create-enrollment-token --address 172.20.10.20 --ttl 1h --max-uses 1 '
                      '--description agente del servidor del SOC', self.log())
        install = [line for line in self.log() if 'wazuh-agent=5.0.0-1' in line]
        self.assertEqual(len(install), 1)
        self.assertTrue(install[0].endswith('(con token)'))
        self.assertNotIn('token distinto', self.log())
        sso = (self.root / 'etc/wazuh-dashboard/opensearch_dashboards_sso.yml').read_text()
        self.assertIn('opensearch.hosts: https://172.20.10.20:9200', sso)
        self.assertIn('apt-mark hold wazuh-indexer wazuh-manager wazuh-dashboard wazuh-agent', self.log())
        self.assertTrue((self.root / 'etc/apt/sources.list.d/wazuh.list').read_text().startswith(
            '#deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/production/5.x/apt/ stable main'))
        output = result.stdout + result.stderr + (self.root / 'var/log/soc-wazuh5-instalacion.log').read_text()
        self.assertNotIn(PASSWORD, output)
        self.assertNotIn(TOKEN, output)
        # Repetir no reinstala nada: solo completa lo que falte.
        before = len(self.log())
        again = self.run_script('--aplicar', '--ip', '172.20.10.20', '--si')
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        new = self.log()[before:]
        self.assertFalse([line for line in new if line.startswith(('asistente', 'authd', 'descarga'))], new)
        self.assertEqual(self.run_script('--comprobar', '--ip', '172.20.10.20').returncode, 0)

    def test_a_different_fingerprint_or_wrong_repository_key_stops_before_running_anything(self):
        result = self.run_script('--aplicar', '--ip', '172.20.10.20', '--sha256', '0' * 64, '--si')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no coincide', result.stderr)
        self.assertFalse([line for line in self.log() if line.startswith('asistente')])
        (self.state / 'huella').write_text('ABCDEF0000000000000000000000000000000000')
        result = self.run_script('--aplicar', '--ip', '172.20.10.20', '--sha256', self.sha(), '--si')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('clave del repositorio', result.stderr)
        self.assertFalse([line for line in self.log() if line.startswith(('authd', 'apt-get install'))])
        self.assertFalse((self.root / 'etc/apt/sources.list.d/wazuh.list').exists())

    def test_the_ip_must_be_of_this_vm_and_not_loopback(self):
        (self.state / 'ip').write_text('172.20.10.22')
        result = self.run_script('--aplicar', '--ip', '172.20.10.20', '--sha256', self.sha(), '--si')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no es una dirección de esta VM', result.stdout)
        self.assertEqual(self.log(), [])
        for bad in ('127.0.0.1', '::1', 'wazuh', ''):
            with self.subTest(ip=bad):
                self.assertNotEqual(self.run_script('--comprobar', '--ip', bad).returncode, 0)

    def test_a_failed_assistant_step_stops_and_says_where(self):
        (self.state / 'falla--wm').write_text('')
        result = self.run_script('--aplicar', '--ip', '172.20.10.20', '--sha256', self.sha(), '--si')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('«-wm manager»', result.stderr)
        self.assertNotIn('asistente -wd dashboard -id', self.log())
        self.assertFalse((self.root / 'etc/soc-nodo/api-admin.json').exists())

    def test_the_dashboards_sync_reads_the_wazuh5_credentials(self):
        from core.wazuh_clientes import load
        sync = load('sync_wazuh_dashboards')
        archive = self.tmp / 'wazuh-install-files.tar'
        with tarfile.open(archive, 'w') as tar:
            for name, body in (('wazuh-install-files/credentials.env', b"WAZUH_INDEXER_ADMIN_PASSWORD='Admin.5'\n"),):
                info = tarfile.TarInfo(name)
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
        sync.ARCHIVE = archive
        import base64
        self.assertEqual(base64.b64decode(sync.credentials()).decode(), 'admin:Admin.5')
        with tarfile.open(archive, 'w') as tar:
            body = b"# Admin user for the web user interface and Wazuh indexer.\n  indexer_username: 'admin'\n  indexer_password: 'Admin.4'\n"
            info = tarfile.TarInfo('wazuh-install-files/wazuh-passwords.txt')
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
        self.assertEqual(base64.b64decode(sync.credentials()).decode(), 'admin:Admin.4', 'Wazuh 4 como antes')
        os.unlink(archive)
