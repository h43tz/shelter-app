#!/usr/bin/env node
// Compila en Release (sin Metro), instala y abre la app en el iPhone físico vinculado.
// Uso: yarn ios [nombre del iPhone]. Para el simulador: yarn ios:sim
const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const ENV = { ...process.env, PATH: `/opt/homebrew/bin:${process.env.PATH || ''}` };
const DERIVED_DATA = '/tmp/shelter-release-dd';
const APP_PATH = path.join(DERIVED_DATA, 'Build/Products/Release-iphoneos/shelter.app');
const BUNDLE_ID = 'com.shelterlocal.app';
const WAIT_SECONDS = 60;

const wantedName = process.argv[2];
const log = (msg) => console.log(`[shelter] ${msg}`);
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function fail(msg) {
  console.error(`[shelter] ERROR: ${msg}`);
  process.exit(1);
}

function run(cmd, args, errorMsg) {
  const res = spawnSync(cmd, args, { cwd: ROOT, env: ENV, stdio: 'inherit' });
  if (res.status !== 0) fail(errorMsg);
}

function listIphones() {
  const jsonPath = path.join(os.tmpdir(), `shelter-devices-${process.pid}.json`);
  const res = spawnSync('xcrun', ['devicectl', 'list', 'devices', '--json-output', jsonPath], {
    env: ENV,
    encoding: 'utf8',
  });
  if (res.status !== 0) fail(`devicectl no pudo listar dispositivos:\n${res.stderr}`);
  const devices = JSON.parse(fs.readFileSync(jsonPath, 'utf8')).result.devices;
  fs.unlinkSync(jsonPath);

  return devices
    .filter((d) => d.hardwareProperties?.platform === 'iOS' && d.hardwareProperties?.reality === 'physical')
    .map((d) => ({
      id: d.identifier,
      name: d.deviceProperties?.name ?? d.identifier,
      developerMode: d.deviceProperties?.developerModeStatus,
      paired: d.connectionProperties?.pairingState === 'paired',
      tunnel: d.connectionProperties?.tunnelState,
      wired: d.connectionProperties?.transportType === 'wired',
    }));
}

function findIphone() {
  // "disconnected" es un túnel inactivo: el equipo está disponible y se reconecta al usarlo.
  // Sólo "unavailable" significa que la Mac no lo alcanza.
  return listIphones()
    .filter((d) => d.paired && d.tunnel !== 'unavailable')
    .filter((d) => !wantedName || d.name === wantedName)
    .sort((a, b) => Number(b.wired) - Number(a.wired))[0];
}

function waitForIphone() {
  for (let elapsed = 0; elapsed <= WAIT_SECONDS; elapsed += 3) {
    const device = findIphone();
    if (device) return device;
    if (elapsed === 0) log(`No veo el iPhone. Enchufalo y desbloquealo (espero ${WAIT_SECONDS}s)...`);
    sleep(3000);
  }
  const known = listIphones().map((d) => `  - ${d.name}: ${d.tunnel}`).join('\n');
  return fail(`no hay ningún iPhone disponible.\n${known}\nPara usar el simulador: yarn ios:sim`);
}

function launchApp(device) {
  for (let elapsed = 0; elapsed <= WAIT_SECONDS; elapsed += 3) {
    const res = spawnSync(
      'xcrun',
      ['devicectl', 'device', 'process', 'launch', '--terminate-existing', '--device', device.id, BUNDLE_ID],
      { env: ENV, encoding: 'utf8' }
    );
    if (res.status === 0) return;
    const output = `${res.stdout}${res.stderr}`;
    if (!/Locked/.test(output)) fail(`se instaló, pero no se pudo abrir:\n${output}`);
    if (elapsed === 0) log(`${device.name} está bloqueado. Desbloquealo y la abro (espero ${WAIT_SECONDS}s)...`);
    sleep(3000);
  }
  fail('la app quedó instalada, pero el iPhone siguió bloqueado. Abrila a mano.');
}

const device = waitForIphone();
log(`iPhone: ${device.name} (${device.wired ? 'cable' : 'WiFi'})`);
if (device.developerMode === 'disabled') {
  fail('activá Ajustes → Privacidad y seguridad → Modo desarrollador en el iPhone.');
}

run(process.execPath, [path.join(__dirname, 'patch-expo-jsi.js')], 'falló el parche de expo-modules-jsi.');

if (!fs.existsSync(path.join(ROOT, 'ios/shelter.xcworkspace'))) {
  log('Generando el proyecto iOS...');
  run('node', ['node_modules/.bin/expo', 'prebuild', '--platform', 'ios'], 'falló expo prebuild.');
}

log('Compilando Release (sin Metro)...');
run(
  'xcodebuild',
  [
    '-quiet',
    '-workspace', 'ios/shelter.xcworkspace',
    '-scheme', 'shelter',
    '-configuration', 'Release',
    '-destination', 'generic/platform=iOS',
    '-derivedDataPath', DERIVED_DATA,
    '-allowProvisioningUpdates',
    'build',
  ],
  'falló la compilación (el error está arriba).'
);

log(`Instalando en ${device.name}...`);
run(
  'xcrun',
  ['devicectl', 'device', 'install', 'app', '--device', device.id, APP_PATH],
  'falló la instalación (el error está arriba).'
);

log('Abriendo la app...');
launchApp(device);
log(`Listo: shelter está abierta en ${device.name}.`);
