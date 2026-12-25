// Expo SDK 58 requiere Xcode 26.4+. Con Xcode 26.2 (Swift 6.2) expo-modules-jsi no compila:
// "sending 'slot' risks causing data races". Se aplica el mismo workaround que Expo usa en
// JavaScriptRuntime.swift. Borrar este script (y su uso en "ios") al actualizar Xcode.
const fs = require('fs');
const path = require('path');

const file = path.join(
  __dirname,
  '../node_modules/expo-modules-jsi/apple/Sources/ExpoModulesJSI/Runtime/Values/JavaScriptObject.swift'
);

const DECL = '    nonisolated(unsafe) let slot = buffer.baseAddress!\n';
const DECL_PATCHED = `${DECL}    let sendableSlot = UncheckedSendable(slot)\n`;
const USE = 'try encode(JavaScriptValue.Slot(slot), runtime)';
const USE_PATCHED = 'try encode(JavaScriptValue.Slot(sendableSlot.value), runtime)';

const source = fs.readFileSync(file, 'utf8');

if (source.includes(USE_PATCHED)) {
  // Ya está aplicado.
} else if (source.split(DECL).length === 2 && source.split(USE).length === 2) {
  fs.writeFileSync(file, source.replace(DECL, DECL_PATCHED).replace(USE, USE_PATCHED));
  console.log('[patch-expo-jsi] parche para Xcode 26.2 aplicado');
} else {
  console.warn('[patch-expo-jsi] expo-modules-jsi cambió; no se aplicó el parche');
}
