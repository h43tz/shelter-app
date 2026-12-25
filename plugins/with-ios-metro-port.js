const { withAppDelegate } = require('expo/config-plugins');

const ANCHOR = '    let delegate = ReactNativeDelegate()\n';
const MARKER = '// with-ios-metro-port';

/**
 * El React Native precompilado de iOS trae fijo el puerto 8081 e ignora `--port`.
 * En debug apunta la app al Metro de este proyecto (simulador y equipo físico).
 */
module.exports = function withIosMetroPort(config, { port }) {
  return withAppDelegate(config, (cfg) => {
    const { contents } = cfg.modResults;
    if (contents.includes(MARKER)) return cfg;
    if (!contents.includes(ANCHOR)) {
      throw new Error('with-ios-metro-port: AppDelegate.swift cambió, revisar el plugin');
    }

    const snippet =
      `    ${MARKER}\n` +
      '#if DEBUG\n' +
      '    // ip.txt (IP de la Mac) lo genera React Native al compilar para un equipo físico.\n' +
      '    let metroHost = Bundle.main.url(forResource: "ip", withExtension: "txt")\n' +
      '      .flatMap { try? String(contentsOf: $0, encoding: .utf8) }?\n' +
      '      .trimmingCharacters(in: .whitespacesAndNewlines) ?? "localhost"\n' +
      `    UserDefaults.standard.register(defaults: ["RCT_jsLocation": "\\(metroHost):${port}"])\n` +
      '#endif\n';
    cfg.modResults.contents = contents.replace(ANCHOR, snippet + ANCHOR);
    return cfg;
  });
};
