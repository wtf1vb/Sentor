// Sentor compatibility shim: emulates the Wails v2 JS runtime on top of Tauri 2 IPC.
// Used by the COPIED frontend; the original net-gui frontend is left untouched.
// Method/argument tables mirror the Go App API map (see port notes).
(function () {
  'use strict';
  var T = window.__TAURI__;
  if (!T || !T.core || typeof T.core.invoke !== 'function') {
    console.warn('[sentor-shim] window.__TAURI__ not available — shim disabled (static preview mode)');
    return;
  }
  var invoke = T.core.invoke;

  // Go PascalCase -> Tauri snake_case command name
  function cmdName(name) {
    return name
      .replace(/([A-Z]+)([A-Z][a-z0-9])/g, '$1_$2')
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .toLowerCase();
  }

  // map: Go method -> ordered list of argument keys (camelCase; Tauri matches them to Rust params)
  var API = {
    GetStatus: [], GetTraffic: [], CheckUpdates: [], OpenToolsFolder: [],
    // VerifyInstall долгое время отсутствовал здесь: команда была зарегистрирована
    // в Rust, но window.go.main.App.VerifyInstall === undefined — кнопки «🩺 Проверить»
    // падали с TypeError
    VerifyInstall: ['which'],
    InstallZapret: [], UpdateZapret: [], InstallTgProxy: [], UpdateTgProxy: [],
    StartStrategy: ['name'], StopZapret: [], StartTgProxy: [], StopTgProxy: [], AddToTelegram: ['direct'],
    GetLogs: [], SaveLogsFile: [], ClearLogs: [],
    CheckerStart: ['autoSelect', 'onlyFailed'], CheckerStop: [], CheckerState: [], CheckerSelect: ['name'], OpenChecker: [],
    ToolSources: [],
    PwdttConnect: ['id'], PwdttDisconnect: [], PwdttImportLink: ['link'], PwdttLog: [],
    PwdttRemoveServer: ['id'], PwdttSaveServer: ['s'], PwdttSendCaptcha: ['token'],
    PwdttServers: [], PwdttStatus: [], PwdttTeamsReset: [],
    CqsttConnect: ['id'], CqsttDisconnect: [], CqsttImportLink: ['link'], CqsttLog: [],
    CqsttRemoveServer: ['id'], CqsttSaveServer: ['s'], CqsttSendCaptcha: ['token'],
    CqsttServers: [], CqsttStatus: [],
    VpnAddLink: ['link', 'subId'], VpnAddSubscription: ['name', 'link'], VpnAddWarpConfig: ['name', 'conf'],
    VpnCheckIp: [], VpnCheckSkip: [], VpnConnect: ['id', 'force'], VpnDisconnect: [], VpnExportWarpConf: ['id'],
    VpnFlags: [], VpnGeo: [], VpnGenerateWarpConf: ['endpoint','ipv6'], VpnGetSettings: [], VpnImportWarpConf: [],
    VpnInstallCore: ['core'], VpnList: [], VpnListSubscriptions: [], VpnPing: ['id'], VpnPingThrough: ['id'],
    VpnRefreshAllSubscriptions: [], VpnRefreshSubscription: ['id'], VpnRemove: ['id'],
    VpnRemoveSubscription: ['id'], VpnServersGeo: [], VpnServersGeoFor: ['ids'], VpnServices: [], VpnSetSettings: ['s'],
    VpnStartServiceChecks: [], VpnStatus: [], VpnTraffic: [],
    // Перехват подписок (Happ/Incy): сессия перехвата и импорт строк журнала.
    // Tauri ждёт camelCase-ключи для Rust-параметров row_id/name/indices.
    HappCaptureStart: ['seconds'], HappCaptureStop: [], HappCaptureState: [],
    HappCaptureImport: ['rowId', 'name', 'indices'],
    // Импорт подписок из локальной SQLite-базы Incy (incy.db)
    IncyImportScan: [], IncyImport: ['subId', 'name', 'mode'],
    TrafficState: [], TrafficChart: ['range'], TrafficUsage: [], TrafficIcons: ['paths'],
    TrafficSysState: [], TrafficSysChart: ['range'], TrafficSysUsage: [],
    TrafficReport: ['days'], TrafficMonitorChart: ['range', 'source'], TrafficAlerts: [],
    TrafficSaveRule: ['rule'], TrafficAlertAction: ['action', 'ids', 'value'], TrafficCheckRule: ['id'],
    HttpDebugState: [], HttpDebugStart: [], HttpDebugStop: [], HttpDebugClear: [], HttpDebugDetail: ['id'], HttpDebugFirewall: ['allow'],
    HttpDebugHttps: ['action'],
    // Sentor DNS: состояние и правки профилей, журнал и график из резолвера,
    // тумблер защиты и замер провайдеров (commands.rs)
    DnsState: [], DnsJournal: ['since', 'pid'], DnsChart: ['range'], DnsClearJournal: [],
    DnsSelectProfile: ['index'], DnsCreateProfile: ['name'],
    DnsRenameProfile: ['index', 'name'], DnsDeleteProfile: ['index'],
    DnsSetServer: ['server', 'protocol', 'address'], DnsCheckServer: ['server', 'protocol', 'address'],
    DnsCustomAdd: ['name', 'protocol', 'address'], DnsCustomUpdate: ['id', 'name', 'protocol', 'address'],
    DnsCustomRemove: ['id'],
    DnsSetFilter: ['index', 'on'],
    DnsSetRule: ['domain', 'mode'], DnsRemoveRule: ['domain'],
    DnsSetLogging: ['on'], DnsSetPower: ['on'], DnsCompare: [], DnsPruneRules: [],
  };

  var App = {};
  Object.keys(API).forEach(function (name) {
    var keys = API[name];
    App[name] = function () {
      var args = Array.prototype.slice.call(arguments);
      var payload = {};
      for (var i = 0; i < keys.length; i++) payload[keys[i]] = args[i];
      return invoke(cmdName(name), payload);
    };
  });
  window.go = { main: { App: App } };

  // Wails fires multi-arg events as positional callback args; the Rust port emits a JSON array.
  // Раскладку определяет сама подписка (сколько аргументов объявил колбэк), а
  // не форма payload: массив из одного элемента (список id и т.п.) больше не
  // разлетается по одному аргументу в однопараметричный колбэк.
  function fire(cb, payload) {
    if (Array.isArray(payload) && cb.length > 1) cb.apply(null, payload);
    else cb(payload);
  }

  var listeners = {};
  window.runtime = {
    EventsOn: function (event, cb) {
      var arr = (listeners[event] = listeners[event] || []);
      var unlisten = null;
      var unsubscribed = false;
      // события, пришедшие до resolve listen, копим: раньше они терялись
      var pending = [];
      var deliver = function (payload) {
        if (unsubscribed) return;
        if (unlisten === null) pending.push(payload);
        else fire(cb, payload);
      };
      T.event.listen(event, function (e) { deliver(e.payload); }).then(function (u) {
        // отписка могла прийти раньше resolve listen: раньше слушатель
        // утекал навсегда (unlisten был ещё null)
        if (unsubscribed) { u(); return; }
        unlisten = u;
        arr.push(u);
        while (pending.length) fire(cb, pending.shift());
      }).catch(function (error) {
        pending.length = 0;
        console.warn('[sentor-shim] не удалось подписаться на событие ' + event + ':', error);
      });
      return function () {
        unsubscribed = true;
        pending.length = 0;
        if (unlisten) {
          unlisten();
          var i = arr.indexOf(unlisten);
          if (i >= 0) arr.splice(i, 1);
        }
      };
    },
    EventsOff: function (event) {
      var arr = listeners[event];
      if (arr) {
        arr.forEach(function (u) { u(); });
        delete listeners[event];
      }
    },
    BrowserOpenURL: function (url) {
      return invoke('open_url', { url: url });
    }
  };

  console.log('[sentor-shim] ready: ' + Object.keys(API).length + ' methods bridged to Tauri IPC');
})();
