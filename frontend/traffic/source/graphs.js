/* @data */
    const T = TrafficLive, saved = T.load('graphs');
    let apps = T.apps([]), liveCharts = {}, endTime = Date.now();
    const appById = id => apps.find(app => app.id === id) || apps[0];
    const clock = (milliseconds, seconds = true) => new Date(milliseconds).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit', ...(seconds ? { second: '2-digit' } : {}) });
    let range = saved.range || 300, selectedApp = saved.app || 'all', unit = saved.unit || 'mbps', showDown = saved.down !== false, showUp = saved.up !== false;
    let selection = null, hoverIndex = null, drag = null, destinationId = null;
    let samples = [], chartGeometry = null;
    function destinationRows(points) {
      const result = new Map();
      for (const point of points) for (const host of point.hosts || []) {
        const application = appById(T.id(host.app));
        if (selectedApp !== 'all' && application.id !== selectedApp) continue;
        const key = T.id(host.app) + ':' + host.host + ':' + host.route;
        const row = result.get(key) || { id: key, host: host.host, app: application, route: host.route, pid: host.pid, down: 0, up: 0, seconds: 0 };
        row.down += host.down * point.step / 8; row.up += host.up * point.step / 8; row.seconds += point.step; result.set(key, row);
      }
      const seconds = points.reduce((sum, p) => sum + p.step, 0);
      return [...result.values()].map(row => ({ ...row, speed: row.down * 8 / Math.max(1, seconds) })).sort((a,b) => b.down - a.down);
    }
/* @end */
/* @replace buildSamples */
    function buildSamples() {
      const step = range / 60;
      const points = liveCharts[range] || Array.from({ length: 60 }, (_, i) => ({ ts: Math.floor(Date.now()/1000) - (59-i)*step, apps: {}, down: 0, up: 0, hosts: [] }));
      samples = points.map(p => ({ time: p.ts * 1000, step, system: { down: p.down, up: p.up }, hosts: p.hosts || [],
        rates: apps.map(app => { const rate = Object.entries(p.apps).find(([name]) => T.id(name) === app.id)?.[1] || [0,0]; return { down: rate[0], up: rate[1] }; }) }));
    }
/* @end */
/* @replace ratesFor */
    function ratesFor(sample, appId = selectedApp) {
      if (!sample) return { down: 0, up: 0 };
      return appId === 'all' ? sample.system : sample.rates[apps.findIndex(app => app.id === appId)] || { down: 0, up: 0 };
    }
/* @end */
/* @replace renderAnalysis */
    function renderAnalysis() {
      const points = selectedSamples();
      const stats = apps.map(app => ({ app, ...scopeStats(app.id, points) })).sort((a,b) => b.down-a.down);
      const allDown = Math.max(.000001, scopeStats('all', points).down);
      $('ranking-mode').textContent = isPoint() ? `Загрузка · ${speedUnit()}` : 'Объём загрузки';
      $('ranking').innerHTML = stats.filter(s => !s.app.placeholder).map((stat,index) => `<button class="rank-row ${stat.app.id === selectedApp ? 'active' : ''}" data-app="${stat.app.id}" style="--app-color:${stat.app.color}"><span class="rank-index">${index+1}</span><span><span class="rank-name"><i class="rank-dot"></i><span class="name">${escapeHtml(stat.app.name)}</span><span class="rank-percent">${number(stat.down/allDown*100,0)}%</span></span><span class="rank-track"><i style="width:${Math.min(100,stat.down/Math.max(.000001,stats[0].down)*100)}%"></i></span></span><span class="rank-value">${isPoint() ? formatSpeed(stat.averageDown) : formatVolume(stat.down)}<small>↑ ${isPoint() ? formatSpeed(stat.averageUp) : formatVolume(stat.up)}</small></span></button>`).join('') || '<div class="empty">Ожидание данных приложений</div>';
      const destinations = destinationRows(points);
      $('destination-mode').textContent = isPoint() ? `Загрузка · ${speedUnit()}` : 'Получено за период';
      $('destinations').innerHTML = destinations.slice(0,5).map(item => `<button class="destination-row" data-destination="${escapeHtml(item.id)}"><span class="destination-copy"><span class="destination-host">${escapeHtml(item.host)}</span><span class="destination-app">${escapeHtml(item.app.name)} · ${T.routes[item.route] || T.routes.unknown}</span></span><span class="destination-value">${isPoint() ? formatSpeed(item.speed) : formatVolume(item.down)}</span>${icon('chevron')}</button>`).join('') || '<div class="empty">Нет записанного трафика за выбранное время</div>';
      const chosen = destinations.find(item => item.id === destinationId); $('destination-detail').hidden = !chosen;
      if (chosen) $('destination-detail').innerHTML = `<div class="destination-detail-top"><strong>${escapeHtml(chosen.host)}</strong><button class="close-button" id="close-destination" aria-label="Закрыть">${icon('close')}</button></div><dl class="facts"><dt>Процесс / PID</dt><dd>${escapeHtml(chosen.app.name)} · ${chosen.pid || '—'}</dd><dt>Маршрут</dt><dd>${T.routes[chosen.route] || T.routes.unknown}</dd><dt>За выбранное время</dt><dd>↓ ${formatVolume(chosen.down)} · ↑ ${formatVolume(chosen.up)}</dd></dl>`;
      $('selection-title').textContent = !selection ? 'Весь период' : isPoint() ? 'Выбранный момент' : 'Выбранный участок';
      const first = points[0], last = points[points.length-1];
      $('selection-description').textContent = `${clock(first.time-first.step*500)} — ${clock(last.time+last.step*500)} · ${scopeStats().seconds} с${selection ? ' · зафиксировано' : ''}`;
      $('clear-selection').hidden = !selection;
    }
/* @end */
/* @init */
    T.setup('graphs'); buildSamples(); render();
    window.addEventListener('pagehide', () => T.save('graphs', { range, app: selectedApp, unit, down: showDown, up: showUp }));
    T.poll(async () => {
      if (selection || drag || hoverIndex !== null) return;
      const ranges = ['5m','15m','1h'];
      const [points, sys] = await Promise.all([Promise.all(ranges.map(r => T.call('TrafficMonitorChart', r, 'all'))), T.call('TrafficSysState')]);
      const names = points.flatMap(series => series.flatMap(p => Object.keys(p.apps || {})));
      T.apps(sys.conns || []);
      apps = T.apps(names); if (!apps.some(a => a.id === selectedApp)) selectedApp = 'all';
      liveCharts = { 300: points[0], 900: points[1], 3600: points[2] }; buildSamples(); render();
      const alerts = await T.call('TrafficAlerts');
      T.status(alerts.error || (alerts.running ? 'Системные измерения · выделение фиксирует данные для разбора · общий график по физическому подключению' : 'Системный сборщик недоступен'), !alerts.running || !!alerts.error);
      $('mobile-app').innerHTML = '<option value="all">Все приложения</option>' + apps.filter(a => !a.placeholder).map(a => `<option value="${a.id}">${escapeHtml(a.name)}</option>`).join(''); $('mobile-app').value = selectedApp;
      T.icons().then(changed => { if (changed) renderApps(); });
    });
/* @end */
