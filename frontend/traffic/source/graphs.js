/* @data */
    const T = TrafficLive, saved = T.load('graphs') || {};
    let apps = T.apps([]), liveCharts = {};
    const appById = id => apps.find(app => app.id === id) || apps[0];
    const clock = (milliseconds, seconds = true) => new Date(milliseconds).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit', ...(seconds ? { second: '2-digit' } : {}) });
    // Сохранённые настройки проверяем: неизвестный диапазон или единица ломали график.
    let range = [300, 900, 3600].includes(Number(saved.range)) ? Number(saved.range) : 300, selectedApp = typeof saved.app === 'string' ? saved.app : 'all', unit = ['mbps', 'MBps'].includes(saved.unit) ? saved.unit : 'mbps', showDown = saved.down !== false, showUp = saved.up !== false;
    let selection = null, hoverIndex = null, drag = null, destinationId = null;
    let samples = [], chartGeometry = null;
    function destinationRows(points) {
      const result = new Map();
      for (const point of points) for (const host of point.hosts || []) {
        const application = appById(T.id(host.app));
        if (selectedApp !== 'all' && application.id !== selectedApp) continue;
        const key = T.id(host.app) + ':' + host.host + ':' + host.route;
        const row = result.get(key) || { id: key, host: host.host, app: application, route: host.route, pid: host.pid, down: 0, up: 0, seconds: 0 };
        const step = Number(point.step) || 0;
        row.down += (Number(host.down) || 0) * step / 8; row.up += (Number(host.up) || 0) * step / 8; row.seconds += step; result.set(key, row);
      }
      const seconds = points.reduce((sum, p) => sum + (Number(p.step) || 0), 0);
      return [...result.values()].map(row => ({ ...row, speed: row.down * 8 / Math.max(1, seconds) })).sort((a,b) => b.down - a.down);
    }
/* @end */
/* @replace buildSamples */
    function buildSamples() {
      const points = Array.isArray(liveCharts[range]) ? liveCharts[range] : [];
      // Шаг берём из фактических отметок времени: жёсткое range/60 неверно при другом числе точек.
      const gaps = points.slice(1).map((point, index) => Number(point.ts) - Number(points[index].ts)).filter(gap => gap > 0).sort((a, b) => a - b);
      const step = gaps.length ? gaps[Math.floor(gaps.length / 2)] : range / 60;
      samples = points.map(point => ({ time: (Number(point.ts) || 0) * 1000, step, system: { down: Number(point.down) || 0, up: Number(point.up) || 0 }, hosts: point.hosts || [],
        rates: apps.map(app => { const rate = Object.entries(point.apps || {}).find(([name]) => T.id(name) === app.id)?.[1] || [0,0]; return { down: Number(rate[0]) || 0, up: Number(rate[1]) || 0 }; }) }));
      // Заглушка на одну точку: остальные функции ожидают непустой массив.
      if (!samples.length) samples = [{ time: Date.now(), step: range / 60, system: { down: 0, up: 0 }, hosts: [], rates: apps.map(() => ({ down: 0, up: 0 })) }];
    }
/* @end */
/* @replace ratesFor */
    function ratesFor(sample, appId = selectedApp) {
      if (!sample) return { down: 0, up: 0 };
      return appId === 'all' ? sample.system : sample.rates[apps.findIndex(app => app.id === appId)] || { down: 0, up: 0 };
    }
/* @end */
/* @replace selectedSamples */
    function selectedSamples() {
      if (!selection) return samples;
      const start = Math.max(0, selection.start), end = Math.min(samples.length - 1, selection.end);
      return end >= start ? samples.slice(start, end + 1) : samples;
    }
/* @end */
/* @replace scopeStats */
    function scopeStats(appId = selectedApp, points = selectedSamples()) {
      if (!points.length) return { down: 0, up: 0, averageDown: 0, averageUp: 0, seconds: 0 };
      const values = points.map(sample => ratesFor(sample, appId));
      const down = values.reduce((sum, value, i) => sum + value.down * (points[i].step || 0) / 8, 0);
      const up = values.reduce((sum, value, i) => sum + value.up * (points[i].step || 0) / 8, 0);
      const seconds = points.reduce((sum, point) => sum + (point.step || 0), 0);
      return { down, up, averageDown: seconds ? down * 8 / seconds : 0, averageUp: seconds ? up * 8 / seconds : 0, seconds };
    }
/* @end */
/* @replace peakInfo */
    function peakInfo(points = samples) {
      if (!points.length) return { sample: null, index: -1, rate: 0, leader: appById(selectedApp) };
      const peak = points.reduce((best, point) => ratesFor(point).down > ratesFor(best).down ? point : best, points[0]);
      const leader = selectedApp === 'all' ? apps.reduce((best, app, i) => (peak.rates[i]?.down || 0) > (peak.rates[apps.indexOf(best)]?.down || 0) ? app : best, apps[0]) : appById(selectedApp);
      return { sample: peak, index: samples.indexOf(peak), rate: ratesFor(peak).down, leader };
    }
/* @end */
/* @replace sparkline */
    function sparkline(appId) {
      const values = samples.filter((_, i) => i % Math.max(1, Math.floor(samples.length / 25)) === 0).map(sample => ratesFor(sample, appId).down);
      const max = Math.max(...values, .1), span = Math.max(1, values.length - 1);
      return `<svg class="app-spark" viewBox="0 0 35 20" aria-hidden="true"><path d="${values.map((v, i) => `${i ? 'L' : 'M'}${(i / span * 35).toFixed(1)},${(18 - v / max * 15).toFixed(1)}`).join(' ')}" fill="none" stroke="${appId === 'all' ? 'var(--accent)' : appById(appId).color}" stroke-width="1.2"/></svg>`;
    }
/* @end */
/* @replace renderApps */
    function renderApps() {
      const query = $('app-search').value.trim().toLowerCase();
      const all = [{ id: 'all', name: 'Все приложения', title: 'Вся система', color: 'var(--accent)', letter: icon('grid') }, ...apps];
      // Поиск по сырым подписям: экранирование применяется только при выводе в HTML.
      T.sync($('app-list'), all.filter(app => (app.name + ' ' + app.title).toLowerCase().includes(query)).map(app => {
        const stat = scopeStats(app.id);
        return `<button class="app-row ${selectedApp === app.id ? 'active' : ''}" data-app="${app.id}" aria-pressed="${selectedApp === app.id}" style="--app-color:${app.color}"><span class="app-icon" aria-hidden="true">${app.letter}</span><span class="app-copy"><span class="app-name">${escapeHtml(app.name)}</span><span class="app-meta">${isPoint() ? formatSpeed(stat.averageDown) : formatVolume(stat.down)}</span></span>${sparkline(app.id)}</button>`;
      }).join('') || '<div class="empty">Приложение не найдено</div>');
      $('sidebar-caption').textContent = isPoint() ? 'Загрузка в выбранный момент' : 'Загружено за выбранный период';
      $('mobile-app').value = selectedApp;
      $('filter-chip').hidden = selectedApp === 'all';
      $('filter-name').textContent = selectedApp === 'all' ? '' : appById(selectedApp).name;
    }
/* @end */
/* @replace renderMetrics */
    function renderMetrics() {
      const stats = scopeStats(), last = ratesFor(samples[samples.length - 1]);
      const label = !selection ? 'сейчас' : isPoint() ? 'в этот момент' : 'в среднем';
      $('down-label').textContent = `Загрузка ${label}`; $('up-label').textContent = `Отдача ${label}`;
      $('down-value').textContent = number(speedValue(selection ? stats.averageDown : last.down), 2);
      $('up-value').textContent = number(speedValue(selection ? stats.averageUp : last.up), 2);
      const context = selectedApp === 'all' ? 'Вся система' : appById(selectedApp).name;
      $('down-sub').textContent = context; $('up-sub').textContent = context;
      const peak = peakInfo(selectedSamples());
      $('peak-value').textContent = number(speedValue(peak.rate), 1);
      $('peak-sub').textContent = peak.sample ? `${clock(peak.sample.time)} · ${peak.leader?.name || ''}` : 'Нет данных за выбранное время';
      const volume = volumeParts(stats.down);
      $('volume-label').textContent = isPoint() ? `Получено за ${stats.seconds} с` : selection ? 'Получено за выделение' : `Получено за ${range === 300 ? '5 минут' : range === 900 ? '15 минут' : '1 час'}`;
      $('volume-value').textContent = volume[0]; $('volume-unit').textContent = volume[1];
      $('volume-sub').textContent = `↑ Отправлено ${formatVolume(stats.up)}`;
      document.querySelectorAll('.speed-unit').forEach(element => { element.textContent = speedUnit(); });
    }
/* @end */
/* @replace renderChart */
    function renderChart() {
      const svg = $('traffic-chart');
      const width = Math.max(260, svg.clientWidth || 700), height = svg.clientHeight || 255;
      const left = 46, right = width - 15, top = 13, bottom = height - 31;
      const values = samples.map(sample => ratesFor(sample));
      const rawMaximum = values.length ? Math.max(...values.map(rate => Math.max(showDown ? speedValue(rate.down) : 0, showUp ? speedValue(rate.up) : 0))) : 0;
      const maximum = niceMaximum(Number.isFinite(rawMaximum) ? rawMaximum : 0);
      const span = Math.max(1, samples.length - 1);
      const x = index => left + index / span * (right - left);
      const y = value => bottom - speedValue(value) / maximum * (bottom - top);
      chartGeometry = { width, height, left, right, top, bottom, x, y };
      svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
      let out = '<defs><linearGradient id="download-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="var(--down)" stop-opacity=".18"/><stop offset="100%" stop-color="var(--down)" stop-opacity=".01"/></linearGradient></defs>';
      for (let i = 0; i <= 4; i++) {
        const value = maximum * i / 4, yy = bottom - i / 4 * (bottom - top);
        out += `<line class="grid" x1="${left}" x2="${right}" y1="${yy}" y2="${yy}"/><text class="axis" text-anchor="end" x="${left - 9}" y="${yy + 3}">${number(value, maximum < 2 ? 2 : maximum < 10 ? 1 : 0)}</text>`;
      }
      const tickCount = width < 470 ? 3 : 5;
      for (let i = 0; i < tickCount; i++) {
        const index = Math.round(i / (tickCount - 1) * (samples.length - 1));
        const time = samples[index].time + (i === 0 ? -samples[index].step * 500 : i === tickCount - 1 ? samples[index].step * 500 : 0);
        out += `<text class="axis" text-anchor="${i === 0 ? 'start' : i === tickCount - 1 ? 'end' : 'middle'}" x="${x(index)}" y="${height - 10}">${clock(time, false)}</text>`;
      }
      if (showDown && values.length) {
        const path = values.map((rate, i) => `${i ? 'L' : 'M'}${x(i).toFixed(2)},${y(rate.down).toFixed(2)}`).join(' ');
        out += `<path d="M${left},${bottom} L${left},${y(values[0].down)} ${path.slice(1)} L${right},${bottom} Z" fill="url(#download-fill)"/><path class="data-line" data-line="down" d="${path}" stroke="var(--down)"/>`;
      }
      if (showUp && values.length) out += `<path class="data-line" data-line="up" d="${values.map((rate, i) => `${i ? 'L' : 'M'}${x(i).toFixed(2)},${y(rate.up).toFixed(2)}`).join(' ')}" stroke="var(--up)"/>`;
      out += `<rect class="selection" id="selection-rect" y="${top}" height="${bottom - top}" hidden/><line class="crosshair" id="crosshair" y1="${top}" y2="${bottom}" hidden/><circle id="down-point" r="3.5" fill="var(--panel)" stroke="var(--down)" stroke-width="2" hidden/><circle id="up-point" r="3.5" fill="var(--panel)" stroke="var(--up)" stroke-width="2" hidden/><rect class="hit-area" x="${left}" y="${top}" width="${right - left}" height="${bottom - top}"/>`;
      svg.innerHTML = out;
      $('chart-title').textContent = selectedApp === 'all' ? 'Вся система' : appById(selectedApp).name;
      $('chart-unit').textContent = `${speedUnit()} · общая шкала · от 0 до ${number(maximum, maximum < 2 ? 2 : 1)}`;
      document.querySelectorAll('[data-direction]').forEach(button => button.setAttribute('aria-pressed', button.dataset.direction === 'down' ? showDown : showUp));
      drawOverlay();
    }
/* @end */
/* @replace renderAnalysis */
    function renderAnalysis() {
      const points = selectedSamples();
      const stats = apps.map(app => ({ app, ...scopeStats(app.id, points) })).sort((a,b) => b.down-a.down);
      const allDown = Math.max(.000001, scopeStats('all', points).down);
      $('ranking-mode').textContent = isPoint() ? `Загрузка · ${speedUnit()}` : 'Объём загрузки';
      $('ranking').innerHTML = stats.filter(s => !s.app.placeholder).map((stat,index) => `<button class="rank-row ${stat.app.id === selectedApp ? 'active' : ''}" data-app="${stat.app.id}" style="--app-color:${stat.app.color}"><span class="rank-index">${index+1}</span><span><span class="rank-name"><i class="rank-dot"></i><span class="name">${escapeHtml(stat.app.name)}</span><span class="rank-percent">${number(stat.down/allDown*100,0)}%</span></span><span class="rank-track"><i style="width:${Math.min(100,stat.down/Math.max(.000001,stats[0]?.down || 0)*100)}%"></i></span></span><span class="rank-value">${isPoint() ? formatSpeed(stat.averageDown) : formatVolume(stat.down)}<small>↑ ${isPoint() ? formatSpeed(stat.averageUp) : formatVolume(stat.up)}</small></span></button>`).join('') || '<div class="empty">Ожидание данных приложений</div>';
      const destinations = destinationRows(points);
      $('destination-mode').textContent = isPoint() ? `Загрузка · ${speedUnit()}` : 'Получено за период';
      $('destinations').innerHTML = destinations.slice(0,5).map(item => `<button class="destination-row" data-destination="${escapeHtml(item.id)}"><span class="destination-copy"><span class="destination-host">${escapeHtml(item.host)}</span><span class="destination-app">${escapeHtml(item.app.name)} · ${T.routes[item.route] || T.routes.unknown}</span></span><span class="destination-value">${isPoint() ? formatSpeed(item.speed) : formatVolume(item.down)}</span>${icon('chevron')}</button>`).join('') || '<div class="empty">Нет записанного трафика за выбранное время</div>';
      const chosen = destinations.find(item => item.id === destinationId); $('destination-detail').hidden = !chosen;
      if (chosen) $('destination-detail').innerHTML = `<div class="destination-detail-top"><strong>${escapeHtml(chosen.host)}</strong><button class="close-button" id="close-destination" aria-label="Закрыть">${icon('close')}</button></div><dl class="facts"><dt>Процесс / PID</dt><dd>${escapeHtml(chosen.app.name)} · ${chosen.pid || '—'}</dd><dt>Маршрут</dt><dd>${T.routes[chosen.route] || T.routes.unknown}</dd><dt>За выбранное время</dt><dd>↓ ${formatVolume(chosen.down)} · ↑ ${formatVolume(chosen.up)}</dd></dl>`;
      $('selection-title').textContent = !selection ? 'Весь период' : isPoint() ? 'Выбранный момент' : 'Выбранный участок';
      const first = points[0], last = points[points.length - 1];
      $('selection-description').textContent = first ? `${clock(first.time - first.step * 500)} — ${clock(last.time + last.step * 500)} · ${scopeStats().seconds} с${selection ? ' · зафиксировано' : ''}` : 'Нет данных за выбранное время';
      $('clear-selection').hidden = !selection;
    }
/* @end */
/* @replace render */
    function render() {
      renderApps(); renderMetrics(); renderChart(); renderPeak(); renderAnalysis();
      document.querySelectorAll('[data-range]').forEach(button => button.setAttribute('aria-pressed', Number(button.dataset.range) === range));
      $('unit').value = unit;
      $('sample-note').textContent = samples.length ? `Интервал ${samples[0].step} с · Средние скорости · Автомасштаб` : 'Ожидание данных от сборщика';
    }
/* @end */
/* @init */
    T.setup('graphs'); buildSamples(); render();
    window.addEventListener('pagehide', () => T.save('graphs', { range, app: selectedApp, unit, down: showDown, up: showUp }));
    window.addEventListener('error', event => T.status('Ошибка интерфейса: ' + (event.message || 'неизвестно'), true));
    window.addEventListener('unhandledrejection', event => T.status('Ошибка интерфейса: ' + String(event.reason), true));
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
      T.icons().then(changed => { if (changed) renderApps(); }).catch(() => {});
    });
/* @end */
