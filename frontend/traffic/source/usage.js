/* @data */
    const T = TrafficLive, saved = T.load('usage') || {};
    let apps = T.apps([]), rawRows = [];
    let appsById = new Map(apps.map(app => [app.id, app])), appIndices = new Map();
    const appById = id => appsById.get(id) || apps[0];
    const daily = new Map(), rowDays = new Map(), aggregates = new Map(), destinationCache = new Map();
    const dateFormats = new Map();
    const pageSize = 40;
    let sidebarPage = 0, rankingPage = 0, destinationPage = 0, renderScope = '';
    function pages(elementId, page, total) {
      const element = $(elementId), count = Math.max(1, Math.ceil(total / pageSize));
      element.hidden = total <= pageSize;
      T.sync(element, `<button class="button" data-page="-1" aria-label="Предыдущая страница" ${page === 0 ? 'disabled' : ''}>←</button><span>${page + 1} / ${count} · ${total}</span><button class="button" data-page="1" aria-label="Следующая страница" ${page >= count - 1 ? 'disabled' : ''}>→</button>`);
    }
    const dayMs = 86400000, dayCount = 62;
    let history = [], availableStart = 0;
    function calendar(today) {
      const end = Date.parse(today + 'T00:00:00Z');
      history = Array.from({length: dayCount}, (_, i) => ({date: end - (dayCount - 1 - i) * dayMs}));
    }
    const today = new Date(); calendar(`${today.getFullYear()}-${String(today.getMonth()+1).padStart(2,'0')}-${String(today.getDate()).padStart(2,'0')}`);
    const dateLabel = (timestamp, month = 'short') => {
      if (!dateFormats.has(month)) dateFormats.set(month, new Intl.DateTimeFormat('ru-RU', { timeZone: 'UTC', day: 'numeric', month }));
      return dateFormats.get(month).format(timestamp).replace(/\.$/, '');
    };
    const dateRangeLabel = (start, end) => start === end ? dateLabel(history[start]?.date, 'long') : `${dateLabel(history[start]?.date)} — ${dateLabel(history[end]?.date)}`;
    const sourceNames = { all: 'Вся система', vpn: 'Через VPN', direct: 'Напрямую' };
    const measureNames = { total: 'Весь трафик', down: 'Получено', up: 'Отправлено' };
    // Значения из localStorage проверяем: period: 0 или неизвестный measure ломали отрисовку.
    let period = [1, 7, 30].includes(Number(saved.period)) ? Number(saved.period) : 7, periodOffset = 0;
    let source = ['all', 'vpn', 'direct'].includes(saved.source) ? saved.source : 'all';
    let measure = ['total', 'down', 'up'].includes(saved.measure) ? saved.measure : 'total';
    let activeApp = 'all', initialApp = typeof saved.app === 'string' ? saved.app : 'all';
    let selectedBucket = null, hoverBucket = null, selectedDestination = null;
    let sort = ['total', 'down', 'up', 'change'].includes(saved.sort) ? saved.sort : 'total', sortDescending = saved.descending !== false;
    let chartBuckets = [], report = null;
    function indexReport(data) {
      const now = new Date(), fallbackToday = `${now.getFullYear()}-${String(now.getMonth()+1).padStart(2,'0')}-${String(now.getDate()).padStart(2,'0')}`;
      const todayIso = /^\d{4}-\d{2}-\d{2}$/.test(data.today || '') ? data.today : fallbackToday;
      calendar(todayIso); daily.clear(); rowDays.clear(); aggregates.clear(); destinationCache.clear();
      const names = new Map();
      for (const row of data.rows || []) if (!names.has(row.app) || (!names.get(row.app).path && row.path)) names.set(row.app, row);
      apps = T.apps([...names.values()]); appsById = new Map(apps.map(app => [app.id, app])); appIndices = new Map(apps.map((app, i) => [app.id, i]));
      const owners = new Map([...names.keys()].map(name => [name, appIndices.get(T.id(name))]));
      rawRows = (data.rows || []).map(row => ({ ...row, day: Date.parse(row.date + 'T00:00:00Z'), index: owners.get(row.app) }));
      for (const row of rawRows) {
        if (!rowDays.has(row.day)) rowDays.set(row.day, []);
        rowDays.get(row.day).push(row);
        const key = row.day + ':' + row.hour + ':' + row.route;
        if (!daily.has(key)) daily.set(key, new Map());
        const stats = daily.get(key), stat = stats.get(row.index) || { down: 0, up: 0 };
        stat.down += row.down / 1e6; stat.up += row.up / 1e6; stats.set(row.index, stat);
      }
      // Доступное окно истории вычисляем по ответу: навигация не должна уходить в пустые периоды.
      const todayStamp = Date.parse(todayIso + 'T00:00:00Z');
      const firstRow = rawRows.reduce((min, row) => Number.isFinite(row.day) && row.day < min ? row.day : min, Infinity);
      const started = Number(data.started_at) > 0 ? Number(data.started_at) * 1000 : Infinity;
      const earliest = Math.min(firstRow, started);
      availableStart = Number.isFinite(earliest) ? Math.max(0, dayCount - 1 - Math.floor((todayStamp - Math.min(earliest, todayStamp)) / dayMs)) : 0;
    }
    function rowsFor(bounds, trafficSource = source) {
      if (!bounds) return [];
      const first = history[bounds.start]?.date, last = history[bounds.end]?.date;
      if (first === undefined || last === undefined) return [];
      const result = [];
      for (let day = first; day <= last; day += dayMs) for (const row of rowDays.get(day) || []) {
        if ((bounds.hour === null || row.hour === bounds.hour) && (trafficSource === 'all' || row.route === trafficSource)) result.push(row);
      }
      return result;
    }
/* @end */
/* @replace boundsLabel */
    function boundsLabel(bounds) {
      if (!bounds || history[bounds.start] === undefined || history[bounds.end] === undefined) return 'вне доступной истории';
      const label = dateRangeLabel(bounds.start, bounds.end);
      return bounds.hour === null ? label : `${label} · ${String(bounds.hour).padStart(2, '0')}:00–${String(bounds.hour + 1).padStart(2, '0')}:00`;
    }
/* @end */
/* @replace periodBounds */
    function periodBounds() {
      // Держим смещение внутри доступной истории.
      const maxOffset = Math.max(0, Math.floor((dayCount - 1 - availableStart) / period));
      periodOffset = Math.max(0, Math.min(periodOffset, maxOffset));
      const end = dayCount - 1 - periodOffset * period;
      return { start: Math.max(availableStart, end - period + 1), end, hour: null };
    }
/* @end */
/* @replace buildBuckets */
    function buildBuckets() {
      const bounds = periodBounds(), count = period === 1 ? 24 : bounds.end - bounds.start + 1;
      const scoped = stats => activeApp === 'all' ? totalStats(stats) : stats[apps.findIndex(app => app.id === activeApp)] || { down: 0, up: 0 };
      chartBuckets = Array.from({ length: count }, (_, i) => {
        const bucketBounds = period === 1 ? { ...bounds, hour: i } : { start: bounds.start + i, end: bounds.start + i, hour: null };
        const stats = aggregate(bucketBounds), compareAvailable = previousBounds(bucketBounds).start >= availableStart;
        const previousStats = compareAvailable ? aggregate(previousBounds(bucketBounds)) : apps.map(() => ({ down: 0, up: 0 }));
        return { index: i, bounds: bucketBounds, stats, previousStats, compareAvailable, total: scoped(stats), previousTotal: scoped(previousStats) };
      });
    }
/* @end */
/* @replace makeReport */
    function makeReport() {
      const bounds = selectedBounds(), previous = previousBounds(bounds);
      const scoped = stats => activeApp === 'all' ? totalStats(stats) : stats[apps.findIndex(app => app.id === activeApp)] || { down: 0, up: 0 };
      const currentStats = aggregate(bounds), compareAvailable = previous.start >= availableStart;
      const previousStats = compareAvailable ? aggregate(previous) : apps.map(() => ({ down: 0, up: 0 }));
      return { bounds, previous, compareAvailable, stats: currentStats, previousStats, total: scoped(currentStats), previousTotal: scoped(previousStats), system: totalStats(currentStats) };
    }
/* @end */
/* @replace aggregate */
    function aggregate(bounds, trafficSource = source) {
      const key = `${bounds.start}:${bounds.end}:${bounds.hour}:${trafficSource}`;
      if (aggregates.has(key)) return aggregates.get(key);
      const totals = apps.map(() => ({down: 0, up: 0}));
      for (let i = bounds.start; i <= bounds.end; i++) {
        const day = history[i]?.date;
        if (day === undefined) continue;
        const routes = trafficSource === 'all' ? ['vpn', 'direct', 'unknown'] : [trafficSource];
        const hours = bounds.hour === null ? [null, ...Array.from({ length: 24 }, (_, h) => h)] : [bounds.hour];
        for (const route of routes) for (const hour of hours) for (const [index, stat] of daily.get(`${day}:${hour}:${route}`) || []) {
          if (index === undefined || !totals[index]) continue;
          totals[index].down += stat.down; totals[index].up += stat.up;
        }
      }
      aggregates.set(key, totals);
      return totals;
    }
/* @end */
/* @replace destinationsFor */
    function destinationsFor(stats, bounds = report?.bounds) {
      if (!bounds) return [];
      const cacheKey = `${bounds.start}:${bounds.end}:${bounds.hour}:${source}:${activeApp}`;
      if (destinationCache.has(cacheKey)) return destinationCache.get(cacheKey);
      // stats уже содержит суммы по приложениям за этот период: используем его, чтобы пропустить пустые приложения.
      const activeIds = Array.isArray(stats) ? new Set(apps.filter((app, i) => amount(stats[i] || { down: 0, up: 0 }, 'total') > 0).map(app => app.id)) : null;
      const result = new Map();
      for (const row of rowsFor(bounds)) {
        const application = apps[row.index];
        if (!application) continue;
        if (activeApp !== 'all') { if (application.id !== activeApp) continue; }
        else if (activeIds && activeIds.size && !activeIds.has(application.id)) continue;
        const host = row.host || 'Назначение не записано';
        const destination = result.get(host) || { host, down: 0, up: 0, apps: [], owners: new Map(), color: application.color };
        destination.down += row.down / 1e6; destination.up += row.up / 1e6;
        let owner = destination.owners.get(application.id);
        if (!owner) { owner = {app: application, down: 0, up: 0}; destination.apps.push(owner); destination.owners.set(application.id, owner); }
        owner.down += row.down / 1e6; owner.up += row.up / 1e6; result.set(host, destination);
      }
      const destinations = [...result.values()];
      // Sort once per report; display order may depend on the selected measure.
      destinationCache.set(cacheKey, destinations);
      return destinations;
    }
/* @end */
/* @replace renderControls */
    function renderControls() {
      document.querySelectorAll('[data-period]').forEach(button => button.setAttribute('aria-pressed', Number(button.dataset.period) === period));
      document.querySelectorAll('[data-source]').forEach(button => button.setAttribute('aria-pressed', button.dataset.source === source));
      const bounds = periodBounds();
      $('period-label').textContent = dateRangeLabel(bounds.start, bounds.end);
      $('previous-period').disabled = bounds.start - period < availableStart;
      $('next-period').disabled = periodOffset === 0;
      $('measure').value = measure; $('mobile-app').value = activeApp;
      $('scope-label').textContent = sourceNames[source];
      $('comparison-label').textContent = report?.compareAvailable ? `Сравнение: ${boundsLabel(report.previous)}` : 'Сравнение: нет прошлого периода';
      $('app-chip').hidden = activeApp === 'all';
      $('app-chip-name').textContent = activeApp === 'all' ? '' : appById(activeApp).name;
      $('time-chip').hidden = selectedBucket === null;
      $('time-chip-name').textContent = boundsLabel(report?.bounds || bounds);
    }
/* @end */
/* @replace renderSummary */
    function renderSummary() {
      const current = report.total || { down: 0, up: 0 }, previous = report.previousTotal;
      $('total-value').innerHTML = volumeHtml(amount(current, 'total'));
      $('down-value').innerHTML = volumeHtml(current.down); $('up-value').innerHTML = volumeHtml(current.up);
      const compare = report.compareAvailable && previous;
      $('total-comparison').innerHTML = compare ? `${deltaHtml(amount(current, 'total'), amount(previous, 'total'))} <span>к прошлому периоду</span>` : '<span class="delta">Нет прошлого периода</span> <span>в доступной истории</span>';
      $('down-comparison').innerHTML = compare ? `${deltaHtml(current.down, previous.down)} <span>· было ${formatVolume(previous.down)}</span>` : '—';
      $('up-comparison').innerHTML = compare ? `${deltaHtml(current.up, previous.up)} <span>· было ${formatVolume(previous.up)}</span>` : '—';
      const leaderIndex = activeApp === 'all' ? report.stats.reduce((best, stat, i, values) => amount(stat) > amount(values[best]) ? i : best, 0) : apps.findIndex(app => app.id === activeApp);
      const leader = apps[leaderIndex] || apps[0];
      $('leader-label').textContent = activeApp === 'all' ? 'Основной расход' : 'Доля приложения';
      $('leader-name').textContent = leader.title;
      $('leader-share').textContent = percent(amount(report.stats[leaderIndex] || { down: 0, up: 0 }), amount(report.system));
      $('leader-share-label').textContent = source === 'all' ? 'от системы' : source === 'vpn' ? 'от VPN' : 'напрямую';
      $('leader-amount').textContent = `${formatVolume(amount(report.stats[leaderIndex] || { down: 0, up: 0 }))} · ${measureNames[measure].toLowerCase()}`;
      $('show-leader').dataset.app = leader.id;
    }
/* @end */
/* @replace showTooltip */
    function showTooltip(index) {
      const bucket = chartBuckets[index];
      if (!bucket) return;
      hoverBucket = index;
      const current = amount(bucket.total), previous = amount(bucket.previousTotal), compare = bucket.compareAvailable;
      const rows = activeApp === 'all' ? apps.map((app, i) => ({ name: app.name, color: app.color, value: amount(bucket.stats[i]) })) : destinationsFor(bucket.stats, bucket.bounds).map(destination => ({ name: destination.host, color: destination.color, value: amount(destination) }));
      rows.sort((a, b) => b.value - a.value);
      const rowHtml = row => `<div class="tooltip-app" style="--app-color:${row.color}"><span class="tooltip-app-name"><i class="dot"></i><span class="name">${escapeHtml(row.name)}</span></span><span class="tooltip-number">${formatVolume(row.value)}</span><span class="tooltip-number tooltip-share">${percent(row.value, current)}</span></div>`;
      const remaining = rows.slice(5).reduce((sum, row) => sum + row.value, 0);
      const tooltip = $('history-tooltip');
      tooltip.innerHTML = `<div class="tooltip-heading"><span>${boundsLabel(bucket.bounds)}</span><span>${measureNames[measure]}</span></div><div class="tooltip-total">${formatVolume(current)} ${compare ? deltaHtml(current, previous) : ''}</div><div class="tooltip-previous">${compare ? `Было ${formatVolume(previous)} · ${boundsLabel(previousBounds(bucket.bounds))}` : 'Прошлый период вне доступной истории'}</div><div class="tooltip-title">${activeApp === 'all' ? 'Топ-5 приложений' : 'Назначения приложения'} · доля расхода</div><div class="tooltip-list">${rows.slice(0, 5).map(rowHtml).join('')}${rows.length > 5 ? rowHtml({ name: 'Остальные', color: 'var(--subtle)', value: remaining }) : ''}</div>`;
      tooltip.hidden = false;
      const bounds = $('history-plot').getBoundingClientRect();
      const bar = $('history-bars').querySelector(`[data-bucket="${index}"]`)?.getBoundingClientRect();
      if (!bar) { tooltip.style.left = '5px'; tooltip.style.top = '5px'; return; }
      const x = bar.left - bounds.left + bar.width / 2, width = tooltip.offsetWidth;
      const desiredLeft = x > bounds.width / 2 ? x - width - 10 : x + 10;
      tooltip.style.left = `${Math.max(5, Math.min(bounds.width - width - 5, desiredLeft))}px`;
      tooltip.style.top = '5px';
    }
/* @end */
/* @replace renderInsight */
    function renderInsight() {
      const busiest = busiestBucket();
      $('show-busiest').textContent = period === 1 ? 'Разобрать час →' : 'Разобрать день →';
      if (!busiest) { $('insight-copy').textContent = 'Нет данных за выбранный период'; return; }
      const leaderIndex = activeApp === 'all' ? busiest.stats.reduce((best, stat, i, values) => amount(stat) > amount(values[best]) ? i : best, 0) : apps.findIndex(app => app.id === activeApp);
      const value = amount(busiest.total), leader = apps[leaderIndex] || apps[0];
      $('insight-copy').innerHTML = `Больше всего ${measure === 'down' ? 'получено' : measure === 'up' ? 'отправлено' : 'передано'} <b>${boundsLabel(busiest.bounds)}</b> — <b>${formatVolume(value)}</b>. ${activeApp === 'all' ? `<b>${escapeHtml(leader.title)}</b> — ${percent(amount(busiest.stats[leaderIndex] || { down: 0, up: 0 }), value)} расхода в это время.` : `Это ${percent(value, chartBuckets.reduce((sum, bucket) => sum + amount(bucket.total), 0))} расхода приложения за период.`}`;
    }
/* @end */
/* @replace renderSidebar */
    function renderSidebar() {
      const query = $('app-search').value.trim().toLocaleLowerCase('ru-RU');
      const all = [{ id: 'all', name: 'Все приложения', title: 'Вся система', color: 'var(--accent)', letter: icon('grid'), stat: report.system }, ...apps.map((app, i) => ({ ...app, stat: report.stats[i], previous: report.previousStats[i] })).filter(app => app.id === activeApp || amount(app.stat, 'total') > 0 || amount(app.previous, 'total') > 0).sort((a, b) => amount(b.stat) - amount(a.stat))];
      // Поиск по сырым подписям, без HTML-экранирования.
      const filtered = all.filter(app => (app.name + ' ' + app.title).toLocaleLowerCase('ru-RU').includes(query));
      sidebarPage = Math.max(0, Math.min(sidebarPage, Math.ceil(filtered.length / pageSize) - 1));
      T.sync($('app-list'), filtered.slice(sidebarPage * pageSize, (sidebarPage + 1) * pageSize).map(app => `<button class="app-row ${activeApp === app.id ? 'active' : ''}" data-app="${app.id}" aria-pressed="${activeApp === app.id}" style="--app-color:${app.color}"><span class="app-icon" aria-hidden="true">${app.letter}</span><span class="app-copy"><span class="app-name">${escapeHtml(app.name)}</span><span class="app-meta">${formatVolume(amount(app.stat))}${app.id === 'all' ? '' : ` · ${percent(amount(app.stat), amount(report.system))}`}</span></span></button>`).join('') || '<div class="empty">Приложение не найдено</div>');
      pages('sidebar-pages', sidebarPage, filtered.length);
      $('sidebar-caption').textContent = `${measureNames[measure]} · ${selectedBucket === null ? 'за период' : period === 1 ? 'за час' : 'за день'}`;
    }
/* @end */
/* @replace renderRanking */
    function renderRanking() {
      const rows = apps.map((app, i) => ({ app, current: report.stats[i] || { down: 0, up: 0 }, previous: report.previousStats[i] || { down: 0, up: 0 } })).filter(row => (activeApp === 'all' || row.app.id === activeApp) && (row.app.id === activeApp || amount(row.current, 'total') > 0 || amount(row.previous, 'total') > 0));
      rows.sort((a, b) => {
        const av = sort === 'change' ? (report.compareAvailable ? comparison(amount(a.current), amount(a.previous)).value : 0) : amount(a.current, sort);
        const bv = sort === 'change' ? (report.compareAvailable ? comparison(amount(b.current), amount(b.previous)).value : 0) : amount(b.current, sort);
        return av === bv ? 0 : sortDescending ? bv - av : av - bv;
      });
      rankingPage = Math.max(0, Math.min(rankingPage, Math.ceil(rows.length / pageSize) - 1));
      $('rank-title').textContent = activeApp === 'all' ? 'Приложения' : appById(activeApp).title;
      $('share-column').textContent = source === 'all' ? 'Доля системы' : source === 'vpn' ? 'Доля VPN' : 'Доля прямого';
      $('rank-count').textContent = activeApp === 'all' ? `${rows.length} приложений · клик — подробности` : 'Расход выбранного приложения';
      T.sync($('ranking'), rows.slice(rankingPage * pageSize, (rankingPage + 1) * pageSize).map(row => `<button class="table-row rank-row ${activeApp === row.app.id ? 'active' : ''}" data-app="${row.app.id}" aria-pressed="${activeApp === row.app.id}" style="--app-color:${row.app.color}"><span class="rank-app"><span class="app-icon" aria-hidden="true">${row.app.letter}</span><span class="rank-app-copy"><span class="rank-app-name" style="display:block">${escapeHtml(row.app.title)}</span><span class="rank-app-exe" style="display:block">${escapeHtml(row.app.name)}</span></span></span><span class="table-number column-down down">${formatVolume(row.current.down)}</span><span class="table-number column-up up">${formatVolume(row.current.up)}</span><span class="table-number">${formatVolume(amount(row.current, 'total'))}</span><span class="rank-share">${percent(amount(row.current), amount(report.system))}<span class="share-track"><i style="width:${amount(report.system) > 0 ? amount(row.current) / amount(report.system) * 100 : 0}%"></i></span></span><span class="table-number column-delta">${report.compareAvailable ? deltaHtml(amount(row.current), amount(row.previous)) : '<span class="delta">—</span>'}</span></button>`).join('') || '<div class="empty">За этот период расход не записан</div>');
      pages('ranking-pages', rankingPage, rows.length);
      const labels = { down: 'Получено', up: 'Отправлено', total: 'Всего', change: 'Изменение' };
      document.querySelectorAll('[data-sort]').forEach(button => { button.classList.toggle('active', button.dataset.sort === sort); button.textContent = labels[button.dataset.sort] + (button.dataset.sort === sort ? sortDescending ? ' ↓' : ' ↑' : ''); });
      $('ranking-note').textContent = `Доли и изменение: ${measureNames[measure].toLowerCase()} · ${sourceNames[source].toLowerCase()}`;
      $('restore-apps').hidden = activeApp === 'all';
    }
/* @end */
/* @replace render */
    function render() {
      const scope = `${period}:${periodOffset}:${source}:${measure}:${activeApp}:${selectedBucket}`;
      if (scope !== renderScope) { sidebarPage = 0; rankingPage = 0; destinationPage = 0; renderScope = scope; }
      report = makeReport(); buildBuckets();
      renderControls(); renderSidebar(); renderSummary(); renderHistory(); renderMix(); renderInsight(); renderRanking(); renderDestinations();
      $('breakdown-title').textContent = selectedBucket === null ? 'Расход в деталях' : period === 1 ? 'Расход за выбранный час' : 'Расход за выбранный день';
      $('breakdown-subtitle').textContent = boundsLabel(report.bounds);
    }
/* @end */
/* @init */
    T.setup('usage'); render();
    $('sidebar-pages').addEventListener('click', event => { const button = event.target.closest('[data-page]'); if (button && !button.disabled) { sidebarPage += Number(button.dataset.page); renderSidebar(); $('app-list').scrollTop = 0; } });
    $('ranking-pages').addEventListener('click', event => { const button = event.target.closest('[data-page]'); if (button && !button.disabled) { rankingPage += Number(button.dataset.page); renderRanking(); } });
    $('destination-detail').addEventListener('click', event => { const button = event.target.closest('[data-page]'); if (button && !button.disabled) { destinationPage += Number(button.dataset.page); renderDestinations(); } });
    // Один обработчик поиска с задержкой: обработчик макета перехватывается на фазе capture.
    let searchTimer;
    document.addEventListener('input', event => {
      if (event.target.id !== 'app-search') return;
      event.stopPropagation(); clearTimeout(searchTimer);
      searchTimer = setTimeout(() => { sidebarPage = 0; renderSidebar(); }, 120);
    }, true);
    window.addEventListener('pagehide', () => T.save('usage', {period, source, measure, app: activeApp, sort, descending: sortDescending}));
    window.addEventListener('error', event => T.status('Ошибка интерфейса: ' + (event.message || 'неизвестно'), true));
    window.addEventListener('unhandledrejection', event => T.status('Ошибка интерфейса: ' + String(event.reason), true));
    T.poll(async () => {
      // Запрашиваем всё доступное окно календаря, иначе сравнение с прошлым периодом ложно.
      const data = await T.call('TrafficReport', dayCount); indexReport(data);
      if (initialApp) { activeApp = initialApp; initialApp = null; } if (!appsById.has(activeApp)) activeApp = 'all';
      render();
      T.icons().then(changed => { if (changed) renderSidebar(); }).catch(() => {});
      const legacy = rowsFor(periodBounds()).filter(r => r.hour === null).reduce((sum,r) => sum+r.down+r.up,0);
      const unknown = rowsFor(periodBounds(),'all').filter(r => r.route === 'unknown').reduce((sum,r) => sum+r.down+r.up,0);
      const notes = [`История собирается с ${new Date(data.started_at*1000).toLocaleString('ru-RU')}`];
      if (legacy) notes.push(`${formatVolume(legacy/1e6)} старой истории без почасовой детализации`);
      if (unknown) notes.push(`${formatVolume(unknown/1e6)} с неопределённым маршрутом доступны в «Вся система»`);
      if (!rawRows.length) notes.push('Первый расход появится после сетевой активности');
      T.status(data.error || (!data.running ? 'Системный сборщик недоступен · ' : '') + notes.join(' · '), !!data.error || !data.running);
      $('mobile-app').innerHTML = '<option value="all">Все приложения</option>' + apps.filter(a => !a.placeholder).map(a => `<option value="${a.id}">${escapeHtml(a.name)}</option>`).join(''); $('mobile-app').value = activeApp;
    }, 10000);
/* @end */
