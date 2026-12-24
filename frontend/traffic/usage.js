(() => {

    'use strict';
    const $ = id => document.getElementById(id);
    const escapeHtml = value => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const icon = name => `<svg class="icon" aria-hidden="true"><use href="#${name}"/></svg>`;
    const number = (value, digits = 1) => TrafficLive.number(value, digits);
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
    function volumeParts(value) {
      if (value >= 1000000) return [number(value / 1000000, 2), 'ТБ'];
      if (value >= 1000) return [number(value / 1000, 2), 'ГБ'];
      if (value >= 1) return [number(value, 1), 'МБ'];
      if (value > 0 && value < .001) return ['< 1', 'КБ'];
      return [number(value * 1000, 0), 'КБ'];
    }
    const formatVolume = value => volumeParts(value).join(' ');
    const volumeHtml = value => { const parts = volumeParts(value); return `${parts[0]}<small>${parts[1]}</small>`; };
    const amount = (stat, mode = measure) => mode === 'total' ? stat.down + stat.up : stat[mode];
    const totalStats = stats => stats.reduce((sum, stat) => ({ down: sum.down + stat.down, up: sum.up + stat.up }), { down: 0, up: 0 });
    const scopedStat = stats => activeApp === 'all' ? totalStats(stats) : stats[apps.findIndex(app => app.id === activeApp)];
    const percent = (value, total) => `${number(total > 0 ? value / total * 100 : 0, 1)}%`;
    function comparison(current, previous) {
      if (previous <= .000001) return { text: current > .000001 ? 'Новое' : '0,0%', className: '', value: current > .000001 ? Infinity : 0 };
      const value = (current - previous) / previous * 100;
      return { text: `${value > .05 ? '+' : value < -.05 ? '−' : ''}${number(Math.abs(value), 1)}%`, className: value > .05 ? 'more' : value < -.05 ? 'less' : '', value };
    }
    function deltaHtml(current, previous) { const delta = comparison(current, previous); return `<span class="delta ${delta.className}">${delta.text}</span>`; }

    function periodBounds() {
      // Держим смещение внутри доступной истории.
      const maxOffset = Math.max(0, Math.floor((dayCount - 1 - availableStart) / period));
      periodOffset = Math.max(0, Math.min(periodOffset, maxOffset));
      const end = dayCount - 1 - periodOffset * period;
      return { start: Math.max(availableStart, end - period + 1), end, hour: null };
    }
    function selectedBounds() {
      const bounds = periodBounds();
      if (selectedBucket === null) return bounds;
      if (period === 1) return { ...bounds, hour: selectedBucket };
      return { start: bounds.start + selectedBucket, end: bounds.start + selectedBucket, hour: null };
    }
    const previousBounds = bounds => ({ start: bounds.start - period, end: bounds.end - period, hour: bounds.hour });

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

    function boundsLabel(bounds) {
      if (!bounds || history[bounds.start] === undefined || history[bounds.end] === undefined) return 'вне доступной истории';
      const label = dateRangeLabel(bounds.start, bounds.end);
      return bounds.hour === null ? label : `${label} · ${String(bounds.hour).padStart(2, '0')}:00–${String(bounds.hour + 1).padStart(2, '0')}:00`;
    }

    function makeReport() {
      const bounds = selectedBounds(), previous = previousBounds(bounds);
      const scoped = stats => activeApp === 'all' ? totalStats(stats) : stats[apps.findIndex(app => app.id === activeApp)] || { down: 0, up: 0 };
      const currentStats = aggregate(bounds), compareAvailable = previous.start >= availableStart;
      const previousStats = compareAvailable ? aggregate(previous) : apps.map(() => ({ down: 0, up: 0 }));
      return { bounds, previous, compareAvailable, stats: currentStats, previousStats, total: scoped(currentStats), previousTotal: scoped(previousStats), system: totalStats(currentStats) };
    }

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
    function chartMaximum(value) {
      const step = Math.max(value, .001) * 1.12 / 4;
      const base = 10 ** Math.floor(Math.log10(step));
      return [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find(factor => factor * base >= step) * base * 4;
    }
    function renderHistory() {
      const maximum = chartMaximum(Math.max(...chartBuckets.flatMap(bucket => [amount(bucket.total), amount(bucket.previousTotal)])));
      const axisDivisor = maximum >= 1000 ? 1000 : maximum >= 1 ? 1 : .001;
      const axisUnit = maximum >= 1000 ? 'ГБ' : maximum >= 1 ? 'МБ' : 'КБ';
      const axisMaximum = maximum / axisDivisor;
      $('plot-unit').textContent = axisUnit;
      $('y-axis').innerHTML = Array.from({ length: 5 }, (_, i) => `<span class="y-tick" style="bottom:${i * 25}%">${number(axisMaximum * i / 4, axisMaximum < 5 ? 1 : 0)}</span>`).join('');
      $('plot-grid').innerHTML = Array.from({ length: 5 }, (_, i) => `<i class="grid-line" style="bottom:${i * 25}%"></i>`).join('');
      $('history-bars').style.gridTemplateColumns = `repeat(${chartBuckets.length}, minmax(0, 1fr))`;
      $('history-bars').classList.toggle('dense', chartBuckets.length > 10);
      T.sync($('history-bars'), chartBuckets.map(bucket => {
        const value = amount(bucket.total), previous = amount(bucket.previousTotal);
        const shareDown = value > 0 && measure !== 'up' ? bucket.total.down / value * 100 : 0;
        const label = period === 1 ? (bucket.index % 4 === 0 ? `${String(bucket.index).padStart(2, '0')}:00` : '') : period === 7 ? dateLabel(history[bucket.bounds.start].date) : (bucket.index % 5 === 0 || bucket.index === chartBuckets.length - 1 ? String(new Date(history[bucket.bounds.start].date).getUTCDate()) : '');
        const ariaLabel = `${boundsLabel(bucket.bounds)}: ${measureNames[measure].toLowerCase()} ${formatVolume(value)}, прошлый период ${formatVolume(previous)}. Выбрать для разбора`;
        return `<button class="bucket" data-bucket="${bucket.index}" aria-pressed="${selectedBucket === bucket.index}" aria-label="${escapeHtml(ariaLabel)}"><span class="bar-slot" aria-hidden="true"><i class="bar-previous" style="height:${previous / maximum * 100}%"></i><span class="bar-current" style="height:${value / maximum * 100}%"><i class="bar-down" style="height:${measure === 'down' ? 100 : shareDown}%"></i><i class="bar-up" style="height:${measure === 'up' ? 100 : 100 - shareDown}%"></i></span></span><span class="bucket-label" aria-hidden="true">${label}</span></button>`;
      }).join(''));
      $('history-title').textContent = period === 1 ? 'Расход по часам' : 'Расход по дням';
      $('history-subtitle').textContent = `${activeApp === 'all' ? 'Все приложения' : appById(activeApp).name} · ${sourceNames[source].toLowerCase()}`;
      $('down-legend').hidden = measure === 'up'; $('up-legend').hidden = measure === 'down';
      $('history-help').textContent = period === 1 ? 'Клик по столбцу — разбор часа' : 'Клик по столбцу — разбор дня';
      $('clear-history').hidden = selectedBucket === null;
      const sum = chartBuckets.reduce((value, bucket) => value + amount(bucket.total), 0);
      $('history-total').textContent = `${measureNames[measure]}: ${formatVolume(sum)}`;
      $('history-bars').setAttribute('aria-label', period === 1 ? 'Выберите час для разбора' : 'Выберите день для разбора');
      hideTooltip();
    }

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
    function hideTooltip() { $('history-tooltip').hidden = true; hoverBucket = null; }
    function renderMix() {
      const values = activeApp === 'all' ? apps.map((app, i) => ({ name: app.title, color: app.color, value: amount(report.stats[i]), app: app.id })) : destinationsFor(report.stats).map((destination, i) => ({ name: destination.host, color: i === 0 ? appById(activeApp).color : 'var(--up)', value: amount(destination), host: destination.host }));
      values.sort((a, b) => b.value - a.value);
      const sum = values.reduce((value, item) => value + item.value, 0);
      let cursor = 0;
      const stops = values.map(item => { const start = cursor; cursor += sum > 0 ? item.value / sum * 100 : 0; return `${item.color} ${start}% ${cursor}%`; });
      $('donut').style.background = sum > 0 ? `conic-gradient(from -90deg, ${stops.join(', ')})` : 'var(--line)';
      $('donut').setAttribute('aria-label', `${measureNames[measure]}: ${formatVolume(sum)}. ${values.map(item => `${escapeHtml(item.name)}: ${percent(item.value, sum)}`).join('; ')}`);
      const parts = volumeParts(sum);
      $('donut-number').textContent = parts[0]; $('donut-label').textContent = `${parts[1]} · ${measure === 'total' ? 'всего' : measureNames[measure].toLowerCase()}`;
      $('mix-title').textContent = activeApp === 'all' ? 'Доли приложений' : 'Доли назначений';
      $('mix-subtitle').textContent = `${measureNames[measure]} · ${selectedBucket === null ? 'за период' : period === 1 ? 'за час' : 'за день'}`;
      T.sync($('mix-legend'), values.slice(0, 3).map(item => `<button class="mix-row" ${item.app ? `data-app="${item.app}"` : `data-host="${escapeHtml(item.host)}"`} style="--app-color:${item.color}" title="${escapeHtml(item.name)} · ${formatVolume(item.value)}"><i class="dot"></i><span class="name">${escapeHtml(item.name)}</span><span class="share">${percent(item.value, sum)}</span></button>`).join('') + (values.length > 3 ? `<div class="mix-row other" style="--app-color:var(--subtle)"><i class="dot"></i><span class="name">Остальные</span><span class="share">${percent(values.slice(3).reduce((value, item) => value + item.value, 0), sum)}</span></div>` : ''));
    }
    function busiestBucket() { return chartBuckets.reduce((best, bucket) => amount(bucket.total) > amount(best.total) ? bucket : best, chartBuckets[0]); }

    function renderInsight() {
      const busiest = busiestBucket();
      $('show-busiest').textContent = period === 1 ? 'Разобрать час →' : 'Разобрать день →';
      if (!busiest) { $('insight-copy').textContent = 'Нет данных за выбранный период'; return; }
      const leaderIndex = activeApp === 'all' ? busiest.stats.reduce((best, stat, i, values) => amount(stat) > amount(values[best]) ? i : best, 0) : apps.findIndex(app => app.id === activeApp);
      const value = amount(busiest.total), leader = apps[leaderIndex] || apps[0];
      $('insight-copy').innerHTML = `Больше всего ${measure === 'down' ? 'получено' : measure === 'up' ? 'отправлено' : 'передано'} <b>${boundsLabel(busiest.bounds)}</b> — <b>${formatVolume(value)}</b>. ${activeApp === 'all' ? `<b>${escapeHtml(leader.title)}</b> — ${percent(amount(busiest.stats[leaderIndex] || { down: 0, up: 0 }), value)} расхода в это время.` : `Это ${percent(value, chartBuckets.reduce((sum, bucket) => sum + amount(bucket.total), 0))} расхода приложения за период.`}`;
    }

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
    function renderDestinations() {
      const destinations = destinationsFor(report.stats), total = amount(report.total);
      $('destinations-subtitle').textContent = `${measureNames[measure]} · ${activeApp === 'all' ? 'все приложения' : appById(activeApp).name}`;
      T.sync($('destinations'), destinations.slice(0, 5).map(destination => `<button class="destination ${selectedDestination === destination.host ? 'active' : ''}" data-host="${escapeHtml(destination.host)}" aria-label="${escapeHtml(destination.host)}, ${formatVolume(amount(destination))}, ${percent(amount(destination), total)}"><span class="destination-copy"><span class="destination-host">${escapeHtml(destination.host)}</span><span class="destination-meta">${destination.apps.map(item => escapeHtml(item.app.title)).join(' · ')}</span></span><span class="destination-amount">${formatVolume(amount(destination))}<small>${percent(amount(destination), total)}</small></span>${icon('chevron')}</button>`).join(''));
      const other = destinations.slice(5).reduce((sum, destination) => sum + amount(destination), 0);
      $('destinations-note').textContent = destinations.length > 5 ? `Первые 5 из ${destinations.length} назначений · остальные ${formatVolume(other)}` : `${destinations.length} назначения · клик — подробности`;
      const selected = destinations.find(destination => destination.host === selectedDestination);
      $('destination-detail').hidden = !selected;
      if (selected) {
        T.sync($('destination-detail'), `<div class="destination-detail-top"><strong>${escapeHtml(selected.host)}</strong><button class="close-button" id="close-destination" aria-label="Закрыть назначение">${icon('close')}</button></div><dl class="facts"><dt>Период</dt><dd>${boundsLabel(report.bounds)}</dd><dt>Источник</dt><dd>${sourceNames[source]}</dd><dt>Получено / отправлено</dt><dd>↓ ${formatVolume(selected.down)} · ↑ ${formatVolume(selected.up)}</dd><dt>Доля расхода</dt><dd>${percent(amount(selected), total)}</dd></dl><div class="destination-apps">${selected.apps.sort((a, b) => amount(b) - amount(a)).map(item => `<button class="destination-app" data-app="${item.app.id}"><span>${escapeHtml(item.app.name)} →</span><span>${formatVolume(amount(item))}</span></button>`).join('')}</div>`);
      }
    }

    function render() {
      const scope = `${period}:${periodOffset}:${source}:${measure}:${activeApp}:${selectedBucket}`;
      if (scope !== renderScope) { sidebarPage = 0; rankingPage = 0; destinationPage = 0; renderScope = scope; }
      report = makeReport(); buildBuckets();
      renderControls(); renderSidebar(); renderSummary(); renderHistory(); renderMix(); renderInsight(); renderRanking(); renderDestinations();
      $('breakdown-title').textContent = selectedBucket === null ? 'Расход в деталях' : period === 1 ? 'Расход за выбранный час' : 'Расход за выбранный день';
      $('breakdown-subtitle').textContent = boundsLabel(report.bounds);
    }
    function selectApp(id) { activeApp = id; selectedDestination = null; render(); }
    function selectTime(index) { selectedBucket = index; selectedDestination = null; render(); $('announcement').textContent = `Выбрано: ${boundsLabel(report.bounds)}. Всего передано ${formatVolume(amount(report.total, 'total'))}`; }
    function clearTime() { selectedBucket = null; selectedDestination = null; render(); }
    function csvText() {
      const quote = value => `"${String(value).replace(/"/g, '""')}"`;
      const rows = [
        ['Отчёт Sentor по системному трафику'], ['Период', boundsLabel(report.bounds)], ['Источник', sourceNames[source]], ['Показатель доли', measureNames[measure]], ['Сравнение', boundsLabel(report.previous)],
        ['Приложение', 'Получено, МБ', 'Отправлено, МБ', 'Всего, МБ', 'Доля выбранного источника, %', 'Прошлый период по показателю, МБ']
      ];
      apps.forEach((app, i) => { if (activeApp === 'all' || activeApp === app.id) rows.push([app.name, number(report.stats[i].down, 3), number(report.stats[i].up, 3), number(amount(report.stats[i], 'total'), 3), number(amount(report.system) > 0 ? amount(report.stats[i]) / amount(report.system) * 100 : 0, 2), number(amount(report.previousStats[i]), 3)]); });
      return '\uFEFF' + rows.map(row => row.map(quote).join(';')).join('\r\n');
    }
    document.querySelectorAll('[data-period]').forEach(button => button.addEventListener('click', () => { period = Number(button.dataset.period); periodOffset = 0; selectedBucket = null; selectedDestination = null; render(); }));
    document.querySelectorAll('[data-source]').forEach(button => button.addEventListener('click', () => { source = button.dataset.source; selectedDestination = null; render(); }));
    document.querySelectorAll('[data-sort]').forEach(button => button.addEventListener('click', () => { sortDescending = sort === button.dataset.sort ? !sortDescending : true; sort = button.dataset.sort; renderRanking(); }));
    $('measure').addEventListener('change', () => { measure = $('measure').value; sort = measure; sortDescending = true; render(); });
    $('previous-period').addEventListener('click', () => { if ($('previous-period').disabled) return; periodOffset++; selectedBucket = null; selectedDestination = null; render(); });
    $('next-period').addEventListener('click', () => { if (periodOffset <= 0) return; periodOffset--; selectedBucket = null; selectedDestination = null; render(); });
    ['app-list', 'ranking', 'mix-legend', 'destination-detail'].forEach(id => $(id).addEventListener('click', event => { const button = event.target.closest('[data-app]'); if (button) selectApp(button.dataset.app); }));
    $('app-search').addEventListener('input', renderSidebar);
    $('mobile-app').innerHTML = '<option value="all">Все приложения</option>' + apps.map(app => `<option value="${app.id}">${escapeHtml(app.name)}</option>`).join('');
    $('mobile-app').addEventListener('change', () => selectApp($('mobile-app').value));
    $('clear-app').addEventListener('click', () => selectApp('all'));
    $('restore-apps').addEventListener('click', () => selectApp('all'));
    $('show-leader').addEventListener('click', () => selectApp($('show-leader').dataset.app));
    ['clear-time', 'clear-history'].forEach(id => $(id).addEventListener('click', clearTime));
    $('history-bars').addEventListener('click', event => { const button = event.target.closest('[data-bucket]'); if (button) selectTime(Number(button.dataset.bucket)); });
    $('history-bars').addEventListener('pointerover', event => { const button = event.target.closest('[data-bucket]'); if (button) showTooltip(Number(button.dataset.bucket)); });
    $('history-bars').addEventListener('focusin', event => { const button = event.target.closest('[data-bucket]'); if (button) showTooltip(Number(button.dataset.bucket)); });
    $('history-bars').addEventListener('pointerleave', hideTooltip);
    $('history-bars').addEventListener('focusout', event => { if (!$('history-bars').contains(event.relatedTarget)) hideTooltip(); });
    $('history-bars').addEventListener('keydown', event => {
      if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
      const button = event.target.closest('[data-bucket]'); if (!button) return;
      event.preventDefault(); const next = Math.max(0, Math.min(chartBuckets.length - 1, Number(button.dataset.bucket) + (event.key === 'ArrowLeft' ? -1 : 1)));
      $('history-bars').querySelector(`[data-bucket="${next}"]`).focus({ preventScroll: true });
    });
    $('show-busiest').addEventListener('click', () => selectTime(busiestBucket().index));
    ['destinations', 'mix-legend'].forEach(id => $(id).addEventListener('click', event => { const button = event.target.closest('[data-host]'); if (button) { selectedDestination = button.dataset.host; renderDestinations(); } }));
    $('destination-detail').addEventListener('click', event => { if (event.target.closest('#close-destination')) { selectedDestination = null; renderDestinations(); } });

    $('export').addEventListener('click', () => {
      const url = URL.createObjectURL(new Blob([csvText()], { type: 'text/csv;charset=utf-8' }));
      const link = document.createElement('a'); link.href = url; link.download = `sentor-usage-${new Date(history[report.bounds.start].date).toISOString().slice(0, 10)}.csv`;
      document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
      $('announcement').textContent = 'Отчёт экспортирован в CSV';
    });
    document.addEventListener('keydown', event => { if (event.key === 'Escape') { selectedBucket = null; selectedDestination = null; render(); } });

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

    new ResizeObserver(() => { if (hoverBucket !== null) showTooltip(hoverBucket); }).observe($('history-plot'));
  
})();
