/* @data */
    const T = TrafficLive, saved = T.load('usage');
    let apps = T.apps([]), rawRows = [], rawReport = null;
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
    let history = [];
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
    let period = saved.period || 7, periodOffset = 0, source = saved.source || 'all', measure = saved.measure || 'total', activeApp = 'all', initialApp = saved.app || 'all';
    let selectedBucket = null, hoverBucket = null, selectedDestination = null, sort = saved.sort || 'total', sortDescending = saved.descending !== false;
    let chartBuckets = [], report = null;
    function indexReport(data) {
      rawReport = data; calendar(data.today); daily.clear(); rowDays.clear(); aggregates.clear(); destinationCache.clear();
      const names = new Map();
      for (const row of data.rows || []) if (!names.has(row.app) || (!names.get(row.app).path && row.path)) names.set(row.app, row);
      apps = T.apps([...names.values()]); appsById = new Map(apps.map(app => [app.id, app])); appIndices = new Map(apps.map((app, i) => [app.id, i]));
      const owners = new Map([...names.keys()].map(name => [name, appIndices.get(T.id(name))]));
      rawRows = (data.rows || []).map(row => ({ ...row, day: Date.parse(row.date + 'T00:00:00Z'), index: owners.get(row.app) }));
      for (const row of rawRows) {
        if (!rowDays.has(row.day)) rowDays.set(row.day, []);
        rowDays.get(row.day).push(row);
        const key = `${row.day}:${row.hour}:${row.route}`;
        if (!daily.has(key)) daily.set(key, new Map());
        const stats = daily.get(key), stat = stats.get(row.index) || { down: 0, up: 0 };
        stat.down += row.down / 1e6; stat.up += row.up / 1e6; stats.set(row.index, stat);
      }
    }
    function rowsFor(bounds, trafficSource = source) {
      const first = history[bounds.start]?.date, last = history[bounds.end]?.date;
      if (first === undefined || last === undefined) return [];
      const result = [];
      for (let day = first; day <= last; day += dayMs) for (const row of rowDays.get(day) || []) {
        if ((bounds.hour === null || row.hour === bounds.hour) && (trafficSource === 'all' || row.route === trafficSource)) result.push(row);
      }
      return result;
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
          if (index === undefined) continue;
          totals[index].down += stat.down; totals[index].up += stat.up;
        }
      }
      aggregates.set(key, totals);
      return totals;
    }
/* @end */
/* @replace destinationsFor */
    function destinationsFor(stats, bounds = report.bounds) {
      const cacheKey = `${bounds.start}:${bounds.end}:${bounds.hour}:${source}:${activeApp}`;
      if (destinationCache.has(cacheKey)) return destinationCache.get(cacheKey);
      const result = new Map();
      for (const row of rowsFor(bounds)) {
        const application = apps[row.index];
        if (!application) continue;
        if (activeApp !== 'all' && application.id !== activeApp) continue;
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
/* @replace renderSidebar */
    function renderSidebar() {
      const query = $('app-search').value.trim().toLocaleLowerCase('ru-RU');
      const all = [{ id: 'all', name: 'Все приложения', title: 'Вся система', color: 'var(--accent)', letter: icon('grid'), stat: report.system }, ...apps.map((app, i) => ({ ...app, stat: report.stats[i], previous: report.previousStats[i] })).filter(app => app.id === activeApp || amount(app.stat, 'total') > 0 || amount(app.previous, 'total') > 0).sort((a, b) => amount(b.stat) - amount(a.stat))];
      const filtered = all.filter(app => `${app.name} ${app.title}`.toLocaleLowerCase('ru-RU').includes(query));
      sidebarPage = Math.max(0, Math.min(sidebarPage, Math.ceil(filtered.length / pageSize) - 1));
      T.sync($('app-list'), filtered.slice(sidebarPage * pageSize, (sidebarPage + 1) * pageSize).map(app => `<button class="app-row ${activeApp === app.id ? 'active' : ''}" data-app="${app.id}" aria-pressed="${activeApp === app.id}" style="--app-color:${app.color}"><span class="app-icon" aria-hidden="true">${app.letter}</span><span class="app-copy"><span class="app-name">${escapeHtml(app.name)}</span><span class="app-meta">${formatVolume(amount(app.stat))}${app.id === 'all' ? '' : ` · ${percent(amount(app.stat), amount(report.system))}`}</span></span></button>`).join('') || '<div class="empty">Приложение не найдено</div>');
      pages('sidebar-pages', sidebarPage, filtered.length);
      $('sidebar-caption').textContent = `${measureNames[measure]} · ${selectedBucket === null ? 'за период' : period === 1 ? 'за час' : 'за день'}`;
    }
/* @end */
/* @replace renderRanking */
    function renderRanking() {
      const rows = apps.map((app, i) => ({ app, current: report.stats[i], previous: report.previousStats[i] })).filter(row => (activeApp === 'all' || row.app.id === activeApp) && (row.app.id === activeApp || amount(row.current, 'total') > 0 || amount(row.previous, 'total') > 0));
      rows.sort((a, b) => {
        const av = sort === 'change' ? comparison(amount(a.current), amount(a.previous)).value : amount(a.current, sort);
        const bv = sort === 'change' ? comparison(amount(b.current), amount(b.previous)).value : amount(b.current, sort);
        return av === bv ? 0 : sortDescending ? bv - av : av - bv;
      });
      rankingPage = Math.max(0, Math.min(rankingPage, Math.ceil(rows.length / pageSize) - 1));
      $('rank-title').textContent = activeApp === 'all' ? 'Приложения' : appById(activeApp).title;
      $('share-column').textContent = source === 'all' ? 'Доля системы' : source === 'vpn' ? 'Доля VPN' : 'Доля прямого';
      $('rank-count').textContent = activeApp === 'all' ? `${rows.length} приложений · клик — подробности` : 'Расход выбранного приложения';
      T.sync($('ranking'), rows.slice(rankingPage * pageSize, (rankingPage + 1) * pageSize).map(row => `<button class="table-row rank-row ${activeApp === row.app.id ? 'active' : ''}" data-app="${row.app.id}" aria-pressed="${activeApp === row.app.id}" style="--app-color:${row.app.color}"><span class="rank-app"><span class="app-icon" aria-hidden="true">${row.app.letter}</span><span class="rank-app-copy"><span class="rank-app-name" style="display:block">${escapeHtml(row.app.title)}</span><span class="rank-app-exe" style="display:block">${escapeHtml(row.app.name)}</span></span></span><span class="table-number column-down down">${formatVolume(row.current.down)}</span><span class="table-number column-up up">${formatVolume(row.current.up)}</span><span class="table-number">${formatVolume(amount(row.current, 'total'))}</span><span class="rank-share">${percent(amount(row.current), amount(report.system))}<span class="share-track"><i style="width:${amount(report.system) > 0 ? amount(row.current) / amount(report.system) * 100 : 0}%"></i></span></span><span class="table-number column-delta">${deltaHtml(amount(row.current), amount(row.previous))}</span></button>`).join('') || '<div class="empty">За этот период расход не записан</div>');
      pages('ranking-pages', rankingPage, rows.length);
      const labels = { down: 'Получено', up: 'Отправлено', total: 'Всего', change: 'Изменение' };
      document.querySelectorAll('[data-sort]').forEach(button => { button.classList.toggle('active', button.dataset.sort === sort); button.textContent = labels[button.dataset.sort] + (button.dataset.sort === sort ? sortDescending ? ' ↓' : ' ↑' : ''); });
      $('ranking-note').textContent = `Доли и изменение: ${measureNames[measure].toLowerCase()} · ${sourceNames[source].toLowerCase()}`;
      $('restore-apps').hidden = activeApp === 'all';
    }
/* @end */
/* @replace renderDestinations */
    function renderDestinations() {
      const destinations = destinationsFor(report.stats).sort((a, b) => amount(b) - amount(a)), total = amount(report.total);
      $('destinations-subtitle').textContent = `${measureNames[measure]} · ${activeApp === 'all' ? 'все приложения' : appById(activeApp).name}`;
      T.sync($('destinations'), destinations.slice(0, 5).map(destination => {
        const owners = destination.apps.slice().sort((a, b) => amount(b) - amount(a));
        const description = owners.slice(0, 3).map(item => escapeHtml(item.app.title)).join(' · ') + (owners.length > 3 ? ` · ещё ${owners.length - 3}` : '');
        return `<button class="destination ${selectedDestination === destination.host ? 'active' : ''}" data-host="${escapeHtml(destination.host)}"><span class="destination-copy"><span class="destination-host">${escapeHtml(destination.host)}</span><span class="destination-meta">${description}</span></span><span class="destination-amount">${formatVolume(amount(destination))}<small>${percent(amount(destination), total)}</small></span>${icon('chevron')}</button>`;
      }).join(''));
      const other = destinations.slice(5).reduce((sum, destination) => sum + amount(destination), 0);
      $('destinations-note').textContent = destinations.length > 5 ? `Первые 5 из ${destinations.length} назначений · остальные ${formatVolume(other)}` : `${destinations.length} назначения · клик — подробности`;
      const selected = destinations.find(destination => destination.host === selectedDestination);
      $('destination-detail').hidden = !selected;
      if (!selected) { destinationPage = 0; return; }
      const owners = selected.apps.slice().sort((a, b) => amount(b) - amount(a));
      if ($('destination-detail').dataset.host !== selected.host) destinationPage = 0;
      $('destination-detail').dataset.host = selected.host;
      destinationPage = Math.max(0, Math.min(destinationPage, Math.ceil(owners.length / pageSize) - 1));
      T.sync($('destination-detail'), `<div class="destination-detail-top"><strong>${escapeHtml(selected.host)}</strong><button class="close-button" id="close-destination" aria-label="Закрыть назначение">${icon('close')}</button></div><dl class="facts"><dt>Период</dt><dd>${boundsLabel(report.bounds)}</dd><dt>Источник</dt><dd>${sourceNames[source]}</dd><dt>Получено / отправлено</dt><dd>↓ ${formatVolume(selected.down)} · ↑ ${formatVolume(selected.up)}</dd><dt>Доля расхода</dt><dd>${percent(amount(selected), total)}</dd></dl><div class="destination-apps">${owners.slice(destinationPage * pageSize, (destinationPage + 1) * pageSize).map(item => `<button class="destination-app" data-app="${item.app.id}"><span>${escapeHtml(item.app.name)} →</span><span>${formatVolume(amount(item))}</span></button>`).join('')}</div><div id="destination-pages" class="usage-pages" aria-label="Страницы приложений назначения"></div>`);
      pages('destination-pages', destinationPage, owners.length);
    }
/* @end */
/* @replace renderMix */
    function renderMix() {
      const values = (activeApp === 'all' ? apps.map((app, i) => ({ name: app.title, color: app.color, value: amount(report.stats[i]), app: app.id })) : destinationsFor(report.stats).map(destination => ({ name: destination.host, color: appById(activeApp).color, value: amount(destination), host: destination.host }))).filter(item => item.value > 0).sort((a, b) => b.value - a.value);
      const sum = values.reduce((value, item) => value + item.value, 0);
      const rest = { name: 'Остальные', color: 'var(--subtle)', value: values.slice(8).reduce((value, item) => value + item.value, 0) };
      const segments = values.slice(0, 8); if (rest.value) segments.push(rest);
      let cursor = 0;
      const stops = segments.map(item => { const start = cursor; cursor += sum > 0 ? item.value / sum * 100 : 0; return `${item.color} ${start}% ${cursor}%`; });
      $('donut').style.background = sum > 0 ? `conic-gradient(from -90deg, ${stops.join(', ')})` : 'var(--line)';
      $('donut').setAttribute('aria-label', `${measureNames[measure]}: ${formatVolume(sum)}. ${segments.map(item => `${item.name}: ${percent(item.value, sum)}`).join('; ')}`);
      const parts = volumeParts(sum); $('donut-number').textContent = parts[0]; $('donut-label').textContent = `${parts[1]} · ${measure === 'total' ? 'всего' : measureNames[measure].toLowerCase()}`;
      $('mix-title').textContent = activeApp === 'all' ? 'Доли приложений' : 'Доли назначений';
      $('mix-subtitle').textContent = `${measureNames[measure]} · ${selectedBucket === null ? 'за период' : period === 1 ? 'за час' : 'за день'}`;
      T.sync($('mix-legend'), values.slice(0, 3).map(item => `<button class="mix-row" ${item.app ? `data-app="${item.app}"` : `data-host="${escapeHtml(item.host)}"`} style="--app-color:${item.color}" title="${escapeHtml(item.name)} · ${formatVolume(item.value)}"><i class="dot"></i><span class="name">${escapeHtml(item.name)}</span><span class="share">${percent(item.value, sum)}</span></button>`).join('') + (values.length > 3 ? `<div class="mix-row other" style="--app-color:var(--subtle)"><i class="dot"></i><span class="name">Остальные</span><span class="share">${percent(values.slice(3).reduce((value, item) => value + item.value, 0), sum)}</span></div>` : ''));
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
    $('app-search').addEventListener('input', () => { sidebarPage = 0; renderSidebar(); });
    window.addEventListener('pagehide', () => T.save('usage', {period, source, measure, app: activeApp, sort, descending: sortDescending}));
    T.poll(async () => {
      const data = await T.call('TrafficReport', 30); indexReport(data);
      if (initialApp) { activeApp = initialApp; initialApp = null; } if (!appsById.has(activeApp)) activeApp = 'all';
      render();
      T.icons().then(changed => { if (changed) renderSidebar(); });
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
