(() => {

    'use strict';
    const $ = id => document.getElementById(id);
    const escapeHtml = value => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const number = (value, digits = 1) => TrafficLive.number(value, digits);
    const requestNoun = value => value % 100 >= 11 && value % 100 <= 14 ? 'HTTP-запросов' : value % 10 === 1 ? 'HTTP-запрос' : value % 10 >= 2 && value % 10 <= 4 ? 'HTTP-запроса' : 'HTTP-запросов';
    const svg = name => `<svg aria-hidden="true"><use href="#${name}"/></svg>`;

    const T = TrafficLive, saved = T.load('connections') || {};
    const appById = id => apps.find(app => app.id === id) || apps[0];
    let apps = [{ id: 'all', name: 'Все приложения', subtitle: 'Соединения · HTTP · UDP', icon: 'all', pid: 0 }];
    let requests = [], connections = [];
    // Сохранённое состояние может быть старым или испорченным: принимаем только известные значения.
    const expanded = new Set((Array.isArray(saved.expanded) ? saved.expanded : []).filter(id => typeof id === 'string'));
    let selectedApp = typeof saved.app === 'string' ? saved.app : 'all';
    let scope = ['all', 'http', 'other', 'errors'].includes(saved.scope) ? saved.scope : 'all';
    let sortKey = ['app', 'count', 'domain', 'down', 'duration', 'protocol', 'remote', 'route', 'speed', 'state'].includes(saved.sortKey) ? saved.sortKey : 'count';
    let sortDirection = saved.sortDirection === 1 ? 1 : -1, selected = null, paused = false;
    let detailSequence = 0;
    const stateLabels = { ESTABLISHED: 'Установлено', TIME_WAIT: 'Ожидание', CLOSE_WAIT: 'Завершение', CLOSED: 'Закрыто', SYN_SENT: 'Подключение', SYN_RCVD: 'Подключение', FIN_WAIT1: 'Завершение', FIN_WAIT2: 'Завершение', LAST_ACK: 'Завершение', CLOSING: 'Завершение' };
    const endpoint = (ip, port) => ip ? `${String(ip).includes(':') ? `[${ip}]` : ip}:${port || '?'}` : `Порт ${port || 'не определён'}`;
    function acceptSnapshot(sys, vpn, http) {
      const rows = (sys.conns || []).map(c => {
        const application = T.app(c.name, { path: c.path, pid: c.pid });
        return { id: c.id, appId: application.id, app: c.name, pid: c.pid, path: c.path, domain: c.domain || c.rip,
          remote: endpoint(c.rip, c.rport), local: `Порт ${c.lport}`, rip: c.rip, rport: c.rport, lport: c.lport, domainExact: Boolean(c.domain_exact),
          transport: c.tcp ? 'TCP' : 'UDP', protocol: c.tcp ? 'TCP' : 'UDP', state: stateLabels[c.state] || (c.tcp ? c.state : 'Активно'),
          route: T.routes[c.route] || T.routes.unknown, down: c.tin / 1000, up: c.tout / 1000, speed: c.din / 1000,
          duration: c.age, started: c.started_at ? c.started_at * 1000 : Date.now() - c.age * 1000, count: 0, requests: [], noHttpReason: 'HTTP-запросы не записаны. Для HTTPS включи отдельное наблюдение; зашифрованный трафик может оставаться недоступным.' };
      });
      if (!sys.running && vpn.available) for (const c of vpn.conns || []) {
        const application = T.app(c.app, { path: c.path, pid: c.pid });
        rows.push({ id: 'vpn-' + c.id, appId: application.id, app: c.app, pid: c.pid, path: c.path, domain: c.host || c.addr,
          rip: c.addr, rport: c.rport, lport: c.lport, domainExact: Boolean(c.host), remote: endpoint(c.addr, c.rport), local: `Порт ${c.lport}`,
          transport: c.tcp ? 'TCP' : 'UDP', protocol: c.tcp ? 'TCP' : 'UDP', state: 'Установлено', route: T.routes[c.chain] || T.routes.unknown,
          down: c.down / 1000, up: c.up / 1000, speed: 0, duration: 0, started: 0, count: 0, requests: [], noHttpReason: 'Системный сборщик недоступен; показаны данные ядра VPN.' });
      }
      const captured = new Map(), base = Math.min(...(http.requests || []).map(r => r.started_at), Date.now());
      requests = (http.requests || []).map(r => {
        const application = T.app(r.app, { path: r.path, pid: r.pid || 0 }), link = r.connection;
        let parsed; try { parsed = new URL(r.url); } catch { parsed = { hostname: '', port: '', protocol: '' }; }
        const duration = Math.max(0, (r.duration_ms ?? Date.now() - r.started_at) / 1000);
        const request = { id: r.id, appId: application.id, offset: (r.started_at - base) / 1000, duration,
          method: r.method || '—', version: r.version || 'HTTP/?', url: r.url || '', status: r.status ?? '…', type: '—', size: r.response_bytes / 1000,
          speed: duration > 0 ? r.response_bytes / 1000 / duration : 0, domain: parsed.hostname, raw: r, error: r.error };
        const matches = link ? rows.filter(c => c.transport === 'TCP' && c.lport === link.local_port && c.rport === link.remote_port
          && (r.pid ? c.pid === r.pid || (!c.pid && T.key(c.app) === T.key(r.app)) : c.rip === link.remote_ip)
          && (c.rip === link.remote_ip || (c.domainExact && (c.domain === link.remote_ip || c.domain === parsed.hostname)))
          && (!c.started || r.started_at >= c.started - 2000)) : [];
        const connectionId = link?.id || 'request-' + r.id;
        const captureId = 'capture-' + connectionId.replace(/[^a-zA-Z0-9-]/g, c => '-' + c.charCodeAt(0).toString(16) + '-');
        // Сначала ищем уже созданную capture-строку, чтобы не дублировать её для повторных запросов одного соединения.
        let connection = matches.length === 1 ? matches[0] : captured.get(connectionId) || rows.find(row => row.captureOnly && row.id === captureId);
        if (!connection) {
          connection = { id: captureId,
            appId: application.id, app: r.app, pid: r.pid || 0, path: r.path, domain: parsed.hostname || 'HTTP',
            remote: link ? endpoint(link.remote_ip, link.remote_port) : 'Связь не определена', local: link ? endpoint(link.local_ip, link.local_port) : 'Не определён',
            transport: 'TCP', protocol: r.version + (r.kind === 'https' ? ' / TLS' : ''), state: 'В журнале HTTP',
            route: T.routes.unknown, down: 0, up: 0, speed: 0, duration: 0, started: r.started_at,
            count: 0, requests: [], noHttpReason: '', captureOnly: true };
          captured.set(connectionId, connection); rows.push(connection);
        }
        connection.requests.push(request); connection.count++;
        if (connection.captureOnly) { connection.down += r.response_bytes / 1000; connection.up += r.request_bytes / 1000; connection.duration = Math.max(connection.duration, (r.started_at - connection.started) / 1000 + duration); }
        connection.protocol = r.version + (r.kind === 'https' ? ' / TLS' : '');
        request.connectionId = connection.id; return request;
      });
      connections = rows;
      // Набор раскрытых строк не должен расти бесконечно между обновлениями.
      for (const entry of [...expanded]) { const id = entry.startsWith('closed:') ? entry.slice(7) : entry; if (!connections.some(c => String(c.id) === id)) expanded.delete(entry); }
      // Полный снимок приложений этой вкладки: реестр чистится только по нему
      // (третий аргумент), а не по пустому списку.
      const presentApps = [...new Set(connections.map(c => c.app).filter(Boolean))];
      apps = [{ id: 'all', name: 'Все приложения', subtitle: 'Соединения · HTTP · UDP', icon: 'all', pid: 0 }, ...T.apps(presentApps, false, true)];
      if (!apps.some(a => a.id === selectedApp)) selectedApp = 'all';
      const values = document.querySelectorAll('.stats .stat-value');
      // разметка может прийти частично (смена контракта/старый макет) —
      // обращение к отсутствующей ячейке не должно ломать всю отрисовку
      if (values[0]) values[0].textContent = '↓ ' + number((sys.running ? sys.down * 8 / 1e6 : vpn.down_rate || 0), 2) + ' Мбит/с';
      if (values[1]) values[1].textContent = '↑ ' + number((sys.running ? sys.up * 8 / 1e6 : vpn.up_rate || 0), 2) + ' Мбит/с';
      $('stat-connections').textContent = connections.length; $('stat-requests').textContent = requests.length;
      if (values[4]) values[4].textContent = `↓ ${number((sys.sess_down || 0) / 1e6, 1)} МБ · ↑ ${number((sys.sess_up || 0) / 1e6, 1)} МБ`;
      $('capture-state').classList.toggle('paused', !http.running);
      $('capture-state').querySelector('span').textContent = http.running ? 'HTTP-наблюдение' : 'HTTP на паузе';
      // textContent затирал бы индикатор <i class="dot">, поэтому возвращаем его после обновления текста.
      const source = document.querySelector('.source');
      if (source) {
        const dot = source.querySelector('i.dot');
        source.textContent = sys.running ? 'Вся система · TCP + UDP' : vpn.available ? 'Данные ядра VPN' : 'Сборщик недоступен';
        if (dot) source.prepend(dot);
      }
      T.status(sys.running ? `Системный сборщик · обновлено ${new Date().toLocaleTimeString('ru-RU')} · HTTP: ${http.requests?.length || 0} / ${http.limit || 500}` : sys.error || 'Системный сборщик недоступен', !sys.running);
      renderApps(); render();
      if (selected?.kind === 'request') loadRequestDetail(selected.id);
    }
    async function loadRequestDetail(id) {
      const seq = ++detailSequence;
      try {
        const detail = await T.call('HttpDebugDetail', id);
        if (seq !== detailSequence || selected?.kind !== 'request' || String(selected.id) !== String(id)) return;
        const r = detail.request, headers = items => (items || []).map(h => h.name + ': ' + h.value).join('\n') || 'Нет записанных заголовков';
        $('detail-body').innerHTML = `<div><div class="detail-label">Запрос и процесс</div>${facts([['Метод / версия', `${r.method || '—'} · ${r.version || 'HTTP/?'}`], ['Статус', r.status ?? 'Ожидание ответа'], ['Процесс / PID', `${r.app} · ${r.pid || '—'}`], ['Длительность', r.duration_ms == null ? 'Передача продолжается' : `${r.duration_ms} мс`], ['Получено / отправлено', `${r.response_bytes} / ${r.request_bytes} байт`]])}<p class="detail-copy">${escapeHtml(r.error || r.capture_note || '')}</p></div><div><div class="detail-label">Заголовки запроса${detail.request_headers_truncated ? ' · часть' : ''}</div><pre class="headers">${escapeHtml(headers(detail.request_headers))}</pre></div><div><div class="detail-label">Заголовки ответа${detail.response_headers_truncated ? ' · часть' : ''}</div><pre class="headers">${escapeHtml(headers(detail.response_headers))}</pre><p class="detail-copy">Тела не сохраняются.</p></div>`;
      } catch (error) { if (String(selected?.id) === String(id)) $('detail-body').textContent = String(error); }
    }
    function toggleViewing() {
      paused = !paused; $('pause-toggle').setAttribute('aria-pressed', paused);
      $('pause-toggle').querySelector('use').setAttribute('href', paused ? '#play' : '#pause');
      $('pause-toggle').title = paused ? 'Продолжить обновление таблицы' : 'Пауза просмотра · сбор продолжается';
      if (paused) T.status('Просмотр на паузе · сбор трафика и правила продолжают работать');
    }

    function appIcon(app) { return app.icon === 'all' ? svg('grid') : T.app(app.name).letter; }

    function renderApps() {
      const query = $('app-search').value.toLowerCase().trim();
      T.sync($('app-list'), apps.filter(app => (app.name + ' ' + app.subtitle).toLowerCase().includes(query)).map(app => {
        const count = connections.filter(connection => app.id === 'all' || connection.appId === app.id).length;
        return `<button class="app-row ${selectedApp === app.id ? 'active' : ''}" data-app="${app.id}" aria-pressed="${selectedApp === app.id}"><span class="app-icon icon-${app.icon}" aria-hidden="true">${appIcon(app)}</span><span class="app-copy"><span class="app-name">${escapeHtml(app.name)}</span><span class="app-meta">${escapeHtml(app.subtitle)}</span></span><span class="app-count" title="Соединений">${count}</span></button>`;
      }).join('') || '<div class="empty">Приложение не найдено</div>');
    }

    function hasErrors(connection) { return connection.requests.some(r => r.status >= 400 || r.error); }
    function requestMatches(request, query) {
      return ($('method-filter').value === 'all' || request.method === $('method-filter').value)
        && ($('status-filter').value === 'all' || String(request.status).startsWith($('status-filter').value))
        && (scope !== 'errors' || request.status >= 400)
        && (!query || `${request.url} ${request.method} ${request.version} ${request.status} ${request.type}`.toLowerCase().includes(query));
    }

    function visibleConnections() {
      const query = $('request-search').value.toLowerCase().trim();
      const httpFilter = $('method-filter').value !== 'all' || $('status-filter').value !== 'all' || scope === 'errors';
      const searchText = connection => [connection.app, connection.domain, connection.remote, connection.local, connection.protocol, connection.transport, connection.state, connection.route].map(value => String(value ?? '')).join(' ').toLowerCase();
      return connections.filter(connection => selectedApp === 'all' || connection.appId === selectedApp).map(connection => {
        const parentMatches = !query || searchText(connection).includes(query);
        const matchingRequests = connection.requests.filter(request => requestMatches(request, parentMatches ? '' : query));
        return { connection, matchingRequests, autoExpand: httpFilter || Boolean(query && !parentMatches) };
      }).filter(({ connection, matchingRequests }) => {
        if (scope === 'http' && !connection.count) return false;
        if (scope === 'other' && connection.count) return false;
        if (httpFilter && !matchingRequests.length) return false;
        if (query && !searchText(connection).includes(query) && !matchingRequests.length) return false;
        return true;
      }).sort((a, b) => {
        const av = a.connection[sortKey], bv = b.connection[sortKey];
        const order = typeof av === 'number' && typeof bv === 'number' ? av - bv : String(av ?? '').localeCompare(String(bv ?? ''), 'ru');
        return order * sortDirection || String(a.connection.id).localeCompare(String(b.connection.id), 'en', { numeric: true });
      });
    }
    function statusClass(status) { return status >= 400 ? 'error' : status >= 300 ? 'redirect' : status < 200 ? 'informational' : ''; }
    function isExpanded(item) { return item.autoExpand ? !expanded.has(`closed:${item.connection.id}`) : expanded.has(item.connection.id); }

    function renderRequest(request) {
      const url = String(request.url || ''), method = String(request.method || '—'), status = request.status ?? '…';
      const split = Math.max(0, url.indexOf('://') + 3);
      // Класс метода берём из белого списка, чтобы данные перехвата не попадали в атрибут как есть.
      const lower = method.toLowerCase(), methodClass = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'connect', 'trace'].includes(lower) ? lower : 'other';
      return `<tr class="request-row ${selected?.kind === 'request' && String(selected.id) === String(request.id) ? 'selected' : ''}" data-request="${escapeHtml(request.id)}" tabindex="0" aria-selected="${selected?.kind === 'request' && String(selected.id) === String(request.id)}" title="Подробности HTTP-запроса">
        <td class="number muted">${number(request.offset || 0, 3)}</td><td class="number muted">${number(request.duration || 0, 3)}</td>
        <td class="method-cell ${methodClass}">${escapeHtml(method)}</td><td class="version-cell">${escapeHtml(request.version || 'HTTP/?')}</td>
        <td class="url-cell" title="${escapeHtml(url)}"><span class="url-inner"><span class="url-text"><span class="scheme">${escapeHtml(url.slice(0, split))}</span>${escapeHtml(url.slice(split))}</span>${request.messages ? `<span class="ws-badge">${number(request.messages, 0)} msg ↕</span>` : ''}</span></td>
        <td class="status-cell ${statusClass(status)}">${escapeHtml(status)}</td><td class="type-cell" title="${escapeHtml(request.type)}">${escapeHtml(request.type)}</td>
        <td class="number">${number(request.size || 0, 3)}</td><td class="number green">${number(request.speed || 0, 2)}</td>
      </tr>`;
    }

    function renderConnection(item) {
      const { connection: c, matchingRequests } = item;
      const open = c.count && isExpanded(item);
      const active = selected?.kind === 'connection' && String(selected.id) === String(c.id);
      const countLabel = matchingRequests.length === c.count ? c.count : `${matchingRequests.length}/${c.count}`;
      const routeClass = ['Вся система', 'VPN', 'Напрямую', 'Не определён'].includes(c.route) ? { 'Вся система': 'all', VPN: 'vpn', 'Напрямую': 'direct', 'Не определён': 'unknown' }[c.route] : 'unknown';
      return `<tr class="connection-row ${open ? 'expanded' : ''} ${active ? 'selected' : ''}" data-connection="${escapeHtml(c.id)}" tabindex="0" aria-selected="${active}" title="${c.count ? 'Двойной клик — раскрыть / свернуть запросы · ' : ''}Подробности соединения · ${escapeHtml(c.transport)} · ${escapeHtml(c.remote)}">
        <td>${c.count ? `<button class="expand-button" data-expand="${escapeHtml(c.id)}" aria-expanded="${Boolean(open)}" aria-controls="requests-${escapeHtml(c.id)}" aria-label="${open ? 'Свернуть' : 'Раскрыть'} HTTP-запросы ${escapeHtml(c.domain)}">${svg('chevron')}</button>` : '<span class="leaf" aria-hidden="true"></span>'}</td>
        <td class="app-cell" title="${escapeHtml(c.app)}"><i class="app-dot ${escapeHtml(c.appId)}"></i>${escapeHtml(c.app)}</td>
        <td class="host-cell" title="${escapeHtml(c.domain)}"><span class="host-name">${escapeHtml(c.domain)}</span><span class="host-remote">${escapeHtml(c.remote)}</span></td><td class="remote-cell">${escapeHtml(c.remote)}</td>
        <td title="${escapeHtml(c.transport)} · ${escapeHtml(c.protocol)}"><span class="protocol-badge ${/TLS|WSS/.test(c.protocol || '') ? 'secure' : ''}">${escapeHtml(c.protocol)}</span></td>
        <td class="state-cell ${c.state === 'Закрыто' ? 'closed' : ''}"><i class="dot"></i>${escapeHtml(c.state ?? '')}</td>
        <td>${c.count ? `<button class="count-button" data-expand="${escapeHtml(c.id)}" aria-label="${open ? 'Свернуть' : 'Показать'} ${c.count} ${requestNoun(c.count)} ${escapeHtml(c.domain)}">${countLabel}${hasErrors(c) ? '<i class="error-dot" title="Есть HTTP-ошибки"></i>' : ''}</button>` : `<span class="subtle" title="${escapeHtml(c.noHttpReason)}">—</span>`}</td>
        <td class="number"><span class="traffic-cell"><span class="down">${number(c.down || 0, 1)}</span><span class="subtle">/</span><span class="up">${number(c.up || 0, 1)}</span></span></td>
        <td class="number ${c.speed ? 'green' : 'subtle'}">${c.speed ? number(c.speed, 1) : '—'}</td><td class="number muted">${number(c.duration || 0, 1)}</td>
        <td><span class="route-badge ${routeClass}">${escapeHtml(c.route)}</span></td>
      </tr>${c.count ? `<tr class="nested-row" id="requests-${escapeHtml(c.id)}" ${open ? '' : 'hidden'}><td colspan="${matchMedia('(max-width: 1400px)').matches ? 8 : 11}"><div class="request-group">
        <div class="group-heading">${svg('link')}<b>HTTP-запросы</b><span>· ${matchingRequests.length === c.count ? c.count : `${matchingRequests.length} из ${c.count}`} в этом соединении</span><span class="group-end">${escapeHtml(c.transport)} · ${escapeHtml(c.remote)}</span></div>
        <table class="request-table" aria-label="HTTP-запросы ${escapeHtml(c.domain)}"><colgroup><col class="offset"><col class="request-duration"><col class="method"><col class="version"><col class="url"><col class="status"><col class="type"><col class="size"><col class="request-speed"></colgroup>
          <thead><tr><th scope="col">Время, с</th><th scope="col">Длит., с</th><th scope="col">Метод</th><th scope="col">Версия</th><th scope="col">Полный URL</th><th scope="col">Статус</th><th scope="col">Тип содержимого</th><th scope="col">КБ ↓</th><th scope="col">КБ/с</th></tr></thead>
          <tbody>${matchingRequests.map(renderRequest).join('')}</tbody></table>
        <div class="group-foot">Трафик соединения включает служебные данные · КБ запроса — объём HTTP-ответа</div>
      </div></td></tr>` : ''}`;
    }
    function render() {
      const visible = visibleConnections();
      if (selected && !visible.some(item => selected.kind === 'connection' ? item.connection.id === selected.id : item.matchingRequests.some(request => request.id === selected.id))) closeDetail();
      T.syncRows($('connections'), visible.map(renderConnection).join(''));
      $('empty').hidden = visible.length !== 0;
      $('table-hint').hidden = visible.length === 0 || selected !== null;
      $('view-app').textContent = appById(selectedApp).name;
      const appConnections = connections.filter(c => selectedApp === 'all' || c.appId === selectedApp);
      $('count-all').textContent = appConnections.length;
      $('count-http').textContent = appConnections.filter(c => c.count).length;
      $('count-other').textContent = appConnections.filter(c => !c.count).length;
      $('count-errors').textContent = appConnections.filter(hasErrors).length;
      document.querySelectorAll('[data-scope]').forEach(button => button.setAttribute('aria-pressed', button.dataset.scope === scope));
      $('row-count').innerHTML = `<b>${visible.length}</b> из ${connections.length} соединений`;
      const requestCount = visible.reduce((sum, item) => sum + item.matchingRequests.length, 0);
      $('request-count').innerHTML = `<b>${requestCount}</b> ${requestNoun(requestCount)}`;
      $('totals').innerHTML = `↓ <b>${number(visible.reduce((sum, item) => sum + item.connection.down, 0), 1)} КБ</b>`;
      $('clear-filters').hidden = selectedApp === 'all' && scope === 'all' && !$('request-search').value && $('method-filter').value === 'all' && $('status-filter').value === 'all';
      const expandable = visible.filter(item => item.connection.count);
      const allExpanded = expandable.length > 0 && expandable.every(isExpanded);
      $('expand-all').disabled = expandable.length === 0;
      $('expand-all').setAttribute('aria-pressed', allExpanded);
      $('expand-all').querySelector('span').textContent = allExpanded ? 'Свернуть' : 'Развернуть';
      $('expand-all').title = `${allExpanded ? 'Свернуть' : 'Развернуть'} HTTP-запросы всех видимых соединений`;
      document.querySelectorAll('th[data-key]').forEach(th => {
        const active = th.dataset.key === sortKey;
        if (active) th.setAttribute('aria-sort', sortDirection === 1 ? 'ascending' : 'descending');
        else th.removeAttribute('aria-sort');
        th.querySelector('.sort-arrow').textContent = active ? (sortDirection === 1 ? '↑' : '↓') : '';
      });
    }
    function facts(items) { return `<dl class="detail-facts">${items.map(([key, value]) => `<dt>${escapeHtml(key)}</dt><dd>${escapeHtml(value)}</dd>`).join('')}</dl>`; }

    function openConnection(id) {
      const c = connections.find(connection => String(connection.id) === String(id)); if (!c) return;
      selected = { kind: 'connection', id: c.id };
      $('detail-kind').textContent = 'СОЕДИНЕНИЕ';
      $('detail-url').textContent = `${c.domain} · ${c.remote}`;
      $('detail-url').title = `${c.local} → ${c.remote}`;
      // facts() сам экранирует значения, поэтому здесь передаём сырые строки.
      $('detail-body').innerHTML = `<div><div class="detail-label">Сеть и процесс</div>${facts([['Приложение / PID', (c.app || '') + ' · ' + (c.pid || '—')], ['Локальный адрес', c.local], ['Удалённый адрес', c.remote], ['Транспорт / протокол', c.transport + ' · ' + (c.protocol || '')], ['Состояние / маршрут', (c.state || '') + ' · ' + (c.route || '')]])}</div>
        <div><div class="detail-label">HTTP внутри соединения</div>${c.count ? `<p class="detail-copy"><b>${c.count} ${requestNoun(c.count)}</b> · ${c.requests.filter(request => request.status >= 400).length} с ошибкой.<br>Метод, полный URL, статус и заголовки доступны у каждого запроса.</p><button class="button" data-reveal="${escapeHtml(c.id)}">${svg('chevron')}Показать запросы</button>` : `<p class="detail-copy">${escapeHtml(c.noHttpReason)}</p><p class="detail-copy">Адрес, состояние и объём трафика доступны в общей строке.</p>`}</div>
        <div class="timing-section"><div class="detail-label">Трафик соединения</div>${facts([['Получено', `${number(c.down)} КБ`], ['Отправлено', `${number(c.up)} КБ`], ['Текущая скорость', `${number(c.speed)} КБ/с`], ['Время жизни', `${number(c.duration)} с`]])}</div>`;
      $('detail').hidden = false; $('table-hint').hidden = true;
      $('connections').querySelectorAll('[data-connection], [data-request]').forEach(row => {
        const active = row.dataset.connection !== undefined && String(row.dataset.connection) === String(id);
        row.classList.toggle('selected', active); row.setAttribute('aria-selected', active);
      });
    }

    function openRequest(id) {
      // id приходит из data-request и может быть числом или строкой.
      const request = requests.find(item => String(item.id) === String(id)); if (!request) return;
      selected = { kind: 'request', id: request.id }; $('detail-kind').textContent = 'HTTP-ЗАПРОС';
      $('detail-url').textContent = request.url; $('detail-url').title = request.url;
      $('detail-body').textContent = 'Загрузка заголовков…'; $('detail').hidden = false; $('table-hint').hidden = true;
      $('connections').querySelectorAll('[data-connection], [data-request]').forEach(row => {
        const active = row.dataset.request !== undefined && String(row.dataset.request) === String(request.id);
        row.classList.toggle('selected', active); row.setAttribute('aria-selected', active);
      });
      loadRequestDetail(request.id);
    }
    function closeDetail() { selected = null; $('detail').hidden = true; }
    function toggleExpanded(id) {
      const item = visibleConnections().find(entry => entry.connection.id === id);
      if (!item) return;
      if (item.autoExpand) {
        if (isExpanded(item)) expanded.add(`closed:${id}`); else expanded.delete(`closed:${id}`);
      } else {
        if (expanded.has(id)) expanded.delete(id); else expanded.add(id);
      }
      if (selected?.kind === 'request' && item.connection.requests.some(request => request.id === selected.id)) closeDetail();
      render();
    }

    function resetFilters(event) {
      // Клик по текущей вкладке «Соединения» не должен сбрасывать фильтры.
      if (event?.currentTarget?.id === 'connections-nav') return;
      selectedApp = 'all'; scope = 'all';
      $('request-search').value = ''; $('app-search').value = '';
      $('method-filter').value = 'all'; $('status-filter').value = 'all';
      expanded.clear(); closeDetail(); renderApps(); render();
    }
    function filtersChanged() {
      for (const id of expanded) if (id.startsWith('closed:')) expanded.delete(id);
      render();
    }
    $('app-search').addEventListener('input', renderApps);
    $('app-list').addEventListener('click', event => {
      const button = event.target.closest('[data-app]');
      if (!button) return;
      selectedApp = button.dataset.app; closeDetail(); renderApps(); filtersChanged();
    });
    document.querySelectorAll('[data-scope]').forEach(button => button.addEventListener('click', () => {
      scope = button.dataset.scope;
      // «Без HTTP» должно сразу показывать такие соединения, даже после HTTP-фильтра.
      if (scope === 'other') { $('method-filter').value = 'all'; $('status-filter').value = 'all'; }
      closeDetail(); filtersChanged();
    }));
    ['request-search', 'method-filter', 'status-filter'].forEach(id => $(id).addEventListener(id === 'request-search' ? 'input' : 'change', () => {
      if (id !== 'request-search' && $(id).value !== 'all' && scope === 'other') scope = 'all';
      filtersChanged();
    }));
    document.querySelectorAll('th[data-key] button').forEach(button => button.addEventListener('click', () => {
      const key = button.closest('th').dataset.key;
      sortDirection = sortKey === key ? -sortDirection : 1; sortKey = key; render();
    }));
    $('connections').addEventListener('click', event => {
      const expandButton = event.target.closest('[data-expand]');
      if (expandButton) { toggleExpanded(expandButton.dataset.expand); return; }
      const requestRow = event.target.closest('[data-request]');
      if (requestRow) { openRequest(Number(requestRow.dataset.request)); return; }
      const connectionRow = event.target.closest('[data-connection]');
      if (connectionRow && event.detail < 2) openConnection(connectionRow.dataset.connection);
    });
    $('connections').addEventListener('dblclick', event => {
      if (event.target.closest('[data-expand], [data-request]')) return;
      const connectionRow = event.target.closest('[data-connection]');
      if (!connectionRow?.querySelector('[data-expand]')) return;
      const id = connectionRow.dataset.connection;
      closeDetail(); toggleExpanded(id);
      $('connections').querySelector(`[data-connection="${id}"]`)?.focus({ preventScroll: true });
    });
    $('connections').addEventListener('keydown', event => {
      if (event.target.closest('button')) return;
      const row = event.target.closest('[data-request], [data-connection]');
      if (!row) return;
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        if (row.dataset.request !== undefined) openRequest(Number(row.dataset.request)); else openConnection(row.dataset.connection);
      }
      if ((event.key === 'ArrowRight' || event.key === 'ArrowLeft') && row.dataset.connection) {
        const item = visibleConnections().find(entry => entry.connection.id === row.dataset.connection);
        if (item?.connection.count && isExpanded(item) !== (event.key === 'ArrowRight')) { event.preventDefault(); toggleExpanded(row.dataset.connection); }
      }
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        const visibleRows = [...$('connections').querySelectorAll('[data-request], [data-connection]')].filter(element => element.getClientRects().length);
        visibleRows[visibleRows.indexOf(row) + (event.key === 'ArrowDown' ? 1 : -1)]?.focus();
      }
      // Перерисовка сохраняет клавиатурный фокус на выбранной строке.
      const selector = row.dataset.request !== undefined ? `[data-request="${row.dataset.request}"]` : `[data-connection="${row.dataset.connection}"]`;
      if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') $('connections').querySelector(selector)?.focus({ preventScroll: true });
    });
    $('detail-body').addEventListener('click', event => {
      const button = event.target.closest('[data-reveal]');
      if (!button) return;
      const id = button.dataset.reveal;
      expanded.add(id); expanded.delete(`closed:${id}`); closeDetail(); render();
      document.querySelector(`[data-connection="${id}"]`)?.scrollIntoView({ block: 'nearest' });
    });
    $('expand-all').addEventListener('click', () => {
      const items = visibleConnections().filter(item => item.connection.count);
      const collapse = items.every(isExpanded);
      items.forEach(item => {
        const id = item.connection.id;
        if (collapse) { expanded.delete(id); if (item.autoExpand) expanded.add(`closed:${id}`); }
        else { expanded.add(id); expanded.delete(`closed:${id}`); }
      });
      if (collapse && selected?.kind === 'request') closeDetail();
      render();
    });
    $('close-detail').addEventListener('click', () => { closeDetail(); render(); });
    document.querySelectorAll('.density-control button').forEach(button => button.addEventListener('click', () => {
      document.documentElement.dataset.density = button.dataset.density;
      document.querySelectorAll('.density-control button').forEach(item => item.setAttribute('aria-pressed', item === button));
    }));

    $('pause-toggle').addEventListener('click', toggleViewing);
    ['clear-filters', 'empty-reset', 'connections-nav'].forEach(id => $(id).addEventListener('click', resetFilters));
    $('reset').addEventListener('click', () => { sortKey = 'count'; sortDirection = -1; resetFilters(); $('table-scroll').scrollTo(0, 0); });
    matchMedia('(max-width: 1400px)').addEventListener('change', event => {
      document.querySelectorAll('.nested-row > td').forEach(cell => { cell.colSpan = event.matches ? 8 : 11; });
    });
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape') {
        const focusTarget = selected;
        closeDetail(); render();
        if (focusTarget) $('connections').querySelector(focusTarget.kind === 'request' ? `[data-request="${focusTarget.id}"]` : `[data-connection="${focusTarget.id}"]`)?.focus({ preventScroll: true });
      }
      if (event.key === '/' && !['INPUT', 'SELECT', 'TEXTAREA'].includes(event.target.tagName)) { event.preventDefault(); $('request-search').focus(); }
    });

    T.setup('connections');
    $('request-search').value = saved.query || ''; $('app-search').value = saved.appSearch || '';
    $('method-filter').value = saved.method || 'all'; $('status-filter').value = saved.status || 'all';
    document.documentElement.dataset.density = saved.density || 'compact';
    // Кнопки плотности должны отражать сохранённое значение, а не только состояние по умолчанию.
    document.querySelectorAll('.density-control button').forEach(button => button.setAttribute('aria-pressed', button.dataset.density === document.documentElement.dataset.density));
    window.addEventListener('pagehide', () => T.save('connections', { app: selectedApp, scope, sortKey, sortDirection, expanded: [...expanded].slice(-500), query: $('request-search').value, appSearch: $('app-search').value, method: $('method-filter').value, status: $('status-filter').value, density: document.documentElement.dataset.density }));
    // Строковые id запросов: обработчик макета приводит data-request к Number, поэтому перехватываем такие клики заранее.
    document.addEventListener('click', event => {
      const row = event.target.closest('#connections [data-request]');
      if (!row || !Number.isNaN(Number(row.dataset.request))) return;
      event.preventDefault(); event.stopPropagation(); openRequest(row.dataset.request);
    }, true);
    document.addEventListener('keydown', event => {
      const row = event.target.closest('#connections [data-request]');
      if (!row || !Number.isNaN(Number(row.dataset.request)) || (event.key !== 'Enter' && event.key !== ' ')) return;
      event.preventDefault(); event.stopPropagation(); openRequest(row.dataset.request);
    }, true);
    window.addEventListener('error', event => T.status('Ошибка интерфейса: ' + (event.message || 'неизвестно'), true));
    window.addEventListener('unhandledrejection', event => T.status('Ошибка интерфейса: ' + String(event.reason), true));
    renderApps(); render();
    T.poll(async () => { if (paused || T.held) return; const [sys, vpn, http] = await Promise.all([T.call('TrafficSysState'), T.call('TrafficState'), T.call('HttpDebugState')]); acceptSnapshot(sys, vpn, http); T.icons().then(changed => { if (changed) renderApps(); }).catch(() => {}); });

})();
