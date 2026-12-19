/* @data */
    const T = TrafficLive, saved = T.load('connections');
    const appById = id => apps.find(app => app.id === id) || apps[0];
    let apps = [{ id: 'all', name: 'Все приложения', subtitle: 'Соединения · HTTP · UDP', icon: 'all', pid: 0 }];
    let requests = [], connections = [];
    const expanded = new Set(saved.expanded || []);
    let selectedApp = saved.app || 'all', scope = saved.scope || 'all', sortKey = saved.sortKey || 'count', sortDirection = saved.sortDirection || -1, selected = null, paused = false;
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
          method: r.method, version: r.version, url: r.url, status: r.status ?? '…', type: '—', size: r.response_bytes / 1000,
          speed: duration > 0 ? r.response_bytes / 1000 / duration : 0, domain: parsed.hostname, raw: r, error: r.error };
        const matches = link ? rows.filter(c => c.transport === 'TCP' && c.lport === link.local_port && c.rport === link.remote_port
          && (r.pid ? c.pid === r.pid || (!c.pid && T.key(c.app) === T.key(r.app)) : c.rip === link.remote_ip)
          && (c.rip === link.remote_ip || (c.domainExact && (c.domain === link.remote_ip || c.domain === parsed.hostname)))
          && (!c.started || r.started_at >= c.started - 2000)) : [];
        let connection = matches.length === 1 ? matches[0] : captured.get(link?.id || 'request-' + r.id);
        if (!connection) {
          const connectionId = link?.id || 'request-' + r.id;
          connection = { id: 'capture-' + connectionId.replace(/[^a-zA-Z0-9-]/g, c => '-' + c.charCodeAt(0).toString(16) + '-'),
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
      apps = [{ id: 'all', name: 'Все приложения', subtitle: 'Соединения · HTTP · UDP', icon: 'all', pid: 0 }, ...T.apps([], false)];
      if (!apps.some(a => a.id === selectedApp)) selectedApp = 'all';
      const values = document.querySelectorAll('.stats .stat-value');
      values[0].textContent = '↓ ' + number((sys.running ? sys.down * 8 / 1e6 : vpn.down_rate || 0), 2) + ' Мбит/с';
      values[1].textContent = '↑ ' + number((sys.running ? sys.up * 8 / 1e6 : vpn.up_rate || 0), 2) + ' Мбит/с';
      $('stat-connections').textContent = connections.length; $('stat-requests').textContent = requests.length;
      if (values[4]) values[4].textContent = `↓ ${number((sys.sess_down || 0) / 1e6, 1)} МБ · ↑ ${number((sys.sess_up || 0) / 1e6, 1)} МБ`;
      $('capture-state').classList.toggle('paused', !http.running);
      $('capture-state').querySelector('span').textContent = http.running ? 'HTTP-наблюдение' : 'HTTP на паузе';
      const source = document.querySelector('.source'); if (source) source.textContent = sys.running ? 'Вся система · TCP + UDP' : vpn.available ? 'Данные ядра VPN' : 'Сборщик недоступен';
      T.status(sys.running ? `Системный сборщик · обновлено ${new Date().toLocaleTimeString('ru-RU')} · HTTP: ${http.requests?.length || 0} / ${http.limit || 500}` : sys.error || 'Системный сборщик недоступен', !sys.running);
      renderApps(); render();
      if (selected?.kind === 'request') loadRequestDetail(selected.id);
    }
    async function loadRequestDetail(id) {
      const seq = ++detailSequence;
      try {
        const detail = await T.call('HttpDebugDetail', id);
        if (seq !== detailSequence || selected?.kind !== 'request' || selected.id !== id) return;
        const r = detail.request, headers = items => (items || []).map(h => h.name + ': ' + h.value).join('\n') || 'Нет записанных заголовков';
        $('detail-body').innerHTML = `<div><div class="detail-label">Запрос и процесс</div>${facts([['Метод / версия', `${r.method} · ${r.version}`], ['Статус', r.status ?? 'Ожидание ответа'], ['Процесс / PID', `${r.app} · ${r.pid || '—'}`], ['Длительность', r.duration_ms == null ? 'Передача продолжается' : `${r.duration_ms} мс`], ['Получено / отправлено', `${r.response_bytes} / ${r.request_bytes} байт`]])}<p class="detail-copy">${escapeHtml(r.error || r.capture_note || '')}</p></div><div><div class="detail-label">Заголовки запроса${detail.request_headers_truncated ? ' · часть' : ''}</div><pre class="headers">${escapeHtml(headers(detail.request_headers))}</pre></div><div><div class="detail-label">Заголовки ответа${detail.response_headers_truncated ? ' · часть' : ''}</div><pre class="headers">${escapeHtml(headers(detail.response_headers))}</pre><p class="detail-copy">Тела не сохраняются.</p></div>`;
      } catch (error) { if (selected?.id === id) $('detail-body').textContent = String(error); }
    }
    function toggleViewing() {
      paused = !paused; $('pause-toggle').setAttribute('aria-pressed', paused);
      $('pause-toggle').querySelector('use').setAttribute('href', paused ? '#play' : '#pause');
      $('pause-toggle').title = paused ? 'Продолжить обновление таблицы' : 'Пауза просмотра · сбор продолжается';
      if (paused) T.status('Просмотр на паузе · сбор трафика и правила продолжают работать');
    }
/* @end */
/* @replace appIcon */
    function appIcon(app) { return app.icon === 'all' ? svg('grid') : T.app(app.name).letter; }
/* @end */
/* @replace hasErrors */
    function hasErrors(connection) { return connection.requests.some(r => r.status >= 400 || r.error); }
/* @end */
/* @replace resetFilters */
    function resetFilters() {
      selectedApp = 'all'; scope = 'all';
      $('request-search').value = ''; $('app-search').value = '';
      $('method-filter').value = 'all'; $('status-filter').value = 'all';
      expanded.clear(); closeDetail(); renderApps(); render();
    }
/* @end */
/* @replace openConnection */
    function openConnection(id) {
      const c = connections.find(connection => connection.id === id); if (!c) return;
      selected = { kind: 'connection', id };
      $('detail-kind').textContent = 'СОЕДИНЕНИЕ';
      $('detail-url').textContent = `${c.domain} · ${c.remote}`;
      $('detail-url').title = `${c.local} → ${c.remote}`;
      $('detail-body').innerHTML = `<div><div class="detail-label">Сеть и процесс</div>${facts([['Приложение / PID', `${c.app} · ${c.pid || '—'}`], ['Локальный адрес', c.local], ['Удалённый адрес', c.remote], ['Транспорт / протокол', `${c.transport} · ${c.protocol}`], ['Состояние / маршрут', `${c.state} · ${c.route}`]])}</div>
        <div><div class="detail-label">HTTP внутри соединения</div>${c.count ? `<p class="detail-copy"><b>${c.count} ${requestNoun(c.count)}</b> · ${c.requests.filter(request => request.status >= 400).length} с ошибкой.<br>Метод, полный URL, статус и заголовки доступны у каждого запроса.</p><button class="button" data-reveal="${escapeHtml(c.id)}">${svg('chevron')}Показать запросы</button>` : `<p class="detail-copy">${escapeHtml(c.noHttpReason)}</p><p class="detail-copy">Адрес, состояние и объём трафика доступны в общей строке.</p>`}</div>
        <div class="timing-section"><div class="detail-label">Трафик соединения</div>${facts([['Получено', `${number(c.down)} КБ`], ['Отправлено', `${number(c.up)} КБ`], ['Текущая скорость', `${number(c.speed)} КБ/с`], ['Время жизни', `${number(c.duration)} с`]])}</div>`;
      $('detail').hidden = false; $('table-hint').hidden = true;
      $('connections').querySelectorAll('[data-connection], [data-request]').forEach(row => {
        const active = row.dataset.connection === id;
        row.classList.toggle('selected', active); row.setAttribute('aria-selected', active);
      });
    }
/* @end */
/* @replace openRequest */
    function openRequest(id) {
      const request = requests.find(item => item.id === id); if (!request) return;
      selected = { kind: 'request', id }; $('detail-kind').textContent = 'HTTP-ЗАПРОС';
      $('detail-url').textContent = request.url; $('detail-url').title = request.url;
      $('detail-body').textContent = 'Загрузка заголовков…'; $('detail').hidden = false; $('table-hint').hidden = true;
      $('connections').querySelectorAll('[data-connection], [data-request]').forEach(row => {
        const active = Number(row.dataset.request) === id && row.dataset.request !== undefined;
        row.classList.toggle('selected', active); row.setAttribute('aria-selected', active);
      });
      loadRequestDetail(id);
    }
/* @end */
/* @init */
    T.setup('connections');
    $('request-search').value = saved.query || ''; $('app-search').value = saved.appSearch || '';
    $('method-filter').value = saved.method || 'all'; $('status-filter').value = saved.status || 'all';
    document.documentElement.dataset.density = saved.density || 'compact';
    window.addEventListener('pagehide', () => T.save('connections', { app: selectedApp, scope, sortKey, sortDirection, expanded: [...expanded], query: $('request-search').value, appSearch: $('app-search').value, method: $('method-filter').value, status: $('status-filter').value, density: document.documentElement.dataset.density }));
    renderApps(); render();
    T.poll(async () => { if (paused || T.held) return; const [sys, vpn, http] = await Promise.all([T.call('TrafficSysState'), T.call('TrafficState'), T.call('HttpDebugState')]); acceptSnapshot(sys, vpn, http); T.icons().then(changed => { if (changed) renderApps(); }); });
/* @end */
