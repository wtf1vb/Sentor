(() => {

    'use strict';
    const $ = id => document.getElementById(id);
    const escapeHtml = value => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const icon = name => `<svg class="icon" aria-hidden="true"><use href="#${name}"/></svg>`;
    const number = (value, digits = 1) => TrafficLive.number(value, digits);
    const T = TrafficLive, saved = T.load('alerts');
    let apps = T.apps([]), rules = [], events = [], alertBusy = false, alertEpoch = 0;
    let demoNow = Date.now(), simulationTime = demoNow;
    const dayMs = 86400000;
    const clock = value => new Date(value).toLocaleTimeString('ru-RU', {hour: '2-digit', minute: '2-digit'});
    const dateLabel = value => new Date(value).toLocaleDateString('ru-RU', {day: 'numeric', month: 'long'});
    const appById = id => apps.find(app => app.id === id) || T.app('Приложение не определено');
    const severityInfo = {high:{title:'Важное',color:'var(--red)',icon:'warning'},warn:{title:'Внимание',color:'var(--orange)',icon:'warning'},info:{title:'Сведения',color:'var(--accent)',icon:'info'}};
    const typeInfo = {speed:{title:'Скорость',icon:'activity'},volume:{title:'Объём данных',icon:'volume'},new:{title:'Новое приложение',icon:'plus'},route:{title:'Маршрут',icon:'route'}};
    const sourceNames = {all:'Вся система',vpn:'Через VPN',direct:'Напрямую',unknown:'Не определён'};
    const ruleById = id => rules.find(rule => rule.id === id);
    let view = saved.view || 'events', activeApp = saved.app || 'all', status = 'all', period = 'today', severity = 'all', search = '';
    let selectedEventId = null, detailOpen = false, rulesPaused = false, editingRuleId = null, ruleSequence = 0, eventSequence = 0, toastTimer = null, dialogReturnFocus = null, detailReturnFocus = null;
    const isSnoozed = event => event.snoozedUntil !== null && event.snoozedUntil > Date.now();
    const inPeriod = event => event.time >= (period === 'today' ? new Date().setHours(0,0,0,0) : Date.now()-7*dayMs) && event.time <= Date.now();
    function mapRule(rule) { return {...rule, app: rule.app === 'all' ? 'all' : T.app(rule.app).id}; }
    function applyAlerts(data) {
      rules = (data.rules || []).map(mapRule);
      events = (data.events || []).map(event => ({...event, app:T.app(event.app,{host:event.host,path:event.path,pid:event.pid}).id, rule:mapRule(event.rule), snoozedUntil:event.snoozed_until ?? null}));
      apps = T.apps([]); rulesPaused = data.paused; demoNow = simulationTime = Date.now();
      if (!apps.some(a => a.id === activeApp)) activeApp = 'all';
      if (!$('rule-dialog').open) for (const name of ['mobile-app','rule-app']) {
        const element = $(name), value = element.value;
        element.innerHTML = '<option value="all">Все приложения</option>' + apps.filter(a => !a.placeholder).map(a => `<option value="${a.id}">${escapeHtml(a.name)}</option>`).join(''); element.value = value;
      }
      render(); T.status(data.error || (data.running ? 'Правила выполняются в фоне · настройки и события сохраняются между запусками' : 'Системный сборщик недоступен · правила ждут измерений'), !!data.error || !data.running);
    }
    async function mutate(method, ...args) {
      if (alertBusy) return false;
      alertBusy = true; alertEpoch++;
      try { applyAlerts(await T.call(method,...args)); return true; }
      catch(error) { toast(String(error)); T.status('Изменение не сохранено: '+String(error),true); return false; }
      finally { alertBusy = false; }
    }
    function backendRule(rule) { return {...rule, id:rule.id || '', app:rule.app === 'all' ? 'all' : appById(rule.app).name,
      threshold:rule.type === 'speed' || rule.type === 'volume' ? rule.threshold : 1,
      duration:rule.type === 'speed' ? rule.duration : 1, window:rule.window || 'day'}; }
    async function submitRule(rule) { if (await mutate('TrafficSaveRule',backendRule(rule))) { closeRule(); toast('Правило сохранено'); } }
    async function toggleRule(id) { const rule = ruleById(id); if (rule) await mutate('TrafficSaveRule',backendRule({...rule,enabled:!rule.enabled})); }
    async function pauseRules() { await mutate('TrafficAlertAction','pause',[],!rulesPaused); }
    async function markVisible() { const ids = filteredEvents().filter(e => !e.read).map(e => e.id); if (ids.length && await mutate('TrafficAlertAction','read',ids,true)) toast('Показанные события прочитаны'); }
    function badge(level) { const info = severityInfo[level]; return `<span class="badge" style="--severity-color:${info.color}">${icon(info.icon)}${escapeHtml(info.title)}</span>`; }
    function conditionText(rule) {
      if (rule.type === 'speed') return `Загрузка выше ${number(rule.threshold)} Мбит/с не менее ${rule.duration} с`;
      if (rule.type === 'volume') return `Передано больше ${number(rule.threshold, 2)} ГБ за ${rule.window === 'hour' ? '1 час' : '1 день'}`;
      if (rule.type === 'new') return 'Приложение впервые замечено в сети';
      return `Соединение по маршруту «${sourceNames[rule.source]}» при включённом VPN`;
    }
    function eventTitle(event) {
      if (event.rule.type === 'speed') return `${appById(event.app).title}: высокая скорость загрузки`;
      if (event.rule.type === 'volume') return `${appById(event.app).title}: превышен порог расхода`;
      if (event.rule.type === 'new') return `${appById(event.app).name} впервые вышел в сеть`;
      return `${appById(event.app).title}: соединение ${event.source === 'direct' ? 'напрямую' : 'через VPN'}`;
    }
    function eventDescription(event) {
      if (event.rule.type === 'speed') return `${number(event.actual)} Мбит/с в течение ${event.duration} с · порог ${number(event.rule.threshold)} Мбит/с`;
      if (event.rule.type === 'volume') return `${number(event.actual, 2)} ГБ за ${event.rule.window === 'hour' ? 'час' : 'день'} · порог ${number(event.rule.threshold, 2)} ГБ`;
      if (event.rule.type === 'new') return `Первое соединение: ${event.host || "назначение не записано"}`;
      return `Маршрут «${sourceNames[event.source]}» совпал с условием твоего правила.`;
    }
    function searchMatches(event) { return `${eventTitle(event)} ${eventDescription(event)} ${appById(event.app).name} ${event.host || ""} ${escapeHtml(event.rule.name)}`.toLocaleLowerCase('ru-RU').includes(search); }
    function baseEvents() { return events.filter(event => inPeriod(event) && (activeApp === 'all' || event.app === activeApp)); }
    function filteredEvents() {
      return baseEvents().filter(event => (severity === 'all' || event.rule.severity === severity) && searchMatches(event) && (status === 'snoozed' ? isSnoozed(event) : !isSnoozed(event)) && (status !== 'unread' || !event.read) && (status !== 'important' || event.rule.severity !== 'info')).sort((a, b) => b.time - a.time);
    }
    function filteredRules() {
      return rules.filter(rule => (activeApp === 'all' || rule.app === 'all' || rule.app === activeApp) && (severity === 'all' || rule.severity === severity) && `${escapeHtml(rule.name)} ${conditionText(rule)} ${rule.app === 'all' ? 'Все приложения' : appById(rule.app).name}`.toLocaleLowerCase('ru-RU').includes(search));
    }
    function toast(text) { clearTimeout(toastTimer); $('toast').textContent = text; $('toast').hidden = false; toastTimer = setTimeout(() => { $('toast').hidden = true; }, 3500); }
    function renderSidebar() {
      const query = $('app-search').value.trim().toLocaleLowerCase('ru-RU');
      const choices = [{ id: 'all', name: 'Все приложения', title: 'Вся система', color: 'var(--accent)', letter: icon('grid') }, ...apps];
      T.sync($('app-list'), choices.filter(app => `${escapeHtml(app.name)} ${escapeHtml(app.title)}`.toLocaleLowerCase('ru-RU').includes(query)).map(app => {
        const relevant = events.filter(event => inPeriod(event) && (app.id === 'all' || event.app === app.id));
        const unread = relevant.filter(event => !event.read && !isSnoozed(event)).length;
        return `<button class="app-row ${activeApp === app.id ? 'active' : ''}" data-app="${app.id}" aria-pressed="${activeApp === app.id}" style="--app-color:${app.color}"><span class="app-icon" aria-hidden="true">${app.letter}</span><span class="app-copy"><span class="app-name">${escapeHtml(app.name)}</span><span class="app-meta">${relevant.length} событий</span></span>${unread ? `<span class="unread-count" aria-label="${unread} новых">${unread}</span>` : ''}</button>`;
      }).join('') || '<div class="empty">Приложение не найдено</div>');
    }
    function renderChrome() {
      const scoped = baseEvents();
      $('unread-value').textContent = scoped.filter(event => !event.read && !isSnoozed(event)).length;
      $('important-value').textContent = scoped.filter(event => event.rule.severity !== 'info' && !isSnoozed(event)).length;
      $('rules-value').textContent = rulesPaused ? 0 : rules.filter(rule => rule.enabled).length;
      $('rules-sub').textContent = rulesPaused ? 'Все на паузе' : `Из ${rules.length} настроенных`;
      const unread = events.filter(event => !event.read && !isSnoozed(event)).length;
      $('rail-badge').hidden = unread === 0; $('rail-badge').textContent = unread;
      $('rail-badge').setAttribute('aria-label', `${unread} новых событий`);
      $('events-count').textContent = scoped.filter(event => !isSnoozed(event)).length;
      $('rules-count').textContent = rules.length;
      $('events-tab').setAttribute('aria-selected', view === 'events'); $('rules-tab').setAttribute('aria-selected', view === 'rules');
      $('events-tab').tabIndex = view === 'events' ? 0 : -1; $('rules-tab').tabIndex = view === 'rules' ? 0 : -1;
      $('events-view').hidden = view !== 'events'; $('rules-view').hidden = view !== 'rules';
      $('status-filters').hidden = view !== 'events'; $('period').hidden = view !== 'events';
      $('mark-visible').hidden = view !== 'events';
      $('mark-visible').disabled = !filteredEvents().some(event => !event.read);
      $('mode-note').classList.toggle('paused', rulesPaused);
      $('mode-text').textContent = rulesPaused ? 'Правила на паузе' : 'Правила включены';
      document.querySelectorAll('[data-status]').forEach(button => button.setAttribute('aria-pressed', button.dataset.status === status));
      $('period').value = period; $('severity').value = severity; $('mobile-app').value = activeApp;
      $('app-chip').hidden = activeApp === 'all'; $('app-chip-name').textContent = activeApp === 'all' ? '' : appById(activeApp).name;
      $('filter-count').textContent = view === 'events' ? `${filteredEvents().length} событий` : `${filteredRules().length} правил`;
      $('pause-banner').hidden = !rulesPaused;
      $('pause-rules').innerHTML = `${icon(rulesPaused ? 'play' : 'pause')}<span>${rulesPaused ? 'Возобновить правила' : 'Пауза всех правил'}</span>`;
      $('footer-status').textContent = `${dateLabel(Date.now())} · ${clock(Date.now())} · системный сборщик`;
    }
    function renderFeed() {
      const visible = filteredEvents();
      let lastDay = '';
      T.sync($('event-feed'), visible.map(event => {
        const day = dateLabel(event.time), heading = day !== lastDay ? `<div class="date-heading">${day === dateLabel(demoNow) ? 'Сегодня · ' : ''}${day}</div>` : ''; lastDay = day;
        const app = appById(event.app), snoozed = isSnoozed(event);
        return `${heading}<article class="event-card ${selectedEventId === event.id ? 'selected' : ''} ${!event.read && !snoozed ? 'is-new' : ''}" data-event="${event.id}" tabindex="0" aria-label="${escapeHtml(eventTitle(event))}. ${escapeHtml(eventDescription(event))}. ${snoozed ? 'Отложено' : event.read ? 'Прочитано' : 'Новое'}. Открыть подробности"><div class="event-top">${badge(event.rule.severity)}<span class="event-type">${typeInfo[event.rule.type].title}</span><time class="event-time">${clock(event.time)}</time>${!event.read && !snoozed ? '<i class="new-dot" aria-label="Новое"></i>' : ''}</div><h3 class="event-title">${escapeHtml(eventTitle(event))}</h3><p class="event-description">${escapeHtml(eventDescription(event))}</p><div class="event-footer"><span class="event-app" style="--app-color:${app.color}"><i class="app-dot"></i>${escapeHtml(app.name)}</span><span class="event-route">${sourceNames[event.source]}</span>${snoozed ? `<span>До ${clock(event.snoozedUntil)}</span>` : ''}<span class="repeat-count">${event.count > 1 ? `${event.count} срабатывания` : '1 срабатывание'}</span><button class="card-read" data-read="${event.id}">${event.read ? 'Прочитано' : 'Прочитать'}</button></div></article>`;
      }).join('') || `<div class="empty">${icon('check')}<strong>${status === 'unread' ? 'Новых событий нет' : status === 'snoozed' ? 'Отложенных событий нет' : 'Ничего не найдено'}</strong>${status === 'unread' ? 'Все события просмотрены или отложены.' : 'Попробуй другой фильтр или период.'}<br><button class="text-button" id="reset-filters">Показать все события</button></div>`);
    }

    function speedChart(event) {
      const values = event.occurrences.slice(-20);
      if (values.length < 2) return '<p class="highlight-note">Показано измерение, вызвавшее событие.</p>';
      const max = Math.max(event.rule.threshold,...values.map(v => v.actual))*1.2;
      const yy = value => 58-value/max*50;
      const path = values.map((v,i) => `${i ? 'L':'M'}${i/(values.length-1)*220},${yy(v.actual)}`).join(' ');
      return `<svg class="mini-chart" viewBox="0 0 220 73" aria-label="Записанные срабатывания"><line x1="0" x2="220" y1="${yy(event.rule.threshold)}" y2="${yy(event.rule.threshold)}" stroke="var(--subtle)" stroke-dasharray="3 4"/><path d="${path}" stroke="var(--orange)" stroke-width="2" fill="none"/><text x="0" y="72">${clock(values[0].time)}</text><text x="220" y="72" text-anchor="end">${clock(values[values.length-1].time)}</text></svg>`;
    }
    function renderDetail() {
      const event = events.find(item => item.id === selectedEventId);
      if (!event || !baseEvents().some(item => item.id === event.id)) {
        T.sync($('event-detail'), `<div class="empty">${icon('bell')}<strong>Выбери событие</strong>Здесь будут причина, параметры и связанное правило.</div>`);
        return;
      }
      const app = appById(event.app), level = severityInfo[event.rule.severity], currentRule = ruleById(event.rule.id);
      let highlight;
      if (event.rule.type === 'speed') highlight = `<div class="highlight-top"><span class="highlight-value">${number(event.actual)} <small>Мбит/с</small></span><span class="badge" style="--severity-color:${level.color}">×${number(event.actual / event.rule.threshold, 2)} порога</span></div><div class="highlight-note">Порог ${number(event.rule.threshold)} Мбит/с · длительность ${event.duration} с</div>${speedChart(event)}`;
      else if (event.rule.type === 'volume') highlight = `<span class="highlight-value">${number(event.actual, 2)} <small>ГБ</small></span><div class="highlight-note">${number(event.actual / event.rule.threshold * 100, 0)}% порога · за ${event.rule.window === 'hour' ? 'час' : 'день'}</div><span class="progress"><i style="width:100%"></i></span><div class="highlight-note">Превышение: ${number(event.actual - event.rule.threshold, 2)} ГБ</div>`;
      else if (event.rule.type === 'new') highlight = `<div class="event-app" style="--app-color:${app.color}"><span class="app-icon">${app.letter}</span><strong>${escapeHtml(app.name)}</strong></div><div class="highlight-note">Первое соединение · ${clock(event.time)}</div>`;
      else highlight = `<div class="highlight-top"><span class="highlight-value" style="font-size:18px">${sourceNames[event.source]}</span>${icon('route')}</div><div class="highlight-note">Сработало правило выбранного маршрута</div>`;
      T.sync($('event-detail'), `${badge(event.rule.severity)}<h3>${escapeHtml(eventTitle(event))}</h3><p class="detail-intro">${escapeHtml(eventDescription(event))}</p><div class="fact-highlight" style="--severity-color:${level.color}">${highlight}</div><dl class="facts"><dt>Когда</dt><dd>${dateLabel(event.time)} · ${clock(event.time)}</dd><dt>Процесс / PID</dt><dd>${escapeHtml(app.name)} · ${event.pid || "—"}</dd><dt>Назначение</dt><dd>${escapeHtml(event.host || "Не определено")}</dd><dt>Маршрут</dt><dd>${sourceNames[event.source]}</dd><dt>Состояние</dt><dd>${isSnoozed(event) ? `Отложено до ${clock(event.snoozedUntil)}` : event.read ? 'Прочитано' : 'Новое'}</dd></dl><div class="detail-label">Почему появилось</div><div class="rule-reference"><strong>${escapeHtml(event.rule.name)}</strong><p>${escapeHtml(conditionText(event.rule))}. ${currentRule && !currentRule.enabled ? 'Правило сейчас выключено; событие сохранено.' : 'Параметры на момент срабатывания.'}</p><button class="text-button" data-edit="${event.rule.id}">Настроить правило →</button></div>${event.count > 1 ? `<div class="detail-label">Объединено: ${event.count} срабатывания</div><ul class="repeat-history">${event.occurrences.slice(-4).map(item => `<li><time>${clock(item.time)}</time><span>${event.rule.type === 'speed' ? `${number(item.actual)} Мбит/с` : event.rule.type === 'volume' ? `${number(item.actual, 2)} ГБ` : typeInfo[event.rule.type].title}</span></li>`).join('')}</ul>` : ''}<div class="detail-actions"><button class="button" data-read="${event.id}">${icon('check')}${event.read ? 'В непрочитанные' : 'Прочитано'}</button><button class="button" data-snooze="${event.id}">${icon('clock')}${isSnoozed(event) ? 'Вернуть в ленту' : 'Отложить на 1 ч'}</button></div><button class="text-button detail-app-filter" data-app="${event.app}">Только ${escapeHtml(app.name)} →</button>`);
    }
    function renderRules() {
      T.sync($('rule-list'), filteredRules().map(rule => `<article class="rule-card ${rule.enabled ? '' : 'disabled'}"><span class="rule-symbol">${icon(typeInfo[rule.type].icon)}</span><div><h3 class="rule-title">${escapeHtml(rule.name)}</h3><p class="rule-condition">${escapeHtml(conditionText(rule))}</p><div class="rule-meta">${badge(rule.severity)}<span>${rule.app === 'all' ? 'Все приложения' : appById(rule.app).name}</span><span>· ${sourceNames[rule.source]}</span><span>· повторы ${rule.cooldown / 60} мин</span></div></div><div class="rule-controls"><button class="switch" role="switch" aria-checked="${rule.enabled}" aria-label="${escapeHtml(rule.name)}" data-toggle="${rule.id}"><i></i></button><div class="rule-buttons"><button class="text-button" data-edit="${rule.id}">Изменить</button><button class="text-button" data-test="${rule.id}" ${!rule.enabled || rulesPaused ? 'disabled' : ''}>Проверить</button></div></div></article>`).join('') || `<div class="empty"><strong>Правила не найдены</strong>Измени поиск или добавь своё правило.</div>`);
    }
    function syncDetailOverlay() {
      const overlay = detailOpen && view === 'events' && matchMedia('(max-width: 1400px)').matches;
      $('inspector').classList.toggle('open', overlay); $('detail-backdrop').hidden = !overlay;
      if (overlay) { $('inspector').setAttribute('role', 'dialog'); $('inspector').setAttribute('aria-modal', 'true'); }
      else { $('inspector').removeAttribute('role'); $('inspector').removeAttribute('aria-modal'); }
    }
    function render() { renderChrome(); renderSidebar(); renderFeed(); renderDetail(); renderRules(); syncDetailOverlay(); }
    function closeDetail() { detailOpen = false; syncDetailOverlay(); if (detailReturnFocus?.isConnected) detailReturnFocus.focus({ preventScroll: true }); }
    function selectApp(id) { activeApp = id; detailOpen = false; selectedEventId = null; render(); }
    function setView(next) { view = next; detailOpen = false; render(); }

    function openEvent(id) {
      const event = events.find(item => item.id === id); if (!event) return;
      selectedEventId = id; detailOpen = true; render();
      detailReturnFocus = $('event-feed').querySelector(`[data-event="${id}"]`);
      if (matchMedia('(max-width: 1400px)').matches) $('close-detail').focus({preventScroll:true});
      if (!event.read) mutate('TrafficAlertAction','read',[id],true);
    }

    function toggleRead(id) { const event = events.find(item => item.id === id); if (event) mutate('TrafficAlertAction','read',[id],!event.read); }

    function toggleSnooze(id) { const event = events.find(item => item.id === id); if (event) mutate('TrafficAlertAction','snooze',[id],!isSnoozed(event)); }
    function formRule() {
      const type = $('rule-type').value;
      return { id: editingRuleId, name: $('rule-name').value.trim(), type, app: $('rule-app').value, source: $('rule-source').value, threshold: Number($(type === 'volume' ? 'rule-volume' : 'rule-speed').value), duration: Number($('rule-duration').value), window: $('rule-window').value, severity: $('rule-severity').value, cooldown: Number($('rule-cooldown').value), enabled: editingRuleId ? ruleById(editingRuleId).enabled : true };
    }
    function updateForm() {
      const type = $('rule-type').value;
      $('speed-fields').hidden = type !== 'speed'; $('volume-fields').hidden = type !== 'volume';
      $('new-explanation').hidden = type !== 'new'; $('route-explanation').hidden = type !== 'route';
      $('rule-speed').disabled = type !== 'speed'; $('rule-duration').disabled = type !== 'speed';
      $('rule-volume').disabled = type !== 'volume'; $('rule-window').disabled = type !== 'volume';
      $('rule-volume').required = type === 'volume';
      $('rule-source').querySelector('[value="all"]').disabled = type === 'route';
      if (type === 'route' && $('rule-source').value === 'all') $('rule-source').value = 'direct';
      const rule = formRule();
      $('rule-preview').textContent = `${rule.app === 'all' ? 'Любое приложение' : appById(rule.app).name}: ${conditionText(rule)}. ${sourceNames[rule.source]}. Важность: ${severityInfo[rule.severity].title.toLowerCase()}. Повторы объединяются за ${rule.cooldown / 60} мин.`;
    }
    function openRule(id = null) {
      dialogReturnFocus = document.activeElement; editingRuleId = id;
      const rule = id ? ruleById(id) : { name: '', type: 'speed', app: activeApp, source: 'all', threshold: 20, duration: 30, window: 'hour', severity: 'warn', cooldown: 300 };
      $('dialog-title').textContent = id ? 'Настроить правило' : 'Новое правило';
      $('rule-name').value = rule.name; $('rule-type').value = rule.type; $('rule-app').value = rule.app; $('rule-source').value = rule.source;
      $('rule-speed').value = rule.type === 'speed' ? rule.threshold : 20; $('rule-duration').value = rule.duration;
      $('rule-volume').value = rule.type === 'volume' ? rule.threshold : 2; $('rule-window').value = rule.window;
      $('rule-severity').value = rule.severity; $('rule-cooldown').value = rule.cooldown;
      $('rule-name').setCustomValidity(''); updateForm(); $('rule-dialog').showModal(); $('rule-name').focus();
    }
    function closeRule() { $('rule-dialog').close(); if (dialogReturnFocus?.isConnected) dialogReturnFocus.focus({ preventScroll: true }); }

    async function simulateRule(id) {
      try { toast(await T.call('TrafficCheckRule',id)); } catch(error) { toast(String(error)); }
    }
    $('events-tab').addEventListener('click', () => setView('events'));
    $('rules-tab').addEventListener('click', () => setView('rules'));
    document.querySelector('[role="tablist"]').addEventListener('keydown', event => { if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') { event.preventDefault(); setView(view === 'events' ? 'rules' : 'events'); $(view === 'events' ? 'events-tab' : 'rules-tab').focus(); } });
    $('show-unread').addEventListener('click', () => { status = 'unread'; severity = 'all'; search = ''; $('event-search').value = ''; setView('events'); });
    $('show-important').addEventListener('click', () => { status = 'important'; severity = 'all'; search = ''; $('event-search').value = ''; setView('events'); });
    $('show-rules').addEventListener('click', () => { severity = 'all'; search = ''; $('event-search').value = ''; setView('rules'); });
    document.querySelectorAll('[data-status]').forEach(button => button.addEventListener('click', () => { status = button.dataset.status; detailOpen = false; render(); }));
    $('event-search').addEventListener('input', () => { search = $('event-search').value.trim().toLocaleLowerCase('ru-RU'); detailOpen = false; render(); });
    $('app-search').addEventListener('input', renderSidebar);
    $('period').addEventListener('change', () => { period = $('period').value; detailOpen = false; render(); });
    $('severity').addEventListener('change', () => { severity = $('severity').value; detailOpen = false; render(); });
    $('mobile-app').innerHTML = '<option value="all">Все приложения</option>' + apps.map(app => `<option value="${app.id}">${escapeHtml(app.name)}</option>`).join('');
    $('mobile-app').addEventListener('change', () => selectApp($('mobile-app').value));
    $('rule-app').innerHTML = '<option value="all">Все приложения</option>' + apps.map(app => `<option value="${app.id}">${escapeHtml(app.name)}</option>`).join('');
    $('clear-app').addEventListener('click', () => selectApp('all'));
    ['app-list', 'event-detail'].forEach(id => $(id).addEventListener('click', event => { const button = event.target.closest('[data-app]'); if (button) selectApp(button.dataset.app); }));
    $('event-feed').addEventListener('click', event => {
      const read = event.target.closest('[data-read]'); if (read) { toggleRead(read.dataset.read); return; }
      if (event.target.closest('#reset-filters')) { activeApp = 'all'; status = 'all'; severity = 'all'; search = ''; $('event-search').value = ''; render(); return; }
      const card = event.target.closest('[data-event]'); if (card) openEvent(card.dataset.event);
    });
    $('event-feed').addEventListener('keydown', event => { const card = event.target.closest('[data-event]'); if (card && event.target === card && (event.key === 'Enter' || event.key === ' ')) { event.preventDefault(); openEvent(card.dataset.event); } });
    $('event-detail').addEventListener('click', event => {
      const read = event.target.closest('[data-read]'), snooze = event.target.closest('[data-snooze]'), edit = event.target.closest('[data-edit]');
      if (read) toggleRead(read.dataset.read); if (snooze) toggleSnooze(snooze.dataset.snooze); if (edit) openRule(edit.dataset.edit);
    });
    $('mark-visible').addEventListener('click', markVisible);
    $('close-detail').addEventListener('click', closeDetail); $('detail-backdrop').addEventListener('click', closeDetail);
    $('new-rule').addEventListener('click', () => openRule());
    ['close-rule-dialog', 'cancel-rule'].forEach(id => $(id).addEventListener('click', closeRule));
    $('rule-dialog').addEventListener('cancel', event => { event.preventDefault(); closeRule(); });
    $('rule-form').addEventListener('input', () => { $('rule-name').setCustomValidity(''); updateForm(); });
    $('rule-form').addEventListener('change', updateForm);
    $('rule-form').addEventListener('submit', async event => {
      event.preventDefault(); const rule = formRule();
      if (!rule.name) { $('rule-name').setCustomValidity('Введи название правила'); $('rule-name').reportValidity(); return; }
      await submitRule(rule);
    });
    $('rule-list').addEventListener('click', event => {
      const toggle = event.target.closest('[data-toggle]'), edit = event.target.closest('[data-edit]'), test = event.target.closest('[data-test]');
      if (toggle) toggleRule(toggle.dataset.toggle);
      if (edit) openRule(edit.dataset.edit); if (test) simulateRule(test.dataset.test);
    });
    $('pause-rules').addEventListener('click', pauseRules);

    document.addEventListener('keydown', event => {
      if ($('rule-dialog').open) return;
      if (event.key === 'Escape' && detailOpen) closeDetail();
      if (event.key === 'Tab' && detailOpen && matchMedia('(max-width: 1400px)').matches) {
        const focusable = [...$('inspector').querySelectorAll('button, a[href], [tabindex="0"]')].filter(item => !item.disabled && item.getClientRects().length);
        const first = focusable[0], last = focusable[focusable.length - 1];
        if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus(); }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus(); }
      }
    });
    matchMedia('(max-width: 1400px)').addEventListener('change', syncDetailOverlay);

    T.setup('alerts'); render();
    window.addEventListener('pagehide', () => T.save('alerts',{view,app:activeApp}));
    const removeRule = document.createElement('button'); removeRule.type = 'button'; removeRule.className = 'text-button'; removeRule.textContent = 'Удалить это правило';
    removeRule.addEventListener('click',async () => { if (editingRuleId && await mutate('TrafficAlertAction','delete_rule',[editingRuleId],true)) closeRule(); });
    $('rule-form').append(removeRule);
    new MutationObserver(() => { removeRule.hidden = !editingRuleId; }).observe($('rule-dialog'),{attributes:true,attributeFilter:['open']});
    T.poll(async () => {
      if (alertBusy || $('rule-dialog').open || T.held) return;
      const epoch = alertEpoch, [data, sys] = await Promise.all([T.call('TrafficAlerts'), T.call('TrafficSysState')]);
      T.apps(sys.conns || []);
      if (epoch === alertEpoch && !alertBusy) applyAlerts(data);
      T.icons().then(changed => { if (changed) renderSidebar(); });
    },2000);

  
})();
