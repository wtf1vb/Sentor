/* @data */
    const T = TrafficLive, saved = T.load('alerts') || {};
    let apps = T.apps([]), rules = [], events = [], alertBusy = false, alertEpoch = 0;
    let demoNow = Date.now();
    const dayMs = 86400000;
    const clock = value => new Date(value).toLocaleTimeString('ru-RU', {hour: '2-digit', minute: '2-digit'});
    const dateLabel = value => new Date(value).toLocaleDateString('ru-RU', {day: 'numeric', month: 'long'});
    const appById = id => apps.find(app => app.id === id) || T.app('Приложение не определено');
    const severityInfo = {high:{title:'Важное',color:'var(--red)',icon:'warning'},warn:{title:'Внимание',color:'var(--orange)',icon:'warning'},info:{title:'Сведения',color:'var(--accent)',icon:'info'}};
    const typeInfo = {speed:{title:'Скорость',icon:'activity'},volume:{title:'Объём данных',icon:'volume'},new:{title:'Новое приложение',icon:'plus'},route:{title:'Маршрут',icon:'route'}};
    const sourceNames = {all:'Вся система',vpn:'Через VPN',direct:'Напрямую',unknown:'Не определён'};
    const ruleById = id => rules.find(rule => rule.id === id);
    let view = ['events', 'rules'].includes(saved.view) ? saved.view : 'events', activeApp = typeof saved.app === 'string' ? saved.app : 'all', status = 'all', period = 'today', severity = 'all', search = '';
    let selectedEventId = null, detailOpen = false, rulesPaused = false, editingRuleId = null, toastTimer = null, dialogReturnFocus = null, detailReturnFocus = null;
    // Время из бэкенда может прийти в секундах или миллисекундах: приводим к мс явно.
    const toMs = value => { const time = Number(value); if (!Number.isFinite(time) || time <= 0) return 0; return time < 1e12 ? time * 1000 : time; };
    const isSnoozed = event => event.snoozedUntil !== null && event.snoozedUntil > Date.now();
    const inPeriod = event => event.time >= (period === 'today' ? new Date().setHours(0,0,0,0) : Date.now()-7*dayMs) && event.time <= Date.now();
    const fallbackRule = () => ({ id: '', name: 'Неизвестное правило', type: 'new', app: 'all', source: 'unknown', threshold: 1, duration: 1, window: 'day', severity: 'info', cooldown: 300, enabled: true });
    function mapRule(rule) { const value = rule || fallbackRule(); return {...value, app: value.app === 'all' ? 'all' : T.app(value.app).id}; }
    function applyAlerts(data) {
      rules = (data.rules || []).map(mapRule);
      events = (data.events || []).map(event => ({...event, time: toMs(event.time), app:T.app(event.app,{host:event.host,path:event.path,pid:event.pid}).id, rule:mapRule(event.rule), snoozedUntil:event.snoozed_until == null ? null : toMs(event.snoozed_until)}));
      apps = T.apps([]); rulesPaused = Boolean(data.paused); demoNow = Date.now();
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
/* @end */
/* @replace badge */
    function badge(level) { const info = severityInfo[level] || severityInfo.info; return `<span class="badge" style="--severity-color:${info.color}">${icon(info.icon)}${escapeHtml(info.title)}</span>`; }
/* @end */
/* @replace eventDescription */
    function eventDescription(event) {
      if (event.rule.type === 'speed') return `${number(event.actual)} Мбит/с в течение ${event.duration} с · порог ${number(event.rule.threshold)} Мбит/с`;
      if (event.rule.type === 'volume') return `${number(event.actual, 2)} ГБ за ${event.rule.window === 'hour' ? 'час' : 'день'} · порог ${number(event.rule.threshold, 2)} ГБ`;
      if (event.rule.type === 'new') return `Первое соединение: ${event.host || "назначение не записано"}`;
      return `Маршрут «${sourceNames[event.source] || event.source || 'Не определён'}» совпал с условием твоего правила.`;
    }
/* @end */
/* @replace searchMatches */
    function searchMatches(event) {
      // Ищем по сырым значениям: экранирование нужно только при выводе.
      const app = appById(event.app);
      return [eventTitle(event), eventDescription(event), app.name, app.host, event.rule.name].map(value => String(value ?? '')).join(' ').toLocaleLowerCase('ru-RU').includes(search);
    }
/* @end */
/* @replace filteredRules */
    function filteredRules() {
      return rules.filter(rule => (activeApp === 'all' || rule.app === 'all' || rule.app === activeApp) && (severity === 'all' || rule.severity === severity) && (rule.name + ' ' + conditionText(rule) + ' ' + (rule.app === 'all' ? 'Все приложения' : appById(rule.app).name)).toLocaleLowerCase('ru-RU').includes(search));
    }
/* @end */
/* @replace renderFeed */
    function renderFeed() {
      const visible = filteredEvents();
      let lastDay = '';
      T.sync($('event-feed'), visible.map(event => {
        const day = dateLabel(event.time), heading = day !== lastDay ? `<div class="date-heading">${day === dateLabel(demoNow) ? 'Сегодня · ' : ''}${day}</div>` : ''; lastDay = day;
        const app = appById(event.app), snoozed = isSnoozed(event), count = Number(event.count) || (Array.isArray(event.occurrences) ? event.occurrences.length : 1);
        return `${heading}<article class="event-card ${selectedEventId === event.id ? 'selected' : ''} ${!event.read && !snoozed ? 'is-new' : ''}" data-event="${escapeHtml(event.id)}" tabindex="0" aria-label="${escapeHtml(eventTitle(event))}. ${escapeHtml(eventDescription(event))}. ${snoozed ? 'Отложено' : event.read ? 'Прочитано' : 'Новое'}. Открыть подробности"><div class="event-top">${badge(event.rule.severity)}<span class="event-type">${escapeHtml(typeInfo[event.rule.type]?.title || 'Событие')}</span><time class="event-time">${clock(event.time)}</time>${!event.read && !snoozed ? '<i class="new-dot" aria-label="Новое"></i>' : ''}</div><h3 class="event-title">${escapeHtml(eventTitle(event))}</h3><p class="event-description">${escapeHtml(eventDescription(event))}</p><div class="event-footer"><span class="event-app" style="--app-color:${app.color}"><i class="app-dot"></i>${escapeHtml(app.name)}</span><span class="event-route">${escapeHtml(sourceNames[event.source] || 'Не определён')}</span>${snoozed ? `<span>До ${clock(event.snoozedUntil)}</span>` : ''}<span class="repeat-count">${count > 1 ? `${count} срабатывания` : '1 срабатывание'}</span><button class="card-read" data-read="${escapeHtml(event.id)}">${event.read ? 'Прочитано' : 'Прочитать'}</button></div></article>`;
      }).join('') || `<div class="empty">${icon('check')}<strong>${status === 'unread' ? 'Новых событий нет' : status === 'snoozed' ? 'Отложенных событий нет' : 'Ничего не найдено'}</strong>${status === 'unread' ? 'Все события просмотрены или отложены.' : 'Попробуй другой фильтр или период.'}<br><button class="text-button" id="reset-filters">Показать все события</button></div>`);
    }
/* @end */
/* @replace speedChart */
    function speedChart(event) {
      const values = Array.isArray(event.occurrences) ? event.occurrences.slice(-20) : [];
      if (values.length < 2) return '<p class="highlight-note">Показано измерение, вызвавшее событие.</p>';
      const max = Math.max(Number(event.rule.threshold) || 0, ...values.map(v => Number(v.actual) || 0)) * 1.2 || 1;
      const yy = value => 58-value/max*50;
      const path = values.map((v,i) => `${i ? 'L':'M'}${i/(values.length-1)*220},${yy(Number(v.actual) || 0)}`).join(' ');
      return `<svg class="mini-chart" viewBox="0 0 220 73" aria-label="Записанные срабатывания"><line x1="0" x2="220" y1="${yy(event.rule.threshold)}" y2="${yy(event.rule.threshold)}" stroke="var(--subtle)" stroke-dasharray="3 4"/><path d="${path}" stroke="var(--orange)" stroke-width="2" fill="none"/><text x="0" y="72">${clock(values[0].time)}</text><text x="220" y="72" text-anchor="end">${clock(values[values.length-1].time)}</text></svg>`;
    }
/* @end */
/* @replace renderDetail */
    function renderDetail() {
      const event = events.find(item => item.id === selectedEventId);
      if (!event || !baseEvents().some(item => item.id === event.id)) {
        T.sync($('event-detail'), `<div class="empty">${icon('bell')}<strong>Выбери событие</strong>Здесь будут причина, параметры и связанное правило.</div>`);
        return;
      }
      const app = appById(event.app), level = severityInfo[event.rule.severity] || severityInfo.info, currentRule = ruleById(event.rule.id);
      const occurrences = Array.isArray(event.occurrences) ? event.occurrences : [], count = Number(event.count) || occurrences.length || 1;
      const progress = event.rule.threshold > 0 ? Math.min(100, Math.max(0, event.actual / event.rule.threshold * 100)) : 0;
      let highlight;
      if (event.rule.type === 'speed') highlight = `<div class="highlight-top"><span class="highlight-value">${number(event.actual)} <small>Мбит/с</small></span><span class="badge" style="--severity-color:${level.color}">×${number(event.rule.threshold > 0 ? event.actual / event.rule.threshold : 0, 2)} порога</span></div><div class="highlight-note">Порог ${number(event.rule.threshold)} Мбит/с · длительность ${event.duration} с</div>${speedChart(event)}`;
      else if (event.rule.type === 'volume') highlight = `<span class="highlight-value">${number(event.actual, 2)} <small>ГБ</small></span><div class="highlight-note">${number(progress, 0)}% порога · за ${event.rule.window === 'hour' ? 'час' : 'день'}</div><span class="progress"><i style="width:${progress}%"></i></span><div class="highlight-note">Превышение: ${number(event.actual - event.rule.threshold, 2)} ГБ</div>`;
      else if (event.rule.type === 'new') highlight = `<div class="event-app" style="--app-color:${app.color}"><span class="app-icon">${app.letter}</span><strong>${escapeHtml(app.name)}</strong></div><div class="highlight-note">Первое соединение · ${clock(event.time)}</div>`;
      else highlight = `<div class="highlight-top"><span class="highlight-value" style="font-size:18px">${escapeHtml(sourceNames[event.source] || 'Не определён')}</span>${icon('route')}</div><div class="highlight-note">Сработало правило выбранного маршрута</div>`;
      T.sync($('event-detail'), `${badge(event.rule.severity)}<h3>${escapeHtml(eventTitle(event))}</h3><p class="detail-intro">${escapeHtml(eventDescription(event))}</p><div class="fact-highlight" style="--severity-color:${level.color}">${highlight}</div><dl class="facts"><dt>Когда</dt><dd>${dateLabel(event.time)} · ${clock(event.time)}</dd><dt>Процесс / PID</dt><dd>${escapeHtml(app.name)} · ${event.pid || "—"}</dd><dt>Назначение</dt><dd>${escapeHtml(event.host || "Не определено")}</dd><dt>Маршрут</dt><dd>${escapeHtml(sourceNames[event.source] || 'Не определён')}</dd><dt>Состояние</dt><dd>${isSnoozed(event) ? `Отложено до ${clock(event.snoozedUntil)}` : event.read ? 'Прочитано' : 'Новое'}</dd></dl><div class="detail-label">Почему появилось</div><div class="rule-reference"><strong>${escapeHtml(event.rule.name)}</strong><p>${escapeHtml(conditionText(event.rule))}. ${currentRule && !currentRule.enabled ? 'Правило сейчас выключено; событие сохранено.' : 'Параметры на момент срабатывания.'}</p><button class="text-button" data-edit="${escapeHtml(event.rule.id)}">Настроить правило →</button></div>${count > 1 ? `<div class="detail-label">Объединено: ${count} срабатывания</div><ul class="repeat-history">${occurrences.slice(-4).map(item => `<li><time>${clock(item.time)}</time><span>${event.rule.type === 'speed' ? `${number(item.actual)} Мбит/с` : event.rule.type === 'volume' ? `${number(item.actual, 2)} ГБ` : escapeHtml(typeInfo[event.rule.type]?.title || 'Событие')}</span></li>`).join('')}</ul>` : ''}<div class="detail-actions"><button class="button" data-read="${escapeHtml(event.id)}">${icon('check')}${event.read ? 'В непрочитанные' : 'Прочитано'}</button><button class="button" data-snooze="${escapeHtml(event.id)}">${icon('clock')}${isSnoozed(event) ? 'Вернуть в ленту' : 'Отложить на 1 ч'}</button></div><button class="text-button detail-app-filter" data-app="${escapeHtml(event.app)}">Только ${escapeHtml(app.name)} →</button>`);
    }
/* @end */
/* @replace renderRules */
    function renderRules() {
      T.sync($('rule-list'), filteredRules().map(rule => `<article class="rule-card ${rule.enabled ? '' : 'disabled'}"><span class="rule-symbol">${icon(typeInfo[rule.type]?.icon || 'bell')}</span><div><h3 class="rule-title">${escapeHtml(rule.name)}</h3><p class="rule-condition">${escapeHtml(conditionText(rule))}</p><div class="rule-meta">${badge(rule.severity)}<span>${rule.app === 'all' ? 'Все приложения' : escapeHtml(appById(rule.app).name)}</span><span>· ${escapeHtml(sourceNames[rule.source] || 'Не определён')}</span><span>· повторы ${number((Number(rule.cooldown) || 0) / 60, 0)} мин</span></div></div><div class="rule-controls"><button class="switch" role="switch" aria-checked="${rule.enabled}" aria-label="${escapeHtml(rule.name)}" data-toggle="${escapeHtml(rule.id)}"><i></i></button><div class="rule-buttons"><button class="text-button" data-edit="${escapeHtml(rule.id)}">Изменить</button><button class="text-button" data-test="${escapeHtml(rule.id)}" ${!rule.enabled || rulesPaused ? 'disabled' : ''}>Проверить</button></div></div></article>`).join('') || `<div class="empty"><strong>Правила не найдены</strong>Измени поиск или добавь своё правило.</div>`);
    }
/* @end */
/* @replace formRule */
    function formRule() {
      const type = $('rule-type').value;
      return { id: editingRuleId, name: $('rule-name').value.trim(), type, app: $('rule-app').value, source: $('rule-source').value, threshold: Number($(type === 'volume' ? 'rule-volume' : 'rule-speed').value), duration: Number($('rule-duration').value), window: $('rule-window').value, severity: $('rule-severity').value, cooldown: Number($('rule-cooldown').value), enabled: editingRuleId ? (ruleById(editingRuleId)?.enabled ?? true) : true };
    }
/* @end */
/* @replace updateForm */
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
      $('rule-preview').textContent = `${rule.app === 'all' ? 'Любое приложение' : appById(rule.app).name}: ${conditionText(rule)}. ${sourceNames[rule.source] || 'Маршрут не определён'}. Важность: ${(severityInfo[rule.severity] || severityInfo.info).title.toLowerCase()}. Повторы объединяются за ${(Number(rule.cooldown) || 0) / 60} мин.`;
    }
/* @end */
/* @replace openRule */
    function openRule(id = null) {
      const existing = id ? ruleById(id) : null;
      if (id && !existing) { toast('Правило не найдено'); return; }
      dialogReturnFocus = document.activeElement; editingRuleId = existing ? id : null;
      const rule = existing || { name: '', type: 'speed', app: activeApp, source: 'all', threshold: 20, duration: 30, window: 'hour', severity: 'warn', cooldown: 300 };
      $('dialog-title').textContent = existing ? 'Настроить правило' : 'Новое правило';
      $('rule-name').value = rule.name; $('rule-type').value = rule.type; $('rule-app').value = rule.app; $('rule-source').value = rule.source;
      $('rule-speed').value = rule.type === 'speed' ? rule.threshold : 20; $('rule-duration').value = rule.duration;
      $('rule-volume').value = rule.type === 'volume' ? rule.threshold : 2; $('rule-window').value = rule.window;
      $('rule-severity').value = rule.severity; $('rule-cooldown').value = rule.cooldown;
      $('rule-name').setCustomValidity(''); updateForm(); $('rule-dialog').showModal(); $('rule-name').focus();
    }
/* @end */
/* @replace openEvent */
    function openEvent(id) {
      const event = events.find(item => item.id === id); if (!event) return;
      selectedEventId = id; detailOpen = true; render();
      detailReturnFocus = [...$('event-feed').querySelectorAll('[data-event]')].find(node => node.dataset.event === String(id));
      if (matchMedia('(max-width: 1400px)').matches) $('close-detail').focus({preventScroll:true});
      if (!event.read) mutate('TrafficAlertAction','read',[id],true);
    }
/* @end */
/* @replace toggleRead */
    function toggleRead(id) { const event = events.find(item => item.id === id); if (event) mutate('TrafficAlertAction','read',[id],!event.read); }
/* @end */
/* @replace toggleSnooze */
    function toggleSnooze(id) { const event = events.find(item => item.id === id); if (event) mutate('TrafficAlertAction','snooze',[id],!isSnoozed(event)); }
/* @end */
/* @replace simulateRule */
    async function simulateRule(id) {
      try { toast(await T.call('TrafficCheckRule',id)); } catch(error) { toast(String(error)); }
    }
/* @end */
/* @init */
    T.setup('alerts'); render();
    window.addEventListener('pagehide', () => T.save('alerts',{view,app:activeApp}));
    const removeRule = document.createElement('button'); removeRule.type = 'button'; removeRule.className = 'text-button'; removeRule.textContent = 'Удалить это правило';
    removeRule.addEventListener('click',async () => { if (editingRuleId && await mutate('TrafficAlertAction','delete_rule',[editingRuleId],true)) closeRule(); });
    $('rule-form').append(removeRule);
    new MutationObserver(() => { removeRule.hidden = !editingRuleId; }).observe($('rule-dialog'),{attributes:true,attributeFilter:['open']});
    // Стрелки вкладок учитывают направление: влево возвращает к событиям, вправо ведёт к правилам.
    document.addEventListener('keydown', event => {
      if (!event.target.closest('[role="tablist"]') || (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight')) return;
      event.preventDefault(); event.stopPropagation();
      const next = event.key === 'ArrowRight' ? 'rules' : 'events';
      setView(next); $(next === 'events' ? 'events-tab' : 'rules-tab').focus();
    }, true);
    window.addEventListener('error', event => T.status('Ошибка интерфейса: ' + (event.message || 'неизвестно'), true));
    window.addEventListener('unhandledrejection', event => T.status('Ошибка интерфейса: ' + String(event.reason), true));
    T.poll(async () => {
      if (alertBusy || $('rule-dialog').open || T.held) return;
      const epoch = alertEpoch, [data, sys] = await Promise.all([T.call('TrafficAlerts'), T.call('TrafficSysState')]);
      T.apps(sys.conns || []);
      if (epoch === alertEpoch && !alertBusy) applyAlerts(data);
      T.icons().then(changed => { if (changed) renderSidebar(); }).catch(() => {});
    },2000);
/* @end */
