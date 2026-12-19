/* @data */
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
/* @end */
/* @replace openEvent */
    function openEvent(id) {
      const event = events.find(item => item.id === id); if (!event) return;
      selectedEventId = id; detailOpen = true; render();
      detailReturnFocus = $('event-feed').querySelector(`[data-event="${id}"]`);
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
/* @replace speedChart */
    function speedChart(event) {
      const values = event.occurrences.slice(-20);
      if (values.length < 2) return '<p class="highlight-note">Показано измерение, вызвавшее событие.</p>';
      const max = Math.max(event.rule.threshold,...values.map(v => v.actual))*1.2;
      const yy = value => 58-value/max*50;
      const path = values.map((v,i) => `${i ? 'L':'M'}${i/(values.length-1)*220},${yy(v.actual)}`).join(' ');
      return `<svg class="mini-chart" viewBox="0 0 220 73" aria-label="Записанные срабатывания"><line x1="0" x2="220" y1="${yy(event.rule.threshold)}" y2="${yy(event.rule.threshold)}" stroke="var(--subtle)" stroke-dasharray="3 4"/><path d="${path}" stroke="var(--orange)" stroke-width="2" fill="none"/><text x="0" y="72">${clock(values[0].time)}</text><text x="220" y="72" text-anchor="end">${clock(values[values.length-1].time)}</text></svg>`;
    }
/* @end */
/* @init */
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
/* @end */
