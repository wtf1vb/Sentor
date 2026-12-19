/* Sentor DNS — данные и действия вкладки. Оформление (вкладки, диалоги, график,
   искры) остаётся в design/dns/Sentor-DNS.html; блоки ниже заменяют примеры
   макета обращениями к приложению и собираются скриптом build-dns-ui.py. */

/* @drop rail element-rail-links servers categories profiles historyRows samples distribute pruneRules settings showInfo */

/* @replace icon */
// имя значка и класс попадают в разметку: оставляем только буквы, цифры, - и _
const icon = (name,cls='') => `<svg aria-hidden="true" class="ico ${String(cls).replace(/[^\w-]/g,'')}"><use href="#${String(name).replace(/[^\w-]/g,'')}"/></svg>`;
/* @end */

/* @replace protocols */
const protocols={dns:'Обычный DNS',doh:'DNS-over-HTTPS',dot:'DNS-over-TLS'};
const protocolNotes={dns:'Обычные DNS-запросы передаются без шифрования.',doh:'DNS-запросы передаются по защищённому соединению HTTPS.',dot:'Для шифрования DNS-запросов используется TLS.'};
const protocolPlaceholders={dns:'192.0.2.1',doh:'https://dns.example/dns-query',dot:'dns.example'};
const call=(...args)=>TrafficLive.call(...args);
/* @end */

/* @data */
const RULES=5, ALWAYS=6, JOURNAL_LIMIT=2000;
const RANGES=['1h','24h','7d','30d'], LENGTHS=[60,96,168,30];
const CATEGORY_ICONS=['ban','eyeoff','protect','link','cards','layers'];
const MONTHS=['янв','фев','мар','апр','май','июн','июл','авг','сен','окт','ноя','дек'];
const RULE_TOASTS=['Домен добавлен в исключения','Домен добавлен в список блокировки','Домен разрешён на 10 минут'];

// Точка графика — [всего, заблокировано] за один столбец
function buildSeries(period=state.period){
  const chart=state.chart[RANGES[period]];
  if(!chart) return series[period];
  const requests=chart.points.map(point=>point[0]), rejected=chart.points.map(point=>point[1]);
  return [requests,rejected,requests.map((value,k)=>value?100*rejected[k]/value:0)];
}
async function loadChart(range=RANGES[state.period]){
  try{ state.chart[range]=await call('DnsChart',range); }
  catch(error){ if(!state.chart[range]) state.chart[range]={points:[],total:0,blocked:0}; throw error; }
}
// Новое состояние от приложения: подсказки протоков и таймер временных правил — тоже
async function apply(promise){
  const st=await promise;
  state.st=st;
  for(const p of st.protocols){ protocols[p.key]=p.label; protocolNotes[p.key]=p.note; protocolPlaceholders[p.key]=p.placeholder; }
  scheduleExpiry();
  return st;
}
// Что влияло на открытую вкладку: изменилось вне её — перерисовать
function signature(){
  const st=state.st;
  return JSON.stringify([st.active,st.profiles[st.active],st.logging,st.power,st.running,st.vpn]);
}
const hasRule = domain => cfg().rules.some(rule=>rule.domain===domain);
const clock = at => { const d=new Date(at); return pad(d.getHours())+':'+pad(d.getMinutes())+':'+pad(d.getSeconds()); };
const latencyOf = id => state.latency[id]||0;
/* @end */

/* @replace state */
const state={tab:0,period:1,lines:[true,true],query:'',result:0,st:null,rows:[],cursor:0,cursorPid:0,latency:{},chart:{}};
/* @end */

/* @replace cfg */
const cfg = ()=>state.st.profiles[state.st.active];
/* @end */

/* @replace current */
const current = ()=>state.st.providers.find(provider=>provider.id===cfg().server)||state.st.providers[0];
/* @end */

/* @replace tell */
function tell(message,error=false){
  clearTimeout(noticeTimer); toast.textContent=String(message); toast.hidden=false;
  toast.classList.toggle('error',!!error);
  noticeTimer=setTimeout(()=>toast.hidden=true,error?5200:2600);
}
/* @end */

/* @replace updateHeader */
function updateHeader(){
  const p=cfg();
  $('#profile').innerHTML=icon(p.ico)+`<span class="lead">Профиль</span><b>${escapeText(p.name)}</b>`+icon('down');
}
/* @end */

/* @replace updateConnection */
function updateConnection(){
  const st=state.st, p=cfg(), s=current(), link=st.link;
  const power=$('.power');
  power.setAttribute('aria-checked',st.power); power.title=st.power?'Приостановить защиту':'Включить защиту';
  $('.hero').classList.toggle('off',!st.power);
  $('#status').textContent=st.starting?'Защита запускается…':st.power?(st.running?(st.error?'Защита не действует':'Защита активна'):'Защита не запущена'):'Защита выключена';
  let note='';
  if(st.starting) note=`<p class="hero-note" role="status">${icon('clock')}<span>DNS-резолвер запускается. DNS адаптеров переключится после тестового запроса.</span></p>`;
  // тумблер включён, а резолвер не поднялся или умер: причина — от приложения, подробности в «Логах»
  else if(st.power&&!st.running) note=`<p class="hero-note warn" role="status">${icon('info')}<span>${escapeText(st.error||'DNS-резолвер не работает. Выключите и включите защиту ещё раз — подробности в «Логи».')}</span></p>`;
  // резолвер работает, но DNS адаптеров смотрит мимо него: система ходит за именами в обход защиты
  else if(st.power&&st.error) note=`<p class="hero-note warn" role="status">${icon('info')}<span>${escapeText(st.error)}. Выключите и включите защиту ещё раз.</span></p>`;
  else if(st.power&&st.running&&!st.ready) note=`<p class="hero-note" role="status">${icon('clock')}<span>Списки фильтров загружаются — до готовности запросы проходят без фильтрации.</span></p>`;
  else if(link&&link.mode==='degraded') note=`<p class="hero-note warn" role="status">${icon('info')}<span>${p.protocol==='dns'?'Выбранный DNS-сервер не отвечает':'Шифрованный DNS временно недоступен'} — запросы идут через резервный сервер ${escapeText(link.upstream)}.</span></p>`;
  $('#connection').innerHTML=`
    <button class="conn" data-action="tab" data-i="1" title="Выбрать провайдера"><small>DNS-провайдер</small><b>${s.id===0?icon('cloudflare','cf'):icon('server')}${escapeText(s.name)}</b></button>
    <button class="conn" data-action="server" data-i="${s.id}" title="Изменить протокол"><small>Протокол</small><b>${icon(p.protocol==='dns'?'globe':'lock')}${protocols[p.protocol]||p.protocol}</b></button>
    <button class="conn" data-action="compare" title="Найти лучший DNS"><small>Задержка</small><b>${icon('signal','bars')}${st.running&&link?link.ms+' мс':'—'}</b></button>
    ${st.vpn?`<span class="conn conn-note"><small>Маршрут</small><b>${icon('vpn')}DNS идёт через VPN</b></span>`:''}
    ${note}`;
}
/* @end */

/* @replace series */
let series=RANGES.map((_,i)=>{ const zeros=Array(LENGTHS[i]).fill(0); return [zeros,zeros.slice(),zeros.slice()]; });
/* @end */

/* @replace updateStats */
function updateStats(){
  series[state.period]=buildSeries(state.period);
  const chart=state.chart[RANGES[state.period]], total=chart?chart.total:0, blocked=chart?chart.blocked:0;
  const cards=[['pulse','Всего запросов',format(total)],['ban','Заблокировано',format(blocked)],['pie','Доля блокировок',(total?100*blocked/total:0).toFixed(2).replace('.',',')+'\u00a0%']];
  $('#stats').innerHTML=cards.map(([ic,title,value],i)=>`<div class="metric" style="--c:${colors[i]}"><div class="metric-title">${icon(ic)}${title}</div>
    <div class="metric-data"><span class="number">${value}</span>${miniChart(series[state.period][i],i)}</div></div>`).join('');
  document.querySelectorAll('#period button').forEach((b,i)=>b.setAttribute('aria-pressed',i===state.period));
  drawChart();
}
/* @end */

/* @replace timeLabel */
// Правый край графика — сейчас; ширина столбца зависит от периода
function timeLabel(ratio){
  const minutes=[1,15,60,1440][state.period];
  const date=new Date(Date.now()-Math.round((1-ratio)*minutes)*60000);
  const stamp=pad(date.getHours())+':'+pad(date.getMinutes());
  const day=date.getDate()+' '+MONTHS[date.getMonth()];
  return {stamp,day,short:state.period<=1?stamp:day};
}
/* @end */

/* @replace logo */
function logo(s){
  return `<span class="logo-tile" style="--c:${s.color}">${s.id===0?icon('cloudflare','cf'):s.id===3?icon('protect'):s.id===7?icon('add'):escapeText(s.logo)}</span>`;
}
/* @end */

/* @replace serverList */
function serverList(){
  page.innerHTML=heading('DNS-серверы','Выбери провайдера и протокол для профиля '+escapeText(cfg().name)+'.',
    `<button class="btn primary" data-action="compare">${icon('speed')}Найти лучший DNS</button>`)+`
  <div class="server-grid">${state.st.providers.map(s=>{
    const chosen=s.id===current().id, ms=latencyOf(s.id);
    return `<button class="panel server ${chosen?'picked':''}" data-action="server" data-i="${s.id}" aria-haspopup="dialog" aria-pressed="${chosen}">
      ${logo(s)}<span class="server-title"><strong>${escapeText(s.name)}</strong>${chosen?`<span class="tag">${icon('check')}Выбран</span>`:''}</span>
      <span class="sub">${escapeText(s.desc)}</span>
      <span class="tags">${s.protocols.map(t=>`<span class="chip ${chosen&&t===cfg().protocol?'selected':''}">${t.toUpperCase()}</span>`).join('')}</span>
      <span class="delay">${ms?icon('signal')+ms+' мс':icon('right')}</span></button>`;
  }).join('')}</div>`;
}
/* @end */

/* @replace chooseServer */
function chooseServer(i){
  const s=state.st.providers.find(provider=>provider.id===i); if(!s)return;
  const p=cfg(), first=s.protocols.includes(p.protocol)?p.protocol:s.protocols.find(t=>t!=='dns')||s.protocols[0];
  showDialog(s.name,`
    <p class="sub">${escapeText(s.desc)}</p>
    <form id="server-form">
      <label class="field">Протокол
        <select name="protocol" id="protocol">${s.protocols.map(t=>`<option value="${t}" ${t===first?'selected':''}>${protocols[t]}${t!=='dns'?' ('+t.toUpperCase()+')':''}</option>`).join('')}</select>
      </label>
      ${i===7?`<label class="field">Адрес сервера<input id="address" name="address" autocomplete="off" required maxlength="200" value="${escapeText(p.address)}" spellcheck="false"></label>`:''}
      <div class="note">${icon('info')}<span id="proto-note"></span></div>
      <p class="sub red form-error" id="form-error" role="alert"></p>
      <div class="modal-foot"><button type="button" class="btn" data-action="close">Отмена</button><button class="btn primary" type="submit">Применить</button></div>
    </form>`);
  const select=$('#protocol'), address=$('#address');
  function explain(){
    const code=select.value;
    $('#proto-note').textContent=protocolNotes[code]||'';
    if(address)address.placeholder=protocolPlaceholders[code]||'';
  }
  select.onchange=explain;explain();
  $('#server-form').onsubmit=async e=>{
    e.preventDefault();
    if(address&&!address.value.trim()){address.focus();return}
    // приложение проверяет новый сервер, прежде чем ответить: неработающий — до нескольких секунд
    const submit=e.target.querySelector('[type=submit]'), label=submit.innerHTML;
    if(submit.disabled)return;   // повторная отправка (Enter), пока идёт проверка
    submit.disabled=true; submit.innerHTML=icon('clock')+'Проверяем сервер…';
    $('#form-error').textContent='';
    try{
      await apply(call('DnsSetServer',i,select.value,address?address.value.trim():''));
      closeDialog();render();tell('Выбран '+s.name+' · '+select.value.toUpperCase());
    }catch(error){
      if($('#form-error'))$('#form-error').textContent=String(error?.message||error); submit.disabled=false; submit.innerHTML=label;
    }
  };
}
/* @end */

/* @replace compare */
// Настоящий замер: приложение шлёт по 100 запросов каждому провайдеру
async function compare(){
  showDialog('Сравнение DNS',`<p class="sub">По 100 запросов к каждому провайдеру по шифрованному протоколу: DoH, для Quad9 — DoT.</p><div class="progress loop"><span></span></div><p role="status" class="sub">Сравниваем провайдеров: ${state.st.providers.length-1}…</p>`,'wide');
  let result;
  try{ result=await call('DnsCompare'); }
  catch(error){
    if(modal.open) showDialog('Сравнение DNS',`<p class="sub red">${escapeText(String(error?.message||error))}</p><div class="modal-foot"><button class="btn" data-action="compare">Повторить</button><button class="btn primary" data-action="close">Закрыть</button></div>`,'wide');
    return;
  }
  if(!modal.open)return;
  const ranked=result.rows;
  for(const row of ranked) state.latency[row.id]=row.ok?Math.round(row.median):0;
  const best=ranked.find(row=>row.success>0);
  showDialog('Результаты проверки',`
    <p class="sub">По ${result.requests} запросов к каждому серверу. Сначала учитывается доля успешных ответов, затем медианная задержка.</p>
    <div class="rank-list">
      <div class="rank head-row"><span>Сервер</span><span>Задержка</span><span>Успешно</span><span>Ошибки</span></div>
      ${ranked.map((row,i)=>{ const s=state.st.providers.find(provider=>provider.id===row.id); return `<div class="rank ${row===best?'best':''}"><span><small>${i+1}</small>${logo(s)}<b>${escapeText(row.name)}</b></span><span>${row.ok?String(row.median).replace('.',',')+' мс':'—'}</span><span>${String(row.success).replace('.',',')} %</span><span>${row.failed}</span></div>`; }).join('')}
    </div>
    ${ranked.filter(row=>!row.ok).map(row=>`<p class="sub red">${escapeText(row.name)}: ${escapeText(row.error||'не ответил')}</p>`).join('')}
    <div class="modal-foot"><button class="btn" data-action="compare">Повторить</button>${best?`<button class="btn primary" data-action="best" data-i="${best.id}" data-protocol="${best.protocol}">${icon('check')}Применить лучший</button>`:''}</div>`,'wide');
  if(state.tab===1) serverList();
}
/* @end */

/* @replace filterList */
// Для списка, который ещё грузится, вместо числа доменов — «загружается…»
function listLabel(f){
  if(!f.on) return f.source;
  if(state.st.running&&!f.loaded) return f.source+' · загружается…';
  return f.size?`${f.source} · ${format(f.size)}`:f.source;
}
function filterList(){
  const count=filtersCount(), rules=cfg().filters[RULES];
  page.innerHTML=heading('Центр фильтрации',`Профиль ${escapeText(cfg().name)} · <span id="counter">Включено ${count} из ${cfg().filters.length}</span>`,
    `<button class="btn" data-action="rules">${icon('layers')}Мои правила<span class="badge" id="rules-count">${cfg().rules.length}</span></button>`)+`
    <div class="panel rows categories">${state.st.filters.map((f,i)=>`
      <div class="setting-row" data-enabled="${f.on}">
        <span class="category-icon">${icon(CATEGORY_ICONS[i])}</span>
        <div class="setting-label"><b>${escapeText(f.name)}</b><span class="sub">${escapeText(f.desc)}</span></div>
        ${i===RULES?`<button class="text-link list-label" data-action="rules">Настроить ${icon('right')}</button>`:`<span class="list-label ${f.on&&state.st.running&&!f.loaded?'loading':''}">${escapeText(listLabel(f))}</span>`}
        ${switcher('filter',f.name,f.on,`data-i="${i}"`)}
      </div>`).join('')}
      <div class="setting-row" data-enabled="true">
        <span class="category-icon">${icon('vpn')}</span>
        <div class="setting-label"><b>Блокировать всегда</b><span class="sub">Список из настроек VPN, действует при любом профиле</span></div>
        <span class="list-label">${state.st.always.size?format(state.st.always.size):'—'}</span>
      </div></div>`;
}
/* @end */

/* @replace scheduleExpiry */
// Истёкшие временные разрешения убирает само приложение: здесь перечитываем состояние к моменту истечения
let expiryBusy=false;
function scheduleExpiry(){
  clearTimeout(expiryTimer);
  const ends=(state.st?cfg().rules:[]).filter(r=>r.mode===2).map(r=>r.until);
  if(!ends.length)return;
  expiryTimer=setTimeout(async()=>{
    if(expiryBusy)return scheduleExpiry();
    expiryBusy=true;
    try{
      await apply(call('DnsPruneRules'));
      if(modal.open&&$('#rule-form')){
        const domain=$('#domain').value, mode=$('#rule-form').elements.mode.value;
        rules();$('#domain').value=domain;$('#rule-form').elements.mode.value=mode;
      }
      else if(state.tab===2) filterList();
      else if(state.tab===3&&$('#records')) updateRecords();
    }catch(error){ scheduleExpiry(); }
    finally{ expiryBusy=false; }
  },Math.max(1,Math.min(...ends)-Date.now()+50));
}
/* @end */

/* @replace setRule */
function setRule(domain,mode){
  return apply(call('DnsSetRule',domain,mode));
}
/* @end */

/* @replace rules */
function rules(){
  const p=cfg();
  showDialog('Мои правила',`
  <p class="sub">Для профиля ${escapeText(p.name)}. Правило действует на следующие запросы к домену.${p.filters[RULES]?'':' Сейчас списки выключены. Новое правило включит их.'}</p>
  <form id="rule-form" class="rule-form">
    <label class="field">Домен<input id="domain" name="domain" placeholder="ads.example.com" required maxlength="253" autocomplete="off" spellcheck="false"></label>
    <label class="field">Действие<select name="mode">${ruleActions.map((m,i)=>`<option value="${i}">${m}</option>`).join('')}</select></label>
    <button type="submit" class="btn primary" title="Добавить правило" aria-label="Добавить правило">${icon('add')}</button>
  </form>
  <p class="sub red form-error" id="form-error" role="alert"></p>
  <div class="rule-items">${p.rules.map((r,i)=>`<div><b>${escapeText(r.domain)}</b><span class="${r.mode===1?'red':'green'}">${ruleText(r)}</span><button class="mini" data-action="removeRule" data-i="${i}" aria-label="Удалить правило">${icon('trash')}</button></div>`).join('')||`<p class="empty">Пока нет своих правил</p>`}</div>`,'wide');
  const input=$('#domain');input.oninput=()=>input.setCustomValidity('');
  $('#rule-form').onsubmit=e=>{
    e.preventDefault();
    const domain=input.value.trim().toLowerCase().replace(/\.$/,'');
    // та же проверка, что и в приложении: ASCII-домен (кириллица — только в punycode)
    if(!domain.includes('.')||domain.split('.').some(v=>!/^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(v))){
      input.setCustomValidity('Укажи домен без адреса страницы, например ads.example.com');input.reportValidity();return;
    }
    const submit=e.target.querySelector('[type=submit]');
    if(submit.disabled)return;   // повторная отправка, пока идёт предыдущая
    submit.disabled=true; if($('#form-error'))$('#form-error').textContent='';
    setRule(domain,Number(e.target.elements.mode.value)).then(()=>{ closeDialog();render();rules(); })
      .catch(error=>{ if($('#form-error'))$('#form-error').textContent=String(error?.message||error); submit.disabled=false; });
  };
}
/* @end */

/* @replace journal */
function journal(){
  page.innerHTML=heading('Журнал запросов',`Последние ${format(JOURNAL_LIMIT)} запросов — только в памяти, на диск домены не записываются.`,
    `<div class="control">Запись журнала ${switcher('logging','Запись журнала',state.st.logging)}</div>`);
  if(!state.st.logging){
    page.insertAdjacentHTML('beforeend',`<div class="panel empty-screen">${icon('eyeoff')}<h3>Запись приостановлена</h3><p class="sub">История скрыта до включения журнала.</p><button class="btn primary" data-action="logging">Включить запись</button></div>`);return;
  }
  page.insertAdjacentHTML('beforeend',`
    <div class="journal-tools">
      <label class="search">${icon('search')}<input type="search" id="domain-search" aria-label="Поиск по домену" placeholder="Поиск по домену" value="${escapeText(state.query)}" autocomplete="off" spellcheck="false"></label>
      <div class="segment" role="group" aria-label="Результат запроса">${['Все','Разрешено','Заблокировано'].map((r,i)=>`<button data-action="result" data-i="${i}">${r}</button>`).join('')}</div>
    </div>
    <div class="panel rows records">
      <div class="record head-row"><span>Время</span><span>Домен</span><span class="type">Тип</span><span>Результат</span><span class="speed">Задержка</span><span></span></div>
      <div id="records"></div>
    </div>`);
  $('#domain-search').oninput=e=>{state.query=e.target.value;updateRecords()};
  updateRecords();
  loadJournal().catch(()=>{});
}
// Дочитываем то, что появилось после нашей последней строки; reset — резолвер перезапущен
async function loadJournal(){
  const before=state.rows.length;
  const pageData=await call('DnsJournal',state.cursor,state.cursorPid);
  if(pageData.reset||pageData.pid!==state.cursorPid) state.rows=pageData.rows;
  else { const known=new Set(state.rows.map(r=>r.id)); for(const row of pageData.rows) if(!known.has(row.id)) state.rows.push(row); }
  state.cursorPid=pageData.pid; state.cursor=pageData.next;
  if(state.rows.length>JOURNAL_LIMIT) state.rows=state.rows.slice(-JOURNAL_LIMIT);
  if($('#records')&&(state.rows.length!==before||pageData.reset)) updateRecords();
}
/* @end */

/* @replace updateRecords */
function updateRecords(){
  document.querySelectorAll('.journal-tools .segment button').forEach((b,i)=>b.setAttribute('aria-pressed',i===state.result));
  const query=state.query.trim().toLowerCase();
  const matches=state.rows.filter(row=>row.domain.includes(query)&&(!state.result||(row.blocked?2:1)===state.result)).reverse();
  $('#records').innerHTML=matches.map(r=>`
    <button class="record" data-action="record" data-i="${r.id}" aria-haspopup="dialog">
      <span class="time">${clock(r.at)}</span>
      <span class="domain">${escapeText(r.domain)}${hasRule(r.domain)?icon('filter'):''}</span>
      <span class="type">${escapeText(r.qtype)}</span>
      <span class="result ${r.blocked?'red':'green'}">${icon(r.blocked?'ban':'check')}${r.blocked?'Заблокировано':'Разрешено'}</span>
      <span class="speed">${r.ms} мс</span>${icon('right')}
    </button>`).join('')||`<div class="empty">${state.st.running?'Совпадений нет <button class="text-link" data-action="clear">Сбросить фильтры</button>':'DNS-защита выключена — журнал пуст до её включения'}</div>`;
}
/* @end */

/* @replace record */
function record(i){
  const r=state.rows.find(row=>row.id===i); if(!r)return;
  const blocked=r.blocked, custom=r.category===RULES, forced=r.category===ALWAYS;
  const category=state.st.filters[r.category]||{};
  const reason=custom?'Моё правило':forced?'Список «Блокировать всегда» из настроек VPN':category.name||'Фильтр';
  const source=r.via?`CNAME → ${escapeText(r.via)}`:custom?'Мои правила':forced?'Настройки VPN':category.source||'';
  const rule=cfg().rules.find(rule=>rule.domain===r.domain);
  showDialog(escapeText(r.domain),`
    <p class="sub">${clock(r.at)} · ${escapeText(r.qtype)} · ${r.ms} мс</p>
    <dl class="details">
      <div><dt>Результат</dt><dd class="${blocked?'red':'green'}">${blocked?'Заблокировано':'Разрешено'}</dd></div>
      <div><dt>Причина</dt><dd>${blocked?escapeText(reason):'Нет совпадений с фильтрами'}</dd></div>
      ${blocked&&source?`<div><dt>Источник</dt><dd>${source}</dd></div>`:''}
      ${rule?`<div><dt>Моё правило</dt><dd>${cfg().filters[RULES]?ruleText(rule):'Списки отключены'}</dd></div>`:''}
    </dl>
    <p class="sub">Для следующих запросов в профиле ${escapeText(cfg().name)}</p>
    <div class="choices">${ruleActions.map((a,k)=>`<button data-action="rule" data-i="${i}" data-mode="${k}">${icon(['check','ban','clock'][k],['green','red','purple'][k])}${a}${icon('right')}</button>`).join('')}</div>`);
}
/* @end */

/* @replace showProfiles */
function showProfiles(){
  showDialog('DNS-профили',`
    <p class="sub">Каждый профиль хранит свой сервер, протокол и фильтры.</p>
    <div class="profile-options">${state.st.profiles.map((p,i)=>`
      <button class="profile-option ${state.st.active===i?'picked':''}" data-action="profile" data-i="${i}" aria-pressed="${state.st.active===i}">
        <span class="category-icon">${icon(p.ico)}</span>
        <span class="setting-label"><b>${escapeText(p.name)}</b><span class="sub">${escapeText(p.desc)}</span></span>
        ${state.st.active===i?icon('check','purple'):''}
      </button>`).join('')}</div>
    <div class="modal-foot">
      <button class="btn" data-action="newProfile">${icon('add')}Новый профиль</button>
    </div>`,'wide');
}
/* @end */

/* @replace newProfile */
function newProfile(){
  showDialog('Новый профиль',`
    <form id="new-form">
      <label class="field">Название<input id="name" name="profileName" autofocus required maxlength="24" placeholder="Например, Работа" autocomplete="off"></label>
      <p class="note">${icon('layers')}<span>Начальные настройки скопируются из профиля ${escapeText(cfg().name)}. Их можно изменить во вкладках «Серверы» и «Фильтры».</span></p>
      <p class="sub red form-error" id="form-error" role="alert"></p>
      <div class="modal-foot"><button class="btn" type="button" data-action="profiles">Назад</button><button class="btn primary" type="submit">Создать</button></div>
    </form>`);
  const input=$('#name');
  input.oninput=()=>input.setCustomValidity('');
  $('#new-form').onsubmit=async e=>{
    e.preventDefault();
    const name=input.value.trim();
    if(!name||state.st.profiles.some(p=>p.name.toLowerCase()===name.toLowerCase())){
      input.setCustomValidity('Укажи уникальное название'); input.reportValidity();return;
    }
    const submit=e.target.querySelector('[type=submit]');
    if(submit.disabled)return;   // повторная отправка, пока идёт предыдущая
    submit.disabled=true;
    try{ selectProfile((await apply(call('DnsCreateProfile',name))).active); }   // apply здесь ожидается: профили приходят из его ответа
    catch(error){ if($('#form-error'))$('#form-error').textContent=String(error?.message||error); submit.disabled=false; }
  };
}
/* @end */

/* @replace selectProfile */
function selectProfile(i){
  return apply(call('DnsSelectProfile',i)).then(()=>{ closeDialog(); render(); tell('Выбран профиль '+cfg().name); });
}
/* @end */

/* @replace actions */
// Действия идут по одному: второе нажатие ждёт окончания первого, ошибка — в уведомлении
function guard(map){
  let chain=Promise.resolve();
  const guarded={};
  for(const [name,action] of Object.entries(map)){
    guarded[name]=(i,button)=>{
      const run=()=>Promise.resolve().then(()=>action(i,button));
      const next=chain.then(run,run);
      chain=next.catch(()=>{});
      return next.catch(error=>{ console.error('[dns]',name,error); tell(error?.message||error,true); });
    };
  }
  return guarded;
}
const actions=guard({
  close:closeDialog,
  profiles:()=>showProfiles(), newProfile, profile:selectProfile,
  tab:i=>render(i),
  power:()=>apply(call('DnsSetPower',!state.st.power)).then(()=>{ if(state.tab===0)updateConnection(); else render(); }),
  line:i=>{
    if(state.lines[i]&&!state.lines[1-i])state.lines[1-i]=true;
    state.lines[i]=!state.lines[i];drawChart();
  },
  range:async i=>{ state.period=i; await loadChart(); if($('#stats'))updateStats(); },
  server:chooseServer, compare,
  best:async(i,button)=>{
    const protocol=button.dataset.protocol, label=button.innerHTML;
    button.disabled=true; button.innerHTML=icon('clock')+'Проверяем сервер…';
    try{ await apply(call('DnsSetServer',i,protocol,'')); }
    finally{ button.disabled=false; button.innerHTML=label; }
    closeDialog(); render(); tell('Выбран '+current().name+' · '+protocol.toUpperCase());
  },
  filter:async(i,button)=>{
    // переключатель отвечает сразу, после ответа приложения строка перерисовывается
    const on=!(cfg().filters[i]); button.setAttribute('aria-checked',on);
    await apply(call('DnsSetFilter',i,on));
    if(state.tab===2) filterList();
  },
  rules:()=>rules(),
  removeRule:async i=>{ const rule=cfg().rules[i]; if(!rule)return; await apply(call('DnsRemoveRule',rule.domain)); rules(); },
  logging:async()=>{
    const on=!state.st.logging;
    await apply(call('DnsSetLogging',on));
    // выключенный журнал резолвер стирает: локальная копия тоже не должна оставаться
    if(!on){ state.rows=[]; state.cursor=0; state.cursorPid=0; }
    if(state.tab===3)journal();
  },
  result:i=>{ state.result=i; if($('#records'))updateRecords(); },
  clear:()=>{ state.query='';state.result=0;$('#domain-search').value='';updateRecords(); },
  record,
  rule:async(i,button)=>{
    const r=state.rows.find(row=>row.id===i); if(!r)return;
    const mode=Number(button.dataset.mode); await setRule(r.domain,mode);
    closeDialog(); if($('#records'))updateRecords();
    tell(RULE_TOASTS[mode]);
  }
});
/* @end */

/* @init */
TrafficLive.setup('dns');
// сюда пишет общая строка состояния опроса (незаметна, пока пуста)
{
  const live=document.createElement('div'); live.id='live-status'; live.setAttribute('role','status');
  document.querySelector('header').after(live);
}
// Опрос: состояние приложения всегда; открытой вкладке — её данные
async function tick(){
  const tab=state.tab, before=signature();
  await apply(call('DnsState'));
  if(tab===0){
    await loadChart().catch(()=>{});
    if(state.tab===0&&$('#stats')){ updateConnection(); updateStats(); }
  } else if(tab===3&&state.st.logging&&!modal.open){
    await loadJournal().catch(()=>{});
  }
  // изменилось вне вкладки: тумблер на странице VPN, правило, профиль
  if(signature()!==before&&!modal.open) [overview,serverList,filterList,journal][state.tab]();
}
(async()=>{
  try{ await apply(call('DnsState')); }
  catch(error){
    page.innerHTML=heading('DNS','')+`<div class="panel empty-screen">${icon('info')}<h3>Нет связи с приложением</h3><p class="sub">${escapeText(String(error?.message||error))}</p></div>`;
    return;
  }
  render();
  TrafficLive.poll(tick,2000);
})();
/* @end */
