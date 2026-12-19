(() => {


'use strict';

const $ = selector => document.querySelector(selector);

// имя значка и класс попадают в разметку: оставляем только буквы, цифры, - и _
const icon = (name,cls='') => `<svg aria-hidden="true" class="ico ${String(cls).replace(/[^\w-]/g,'')}"><use href="#${String(name).replace(/[^\w-]/g,'')}"/></svg>`;

const escapeText = s => String(s).replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

const format = n => n.toString().replace(/\B(?=(\d{3})+(?!\d))/g,'\u00a0');

const pad = n=>String(n).padStart(2,'0');

const tabs=[['grid','Обзор'],['server','Серверы'],['filter','Фильтры'],['history','Журнал']];

const protocols={dns:'Обычный DNS',doh:'DNS-over-HTTPS',dot:'DNS-over-TLS'};
const protocolNotes={dns:'Обычные DNS-запросы передаются без шифрования.',doh:'DNS-запросы передаются по защищённому соединению HTTPS.',dot:'Для шифрования DNS-запросов используется TLS.'};
const protocolPlaceholders={dns:'192.0.2.1',doh:'https://dns.example/dns-query',dot:'dns.example'};
const call=(...args)=>TrafficLive.call(...args);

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

const state={tab:0,period:1,lines:[true,true],query:'',result:0,st:null,rows:[],cursor:0,cursorPid:0,latency:{},chart:{}};

const cfg = ()=>state.st.profiles[state.st.active];

const current = ()=>state.st.providers.find(provider=>provider.id===cfg().server)||state.st.providers[0];

const page=$('#page'), modal=$('#modal'), toast=$('#toast');

let noticeTimer, compareTimer;

function tell(message,error=false){
  clearTimeout(noticeTimer); toast.textContent=String(message); toast.hidden=false;
  toast.classList.toggle('error',!!error);
  noticeTimer=setTimeout(()=>toast.hidden=true,error?5200:2600);
}

function showDialog(title,content,kind=''){
  clearTimeout(compareTimer); toast.hidden=true;
  modal.className=kind;
  modal.innerHTML=`<div class="modal-head"><h2 id="modal-title">${title}</h2><button class="mini" data-action="close" aria-label="Закрыть">${icon('close')}</button></div>${content}`;
  if(!modal.open) modal.showModal();
  modal.scrollTop=0;
  (modal.querySelector('[autofocus]')||modal.querySelector('[data-action="close"]')).focus({preventScroll:true});
}

function closeDialog(){ clearTimeout(compareTimer); if(modal.open) modal.close() }

modal.addEventListener('close',()=>{if(!modal.open)clearTimeout(compareTimer)});

modal.addEventListener('click',e=>{
  if(e.target!==modal)return;
  const r=modal.getBoundingClientRect();
  if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)closeDialog();
});

function updateHeader(){
  const p=cfg();
  $('#profile').innerHTML=icon(p.ico)+`<span class="lead">Профиль</span><b>${escapeText(p.name)}</b>`+icon('down');
}

$('#tabs').innerHTML=tabs.map(([ic,title],i)=>`<button class="tab" role="tab" aria-controls="page" id="section-${i}" data-action="tab" data-i="${i}">${icon(ic)}${title}</button>`).join('');

$('#tabs').addEventListener('keydown',e=>{
  const next={ArrowLeft:(state.tab+3)%4,ArrowRight:(state.tab+1)%4,Home:0,End:3}[e.key];
  if(next===undefined)return;
  e.preventDefault(); render(next); $('#section-'+next).focus();
});

const chartObserver=new ResizeObserver(()=>{if($('#plot'))drawChart()});

function render(index=state.tab){
  chartObserver.disconnect(); state.tab=index; updateHeader();
  document.querySelectorAll('.tab').forEach((el,i)=>{
    el.setAttribute('aria-selected',i===index); el.tabIndex=i===index?0:-1;
  });
  page.setAttribute('aria-labelledby','section-'+index);
  [overview,serverList,filterList,journal][index]();
}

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

const colors=['var(--violet)','var(--pink)','var(--green)'];

const periods=['1 ч','24 ч','7 дн.','30 дн.'];

let series=RANGES.map((_,i)=>{ const zeros=Array(LENGTHS[i]).fill(0); return [zeros,zeros.slice(),zeros.slice()]; });

function smooth(points){
  let d='M'+points[0].join(' ');
  for(let i=1;i<points.length;i++){
    const [a,b]=points[i-1], [x,y]=points[i], mid=(x-a)*.42;
    d+=`C${a+mid} ${b} ${x-mid} ${y} ${x} ${y}`;
  }
  return d;
}

function miniChart(data,i){
  let tail=data.slice(-21), min=Math.min(...tail), max=Math.max(...tail);
  const pts=tail.map((n,k)=>[k*6,29-(n-min)*26/(max-min||1)]);
  const d=smooth(pts);
  return `<svg class="spark" aria-hidden="true" viewBox="0 0 120 36" preserveAspectRatio="none">
  <defs><linearGradient id="spark${i}" x2="0" y2="1"><stop stop-color="currentColor" stop-opacity=".30"/><stop offset="1" stop-color="currentColor" stop-opacity="0"/></linearGradient></defs>
  <path d="${d}V36H0Z" fill="url(#spark${i})"/>
  <path d="${d}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" vector-effect="non-scaling-stroke"/></svg>`;
}

function overview(){
  page.replaceChildren($('#overview').content.cloneNode(true)); updateConnection();
  $('#period').innerHTML=periods.map((t,i)=>`<button data-action="range" data-i="${i}">${t}</button>`).join('');
  $('#legend').innerHTML=['Всего запросов','Заблокировано'].map((label,i)=>`<button data-action="line" data-i="${i}" style="--c:${colors[i]}">${label}</button>`).join('');
  const plot=$('#plot');
  plot.addEventListener('pointermove',moveCursor);
  plot.addEventListener('pointerdown',moveCursor);
  plot.addEventListener('pointerleave',hideCursor);
  plot.addEventListener('blur',hideCursor);
  plot.addEventListener('keydown',moveKey);
  chartObserver.observe(plot);
  updateStats();
}

function updateStats(){
  series[state.period]=buildSeries(state.period);
  const chart=state.chart[RANGES[state.period]], total=chart?chart.total:0, blocked=chart?chart.blocked:0;
  const cards=[['pulse','Всего запросов',format(total)],['ban','Заблокировано',format(blocked)],['pie','Доля блокировок',(total?100*blocked/total:0).toFixed(2).replace('.',',')+'\u00a0%']];
  $('#stats').innerHTML=cards.map(([ic,title,value],i)=>`<div class="metric" style="--c:${colors[i]}"><div class="metric-title">${icon(ic)}${title}</div>
    <div class="metric-data"><span class="number">${value}</span>${miniChart(series[state.period][i],i)}</div></div>`).join('');
  document.querySelectorAll('#period button').forEach((b,i)=>b.setAttribute('aria-pressed',i===state.period));
  drawChart();
}

let chartPoints=[], selectedPoint=-1;

// Правый край графика — сейчас; ширина столбца зависит от периода
function timeLabel(ratio){
  const minutes=[1,15,60,1440][state.period];
  const date=new Date(Date.now()-Math.round((1-ratio)*minutes)*60000);
  const stamp=pad(date.getHours())+':'+pad(date.getMinutes());
  const day=date.getDate()+' '+MONTHS[date.getMonth()];
  return {stamp,day,short:state.period<=1?stamp:day};
}

function drawChart(){
  hideCursor();
  const plot=$('#plot'), graph=$('#chart');
  const w=plot.clientWidth, h=plot.clientHeight;
  if (!w||!h)return;
  const values=series[state.period].slice(0,2);
  const n=values[0].length, left=state.period===3?46:36, right=w-15, top=9, bottom=h-25;
  const peak=Math.max(...values[state.lines[0]?0:1]);
  const interval=[1,2,5,10,15,20,25,30,40,50,75,100,150,200,250,300,400,500,750,1000,1500,2000,2500,3000,4000,5000,7500,10000,12500,15000,20000].find(k=>k*4>peak);
  const x=t=>left+(right-left)*t, y=v=>bottom-(bottom-top)*v/(4*interval);
  const ticks=(w<440?[2,3,2,2]:w<680?[4,4,4,5]:[6,8,7,6])[state.period];
  let markup='';
  for(let j=0;j<=4;j++){
    const val=j*interval;
    markup+=`<text x="0" y="${y(val)+4}" fill="var(--axis)">${format(val)}</text>
       <path d="M${left} ${y(val)}H${right}" stroke="var(--line)" stroke-dasharray="${j?'4 4':'0'}"/>`;
  }
  for(let j=0;j<=ticks;j++){
    let ratio=j/ticks;
    if(state.period===2)ratio=Math.round(ratio*7)/7;
    markup+=`<text x="${x(ratio)}" y="${h-3}" text-anchor="middle" fill="var(--axis)">${timeLabel(ratio).short}</text>`;
  }
  chartPoints=values.map(entries=>entries.map((v,i)=>[x(i/(n-1)),y(v)]));
  chartPoints.forEach((points,i)=>{
    $('#legend').children[i].setAttribute('aria-pressed',state.lines[i]);
    if(!state.lines[i]) return;
    const line=smooth(points), last=points[n-1][1];
    markup+=`<defs><linearGradient id="fill-${i}" x1="0" x2="0" y1="0" y2="1">
      <stop stop-color="${colors[i]}" stop-opacity="${i?.25:.36}"/><stop offset="1" stop-color="${colors[i]}" stop-opacity=".012"/></linearGradient></defs>
      <path d="${line} L${right} ${bottom} H${left}Z" fill="url(#fill-${i})"/>
      <path d="${line}" stroke="${colors[i]}" stroke-width="${i?2:2.3}" fill="none" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="${right}" cy="${last}" r="7" fill="${colors[i]}" fill-opacity=".18"/><circle cx="${right}" cy="${last}" r="3.6" fill="${colors[i]}" stroke="var(--card)" stroke-width="1.4"/>`;
  });
  graph.setAttribute('viewBox',`0 0 ${w} ${h}`); graph.innerHTML=markup;
}

function hideCursor(){
  selectedPoint=-1;
  if($('#pointer'))$('#tooltip').hidden=$('#pointer').hidden=true;
}

function showCursor(index){
  const total=chartPoints[0].length;
  const k=selectedPoint=Math.min(Math.max(0,index),total-1);
  const x=chartPoints[0][k][0],tip=$('#tooltip'), pointer=$('#pointer');
  const labels=['Всего','Заблокировано'],period=state.period;
  const start=timeLabel(k/total), end=timeLabel((k+1)/total);
  const title=period<2?start.stamp+' – '+end.stamp:period===2?start.day+' · '+start.stamp+' – '+end.stamp:end.day;
  pointer.hidden=tip.hidden=false;
  pointer.style.left=x+'px';
  pointer.innerHTML=chartPoints.map((s,i)=>state.lines[i]?`<i style="top:${s[k][1]-7}px;--c:${colors[i]}"></i>`:'').join('');
  tip.innerHTML=`<b>${title}</b>`+labels.map((l,i)=>state.lines[i]?`<span class="dot" style="--c:${colors[i]}">${l} <b>${format(series[period][i][k])}</b></span>`:'').join('');
  tip.style.top='4px';
  tip.style.left=Math.max(0,x+tip.offsetWidth+14>$('#plot').clientWidth?x-tip.offsetWidth-14:x+14)+'px';
}

function moveCursor(e){
  const x=e.clientX-$('#plot').getBoundingClientRect().left, pts=chartPoints[0];
  if(!pts)return;
  showCursor(Math.round((x-pts[0][0])/(pts.at(-1)[0]-pts[0][0])*(pts.length-1)));
}

function moveKey(e){
  if(e.key==='Escape')hideCursor();
  else if(e.key==='ArrowRight'||e.key==='ArrowLeft'){
    e.preventDefault();
    showCursor(selectedPoint<0?(e.key==='ArrowLeft'?chartPoints[0].length-1:0):selectedPoint+(e.key==='ArrowLeft'?-1:1));
  }
}

function logo(s){
  return `<span class="logo-tile" style="--c:${s.color}">${s.id===0?icon('cloudflare','cf'):s.id===3?icon('protect'):s.id===7?icon('add'):escapeText(s.logo)}</span>`;
}

function heading(title,detail,side=''){
  return `<div class="section-head"><div><h2>${title}</h2><p class="sub">${detail}</p></div>${side}</div>`;
}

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

function switcher(action,label,value,attr=''){
  return `<button class="switch" role="switch" aria-checked="${value}" data-action="${action}" aria-label="${label}" ${attr}></button>`;
}

function filtersCount(){return cfg().filters.filter(Boolean).length}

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

const ruleActions=['Разрешить всегда','Заблокировать всегда','Разрешить на 10 минут'];

function ruleText(rule){
  return rule.mode===2?'Разрешено ещё '+Math.max(1,Math.ceil((rule.until-Date.now())/60000))+' мин':rule.mode===1?'Заблокировано':'Разрешено';
}

let expiryTimer;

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

function setRule(domain,mode){
  return apply(call('DnsSetRule',domain,mode));
}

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

function selectProfile(i){
  return apply(call('DnsSelectProfile',i)).then(()=>{ closeDialog(); render(); tell('Выбран профиль '+cfg().name); });
}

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

document.addEventListener('click',e=>{
  const button=e.target.closest('button[data-action]');
  if(!button)return;
  const {action,i}=button.dataset;
  if(!modal.open&&action!=='outside')toast.hidden=true;
  actions[action]?.(Number(i),button);
});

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
})();
