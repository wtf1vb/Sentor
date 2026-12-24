(() => {


'use strict';

const $ = selector => document.querySelector(selector);

// имя значка и класс попадают в разметку: оставляем только буквы, цифры, - и _
const icon = (name,cls='') => `<svg aria-hidden="true" class="ico ${String(cls).replace(/[^\w-]/g,'')}"><use href="#${String(name).replace(/[^\w-]/g,'')}"/></svg>`;

// Данные приложения попадают в разметку: пустое значение не должно становиться словом «undefined»
const escapeText = s => (s == null ? '' : String(s)).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

const format = n => String(n == null ? 0 : n).replace(/\B(?=(\d{3})+(?!\d))/g,'\u00a0');

const pad = n=>String(n).padStart(2,'0');

const tabs=[['grid','Обзор'],['server','Серверы'],['filter','Фильтры'],['history','Журнал']];

const protocols={dns:'Обычный DNS',doh:'DNS-over-HTTPS',dot:'DNS-over-TLS'};
const protocolNotes={dns:'Обычные DNS-запросы передаются без шифрования.',doh:'DNS-запросы передаются по защищённому соединению HTTPS.',dot:'Для шифрования DNS-запросов используется TLS.'};
const protocolPlaceholders={dns:'192.0.2.1',doh:'https://dns.example/dns-query',dot:'dns.example'};
// Свои DNS приходят в providers с custom:true и id >= 8; «Свой DNS» с id 7 остаётся отдельным
const isCustom = s => !!s && (s.custom === true || Number(s.id) >= 8);
const call=(...args)=>TrafficLive.call(...args);

const RULES=5, ALWAYS=6, JOURNAL_LIMIT=2000;
const RANGES=['1h','24h','7d','30d'], LENGTHS=[60,96,168,30];
const CATEGORY_ICONS=['ban','eyeoff','protect','link','cards','layers'];
const MONTHS=['янв','фев','мар','апр','май','июн','июл','авг','сен','окт','ноя','дек'];
const RULE_TOASTS=['Домен добавлен в исключения','Домен добавлен в список блокировки','Домен разрешён на 10 минут'];

// Ряд нулей нужной длины: пустой ответ графика не должен ломать отрисовку
function zeroSeries(period){
  const zeros=Array(LENGTHS[period]||0).fill(0);
  return [zeros,zeros.slice(),zeros.slice()];
}
// Точка графика — [всего, заблокировано] за один столбец
function buildSeries(period=state.period){
  const chart=state.chart[RANGES[period]];
  if(!chart||!Array.isArray(chart.points)||!chart.points.length) return zeroSeries(period);
  const requests=chart.points.map(point=>Number(point?.[0])||0), rejected=chart.points.map(point=>Number(point?.[1])||0);
  return [requests,rejected,requests.map((value,k)=>value?100*rejected[k]/value:0)];
}
async function loadChart(range=RANGES[state.period]){
  try{
    const data=await call('DnsChart',range);
    state.chart[range]={total:0,blocked:0,...(data||{}),points:Array.isArray(data?.points)?data.points:[]};
  }
  catch(error){ if(!state.chart[range]) state.chart[range]={points:[],total:0,blocked:0}; throw error; }
}
// Ограничение времени на действие: зависший IPC не должен держать кнопку вечно
function withTimeout(promise, ms, message){
  let timer;
  const timeout=new Promise((_,reject)=>{ timer=setTimeout(()=>reject(new Error(message||'Приложение не отвечает')),ms); });
  return Promise.race([promise,timeout]).finally(()=>clearTimeout(timer));
}
// Новое состояние от приложения: подсказки протоков и таймер временных правил — тоже.
// Ответы могут прийти не по порядку, поэтому применяем только тот, что запрошен не раньше последнего применённого.
let applySeq=0, appliedSeq=0;
async function apply(promise){
  const seq=++applySeq;
  const st=await promise;
  if(!st||seq<appliedSeq) return st;
  appliedSeq=seq;
  state.st=st;
  for(const p of st.protocols||[]){ protocols[p.key]=p.label; protocolNotes[p.key]=p.note; protocolPlaceholders[p.key]=p.placeholder; }
  scheduleExpiry();
  return st;
}
// Что влияло на открытую вкладку: изменилось вне её — перерисовать
function signature(){
  const st=state.st||{}, profiles=Array.isArray(st.profiles)?st.profiles:[];
  const link=st.link?[st.link.mode,st.link.upstream]:null;
  return JSON.stringify([st.active,profiles[st.active],st.logging,st.power,st.running,st.vpn,st.starting,st.ready,st.filters,link]);
}
const hasRule = domain => (cfg().rules||[]).some(rule=>rule.domain===domain);
const clock = at => {
  const d=new Date(at);
  if(isNaN(d.getTime())) return '--:--:--';
  return pad(d.getHours())+':'+pad(d.getMinutes())+':'+pad(d.getSeconds());
};
const latencyOf = id => state.latency[id]||0;
// Подпись последнего нарисованного графика: тик опроса не должен гасить подсказку
let chartSignature='';

const state={tab:0,period:1,lines:[true,true],query:'',result:0,st:null,rows:[],cursor:0,cursorPid:0,latency:{},check:{},checking:{},chart:{},busy:0,connected:false};

const EMPTY_PROFILE={name:'',icon:'server',desc:'',server:0,protocol:'dns',address:'',filters:[],rules:[]};
const cfg = ()=>{
  const st=state.st, profiles=st&&Array.isArray(st.profiles)?st.profiles:[];
  return profiles[st?.active]||profiles[0]||EMPTY_PROFILE;
};

const EMPTY_PROVIDER={id:-1,name:'Неизвестный сервер',desc:'',color:'',logo:'',protocols:[],protocol:'dns'};
const current = ()=>{
  const providers=state.st&&Array.isArray(state.st.providers)?state.st.providers:[];
  return providers.find(provider=>provider.id===cfg().server)||providers[0]||EMPTY_PROVIDER;
};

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
  // заголовок приходит и из данных приложения (домен, имя сервера) — экранируем здесь один раз
  modal.innerHTML=`<div class="modal-head"><h2 id="modal-title">${escapeText(title)}</h2><button class="mini" data-action="close" aria-label="Закрыть">${icon('close')}</button></div>${content}`;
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
  $('#profile').innerHTML=icon(p.icon||'server')+`<span class="lead">Профиль</span><b>${escapeText(p.name)}</b>`+icon('down');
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
  const st=state.st||{}, p=cfg(), s=current(), link=st.link;
  const power=$('.power');
  if(power){ power.setAttribute('aria-checked',!!st.power); power.title=st.power?'Приостановить защиту':'Включить защиту'; }
  $('.hero')?.classList.toggle('off',!st.power);
  if($('#status')) $('#status').textContent=st.starting?'Защита запускается…':st.power?(st.running?(st.error?'Защита не действует':'Защита активна'):'Защита не запущена'):'Защита выключена';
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
    <button class="conn" data-action="server" data-i="${escapeText(s.id)}" title="Изменить протокол"><small>Протокол</small><b>${icon(p.protocol==='dns'?'globe':'lock')}${escapeText(protocols[p.protocol]||p.protocol)}</b></button>
    <button class="conn" data-action="compare" title="Найти лучший DNS"><small>Задержка</small><b>${icon('signal','bars')}${st.running&&link&&link.ms!=null?escapeText(link.ms)+' мс':'—'}</b></button>
    ${st.vpn?`<span class="conn conn-note"><small>Маршрут</small><b>${icon('vpn')}DNS идёт через VPN</b></span>`:''}
    ${note}`;
}

const colors=['var(--violet)','var(--pink)','var(--green)'];

const periods=['1 ч','24 ч','7 дн.','30 дн.'];

let series=RANGES.map((_,i)=>zeroSeries(i));

function smooth(points){
  if(!points||!points.length) return '';
  let d='M'+points[0].join(' ');
  for(let i=1;i<points.length;i++){
    const [a,b]=points[i-1], [x,y]=points[i], mid=(x-a)*.42;
    d+=`C${a+mid} ${b} ${x-mid} ${y} ${x} ${y}`;
  }
  return d;
}

function miniChart(data,i){
  if(!data||!data.length) return '';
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
  // разметка пересоздана: старое наблюдение за отсоединённым узлом не нужно
  chartObserver.disconnect(); chartObserver.observe(plot);
  chartSignature='';
  updateStats();
}

function updateStats(){
  const target=$('#stats'); if(!target) return;
  series[state.period]=buildSeries(state.period);
  const chart=state.chart[RANGES[state.period]], total=chart?Number(chart.total)||0:0, blocked=chart?Number(chart.blocked)||0:0;
  const cards=[['pulse','Всего запросов',format(total)],['ban','Заблокировано',format(blocked)],['pie','Доля блокировок',(total?100*blocked/total:0).toFixed(2).replace('.',',')+'\u00a0%']];
  target.innerHTML=cards.map(([ic,title,value],i)=>`<div class="metric" style="--c:${colors[i]}"><div class="metric-title">${icon(ic)}${title}</div>
    <div class="metric-data"><span class="number">${value}</span>${miniChart(series[state.period][i],i)}</div></div>`).join('');
  document.querySelectorAll('#period button').forEach((b,i)=>b.setAttribute('aria-pressed',i===state.period));
  drawChart();
}

let chartPoints=[], selectedPoint=-1;

// Правый край графика — сейчас; весь диапазон периода: 1ч/24ч/7д/30д.
// Раньше здесь стояла длительность ОДНОГО столбца (1/15/60/1440 мин), из-за
// чего подписи 24ч/7д/30д сжимались в последний час около «сейчас».
function timeLabel(ratio){
  const minutes=[60,1440,10080,43200][state.period]||1440;
  const date=new Date(Date.now()-Math.round((1-ratio)*minutes)*60000);
  const stamp=pad(date.getHours())+':'+pad(date.getMinutes());
  const day=date.getDate()+' '+MONTHS[date.getMonth()];
  return {stamp,day,short:state.period<=1?stamp:day};
}

function drawChart(){
  const plot=$('#plot'), graph=$('#chart');
  if(!plot||!graph) return;
  const w=plot.clientWidth, h=plot.clientHeight;
  if(!w||!h) return;
  const values=series[state.period].slice(0,2);
  const n=values[0]?values[0].length:0;
  if(!n){ hideCursor(); chartPoints=[]; graph.innerHTML=''; return; }
  // Тик опроса приходит каждые 2 с: при тех же данных не перерисовываем и не гасим подсказку
  const signature=[state.period,state.lines,values[0].join(','),values[1].join(','),w,h].join('|');
  if(signature===chartSignature){
    chartPoints.forEach((_,i)=>{ const child=$('#legend')?.children[i]; if(child) child.setAttribute('aria-pressed',state.lines[i]); });
    return;
  }
  chartSignature=signature;
  hideCursor();
  const left=state.period===3?46:36, right=w-15, top=9, bottom=h-25;
  const visible=state.lines[0]?values[0]:values[1];
  const peak=Math.max(0,...visible);
  // Шаг оси: готовый ряд до 20 000, дальше — круглый шаг под фактический пик
  let interval=[1,2,5,10,15,20,25,30,40,50,75,100,150,200,250,300,400,500,750,1000,1500,2000,2500,3000,4000,5000,7500,10000,12500,15000,20000].find(k=>k*4>peak);
  if(!interval){
    const magnitude=Math.pow(10,Math.max(0,Math.floor(Math.log10(Math.max(1,peak/4)))));
    interval=Math.ceil(peak/4/magnitude)*magnitude;
  }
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
  const px=i=>left+(right-left)*(n>1?i/(n-1):.5);
  chartPoints=values.map(entries=>entries.map((v,i)=>[px(i),y(v)]));
  chartPoints.forEach((points,i)=>{
    const legend=$('#legend')?.children[i]; if(legend) legend.setAttribute('aria-pressed',state.lines[i]);
    if(!state.lines[i]) return;
    const line=smooth(points), last=points[points.length-1][1];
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
  const tip=$('#tooltip'), pointer=$('#pointer');
  if(tip) tip.hidden=true;
  if(pointer) pointer.hidden=true;
}

function showCursor(index){
  const column=chartPoints[0];
  if(!column||!column.length) return;
  const tip=$('#tooltip'), pointer=$('#pointer');
  if(!tip||!pointer) return;
  const total=column.length;
  const k=selectedPoint=Math.min(Math.max(0,index),total-1);
  const x=column[k][0];
  const labels=['Всего','Заблокировано'], period=state.period;
  const start=timeLabel(k/total), end=timeLabel((k+1)/total);
  const title=period<2?start.stamp+' – '+end.stamp:period===2?start.day+' · '+start.stamp+' – '+end.stamp:end.day;
  pointer.hidden=tip.hidden=false;
  pointer.style.left=x+'px';
  pointer.innerHTML=chartPoints.map((s,i)=>state.lines[i]&&s[k]?`<i style="top:${s[k][1]-7}px;--c:${colors[i]}"></i>`:'').join('');
  tip.innerHTML=`<b>${title}</b>`+labels.map((l,i)=>state.lines[i]&&series[period][i]?`<span class="dot" style="--c:${colors[i]}">${l} <b>${format(series[period][i][k])}</b></span>`:'').join('');
  tip.style.top='4px';
  tip.style.left=Math.max(0,x+tip.offsetWidth+14>$('#plot').clientWidth?x-tip.offsetWidth-14:x+14)+'px';
}

function moveCursor(e){
  const plot=$('#plot'); if(!plot) return;
  const pts=chartPoints[0];
  if(!pts||pts.length<2) return;
  const span=pts[pts.length-1][0]-pts[0][0];
  if(!span) return;
  const x=e.clientX-plot.getBoundingClientRect().left;
  showCursor(Math.round((x-pts[0][0])/span*(pts.length-1)));
}

function moveKey(e){
  if(e.key==='Escape') hideCursor();
  else if(e.key==='ArrowRight'||e.key==='ArrowLeft'){
    const pts=chartPoints[0];
    if(!pts||!pts.length) return;
    e.preventDefault();
    showCursor(selectedPoint<0?(e.key==='ArrowLeft'?pts.length-1:0):selectedPoint+(e.key==='ArrowLeft'?-1:1));
  }
}

// Цвет приходит от приложения и попадает в style: пропускаем только hex и var(--…)
const safeColor = c => {
  const value=String(c==null?'':c);
  return /^#[0-9a-f]{3,8}$/i.test(value)||/^var\(--[\w-]+\)$/.test(value)?value:'var(--accent)';
};
function logo(s){
  if(!s) return '';
  // у незнакомого сервера значка может не быть: показываем первую букву названия
  const mark=s.logo||String(s.name||'?').trim().charAt(0).toUpperCase();
  return `<span class="logo-tile" style="--c:${safeColor(s.color)}">${s.id===0?icon('cloudflare','cf'):s.id===3?icon('protect'):s.id===7?icon('add'):isCustom(s)?icon('server'):escapeText(mark)}</span>`;
}

function heading(title,detail,side=''){
  return `<div class="section-head"><div><h2>${title}</h2><p class="sub">${detail}</p></div>${side}</div>`;
}

const CHECK_TIMEOUT=15000;
function serverList(){
  const providers=(state.st&&Array.isArray(state.st.providers))?state.st.providers:[];
  page.innerHTML=heading('DNS-серверы','Выбери провайдера и протокол для профиля '+escapeText(cfg().name)+'.',
    `<button class="btn primary" data-action="compare">${icon('speed')}Найти лучший DNS</button>`)+`
  <div class="server-grid">${providers.map(s=>{
    const chosen=s.id===current().id, ms=latencyOf(s.id), busy=!!state.checking[s.id], check=state.check[s.id], custom=isCustom(s);
    // Вложенные кнопки недопустимы: карточка-кнопка выбора и отдельная «Проверить» — соседи в обёртке
    const card=`<button class="panel server ${chosen?'picked':''}" data-action="server" data-i="${escapeText(s.id)}" aria-haspopup="dialog" aria-pressed="${chosen}" style="flex:1;min-width:0">
        ${logo(s)}<span class="server-title"><strong>${escapeText(s.name)}</strong>${chosen?`<span class="tag">${icon('check')}Выбран</span>`:''}</span>
        <span class="sub">${escapeText(custom?s.address||s.desc:s.desc)}</span>
        <span class="tags">${(s.protocols||[]).map(t=>`<span class="chip ${chosen&&t===cfg().protocol?'selected':''}">${escapeText(String(t).toUpperCase())}</span>`).join('')}</span>
        <span class="delay">${ms?icon('signal')+escapeText(ms)+' мс':icon('right')}</span>
        <span class="check-result sub ${check?(check.ok?'green':'red'):''}" data-check-result="${escapeText(s.id)}" style="grid-column:2/-1;padding-right:34px" ${check||busy?'':'hidden'}>${check?escapeText(check.text):busy?'Проверяю…':''}</span>
      </button>`;
    const checkButton=style=>`<button class="mini" data-action="checkServer" data-i="${escapeText(s.id)}" aria-label="Проверить ${escapeText(s.name)}" title="Проверить задержку" aria-busy="${busy}" ${busy?'disabled':''} ${style}>${busy?icon('clock'):icon('speed')}</button>`;
    if(!custom)
      return `<div class="server-cell" data-check="${escapeText(s.id)}" style="position:relative;display:flex;min-width:0">
        ${card}
        ${checkButton('style="position:absolute;right:9px;bottom:7px"')}
      </div>`;
    // Свои DNS: имя, адрес и протоколы в карточке, действия «Проверить», «Изменить», «Удалить» — строкой ниже
    return `<div class="server-cell" data-check="${escapeText(s.id)}" style="display:flex;flex-direction:column;gap:4px;min-width:0">
      ${card}
      <div class="server-actions" style="display:flex;justify-content:flex-end;gap:4px">
        ${checkButton('')}
        <button class="mini" data-action="editCustom" data-i="${escapeText(s.id)}" aria-label="Изменить ${escapeText(s.name)}" title="Изменить">${icon('settings')}</button>
        <button class="mini" data-action="removeCustom" data-i="${escapeText(s.id)}" aria-label="Удалить ${escapeText(s.name)}" title="Удалить">${icon('trash')}</button>
      </div>
    </div>`;
  }).join('')}
    <button class="panel server-add" data-action="newCustom" style="display:flex;align-items:center;justify-content:center;gap:9px;min-height:96px;color:var(--secondary);font-weight:550">
      ${icon('add')}Добавить свой DNS
    </button>
  </div>`;
}
// Проверка одного сервера: занятость и результат только на его карточке, остальная вкладка живёт
function paintCheck(id){
  const cell=page.querySelector(`.server-cell[data-check="${id}"]`);
  if(!cell) return;
  const busy=!!state.checking[id], check=state.check[id];
  const button=cell.querySelector('[data-action="checkServer"]');
  if(button){
    button.disabled=busy;
    button.setAttribute('aria-busy',String(busy));
    button.innerHTML=busy?icon('clock'):icon('speed');
  }
  const result=cell.querySelector('[data-check-result]');
  if(result){
    result.hidden=!busy&&!check;
    result.className='check-result sub '+(check?(check.ok?'green':'red'):'');
    result.textContent=check?check.text:busy?'Проверяю…':'';
  }
  const delay=cell.querySelector('.delay');
  if(delay&&state.latency[id]) delay.innerHTML=icon('signal')+escapeText(state.latency[id])+' мс';
}
async function checkServer(id){
  // повторный клик по той же карточке не запускает вторую проверку
  if(state.checking[id]) return;
  const providers=(state.st&&Array.isArray(state.st.providers))?state.st.providers:[];
  const s=providers.find(provider=>provider.id===id), supported=Array.isArray(s?.protocols)?s.protocols:[];
  // Протокол выбранного сервера берём из профиля, у остальных — первый шифрованный (или обычный DNS)
  const protocol=id===cfg().server?cfg().protocol:(supported.find(t=>t!=='dns')||'dns');
  // «Свой DNS» проверяет адрес из профиля, свои серверы — адрес из карточки
  const address=id===7?cfg().address:isCustom(s)?(s.address||''):'';
  state.checking[id]=true; delete state.check[id];
  paintCheck(id);
  try{
    const row=await withTimeout(call('DnsCheckServer',id,protocol,address),CHECK_TIMEOUT,'Сервер не ответил вовремя');
    const median=Math.round(Number(row?.median)||0), success=Math.round(Number(row?.success)||0);
    if(!row||row.error||!median) state.check[id]={ok:false,text:String(row?.error||'Сервер не ответил')};
    else { state.check[id]={ok:true,text:median+' мс · '+success+' %'}; state.latency[id]=median; }
  }catch(error){
    state.check[id]={ok:false,text:String(error?.message||error)};
    tell(String(error?.message||error),true);
  }finally{
    delete state.checking[id];
    paintCheck(id);
  }
}
// Форма своего DNS: создание (i не задан) и редактирование (i — id карточки)
function customServer(i){
  const providers=(state.st&&Array.isArray(state.st.providers))?state.st.providers:[];
  const s=i==null?null:providers.find(provider=>provider.id===i);
  if(i!=null&&!s) return;
  const supported=Array.isArray(s?.protocols)?s.protocols:[], first=s?(supported.includes(cfg().protocol)?cfg().protocol:supported[0]||'doh'):'doh';
  showDialog(s?'Изменить свой DNS':'Свой DNS',`
    <p class="sub">${s?'Профили, которые используют этот сервер, сразу получат новый адрес и протокол.':'Свой DNS-сервер появится в списке рядом со встроенными.'}</p>
    <form id="custom-form">
      <label class="field">Название<input id="custom-name" name="name" autofocus required maxlength="24" placeholder="Например, Домашний" value="${s?escapeText(s.name):''}" autocomplete="off"></label>
      <label class="field">Протокол
        <select name="protocol" id="custom-protocol">${['doh','dot','dns'].map(t=>`<option value="${escapeText(t)}" ${t===first?'selected':''}>${escapeText(protocols[t]||t)}${t!=='dns'?' ('+escapeText(String(t).toUpperCase())+')':''}</option>`).join('')}</select>
      </label>
      <label class="field">Адрес<input id="custom-address" name="address" required maxlength="200" value="${s?escapeText(s.address||''):''}" autocomplete="off" spellcheck="false"></label>
      <div class="note">${icon('info')}<span id="proto-note"></span></div>
      <p class="sub red form-error" id="form-error" role="alert"></p>
      <div class="modal-foot"><button type="button" class="btn" data-action="close">Отмена</button><button class="btn primary" type="submit">${s?'Сохранить':'Добавить'}</button></div>
    </form>`);
  const select=$('#custom-protocol'), address=$('#custom-address');
  function explain(){
    if(!select) return;
    const code=select.value;
    if($('#proto-note')) $('#proto-note').textContent=protocolNotes[code]||'';
    if(address) address.placeholder=protocolPlaceholders[code]||'';
  }
  select.onchange=explain;explain();
  $('#custom-form').onsubmit=async e=>{
    e.preventDefault();
    const name=$('#custom-name').value.trim(), value=address.value.trim();
    if(!name){ $('#custom-name').focus(); return; }
    if(!value){ address.focus(); return; }
    const submit=e.target.querySelector('[type=submit]'), label=submit.innerHTML;
    if(submit.disabled) return;   // повторная отправка, пока идёт сохранение
    submit.disabled=true; submit.innerHTML=icon('clock')+'Сохраняем…';
    if($('#form-error')) $('#form-error').textContent='';
    try{
      await withTimeout(apply(s?call('DnsCustomUpdate',s.id,name,select.value,value):call('DnsCustomAdd',name,select.value,value)),ACTION_TIMEOUT);
      closeDialog(); if(state.tab===1) serverList();
      tell(s?'Свой DNS изменён':'Свой DNS добавлен');
    }catch(error){
      if($('#form-error')) $('#form-error').textContent=String(error?.message||error);
      submit.disabled=false; submit.innerHTML=label;
    }
  };
}
// Удаление своего DNS: профили, которые им пользовались, перейдут на «Свой DNS» с сохранённым адресом
function removeCustom(i){
  const providers=(state.st&&Array.isArray(state.st.providers))?state.st.providers:[];
  const s=providers.find(provider=>provider.id===i);
  if(!s) return;
  showDialog('Удалить свой DNS',`
    <p class="sub">Сервер «${escapeText(s.name)}» будет убран из списка.</p>
    <p class="note">${icon('info')}<span>Профили, использующие этот сервер, перейдут на «Свой DNS» с сохранённым адресом ${escapeText(s.address||'')}.</span></p>
    <form id="delete-custom-form">
      <p class="sub red form-error" id="form-error" role="alert"></p>
      <div class="modal-foot"><button class="btn" type="button" data-action="close">Отмена</button><button class="btn primary" type="submit">${icon('trash')}Удалить</button></div>
    </form>`);
  $('#delete-custom-form').onsubmit=async e=>{
    e.preventDefault();
    const submit=e.target.querySelector('[type=submit]');
    if(submit.disabled) return;   // повторное подтверждение, пока идёт удаление
    submit.disabled=true; if($('#form-error')) $('#form-error').textContent='';
    try{
      await withTimeout(apply(call('DnsCustomRemove',s.id)),ACTION_TIMEOUT);
      closeDialog(); if(state.tab===1) serverList(); tell('Свой DNS удалён');
    }catch(error){
      if($('#form-error')) $('#form-error').textContent=String(error?.message||error);
      submit.disabled=false;
    }
  };
}

function chooseServer(i){
  const s=state.st.providers.find(provider=>provider.id===i); if(!s)return;
  const p=cfg(), supported=Array.isArray(s.protocols)?s.protocols:[], custom=isCustom(s);
  const first=supported.includes(p.protocol)?p.protocol:supported.find(t=>t!=='dns')||supported[0]||'dns';
  showDialog(s.name,`
    <p class="sub">${escapeText(s.desc)}${custom&&s.address?' · '+escapeText(s.address):''}</p>
    <form id="server-form">
      <label class="field">Протокол
        <select name="protocol" id="protocol">${supported.map(t=>`<option value="${escapeText(t)}" ${t===first?'selected':''}>${escapeText(protocols[t]||t)}${t!=='dns'?' ('+escapeText(String(t).toUpperCase())+')':''}</option>`).join('')}</select>
      </label>
      ${i===7?`<label class="field">Адрес сервера<input id="address" name="address" autocomplete="off" required maxlength="200" value="${escapeText(p.address)}" spellcheck="false"></label>`:''}
      <div class="note">${icon('info')}<span id="proto-note"></span></div>
      <p class="sub red form-error" id="form-error" role="alert"></p>
      <div class="modal-foot"><button type="button" class="btn" data-action="close">Отмена</button><button class="btn primary" type="submit">Применить</button></div>
    </form>`);
  const select=$('#protocol'), address=$('#address');
  function explain(){
    if(!select) return;
    const code=select.value;
    if($('#proto-note')) $('#proto-note').textContent=protocolNotes[code]||'';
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
    state.busy++;
    try{
      // свой сервер: адрес берём из карточки, приложение подставит его и само, если передать пусто
      const value=address?address.value.trim():custom?(s.address||''):'';
      await withTimeout(apply(call('DnsSetServer',i,select.value,value)),ACTION_TIMEOUT);
      closeDialog();render();tell('Выбран '+s.name+' · '+select.value.toUpperCase());
    }catch(error){
      if($('#form-error'))$('#form-error').textContent=String(error?.message||error); submit.disabled=false; submit.innerHTML=label;
    }finally{ state.busy--; }
  };
}

// Настоящий замер: приложение шлёт по 100 запросов каждому провайдеру
async function compare(){
  const providers=(state.st&&state.st.providers)||[];
  showDialog('Сравнение DNS',`<p class="sub">По 100 запросов к каждому провайдеру по шифрованному протоколу: DoH, для Quad9 — DoT. «Свой DNS» тоже проверяется, если выбран в профиле.</p><div class="progress loop"><span></span></div><p role="status" class="sub">Сравниваем провайдеров: ${Math.max(0,providers.length-1)}…</p>`,'wide');
  let result;
  try{ result=await call('DnsCompare'); }
  catch(error){
    if(modal.open) showDialog('Сравнение DNS',`<p class="sub red">${escapeText(String(error?.message||error))}</p><div class="modal-foot"><button class="btn" data-action="compare">Повторить</button><button class="btn primary" data-action="close">Закрыть</button></div>`,'wide');
    else tell(String(error?.message||error),true);
    return;
  }
  // пока шёл замер, диалог могли закрыть или заменить другим
  if(!modal.open||!modal.querySelector('.progress.loop'))return;
  const ranked=Array.isArray(result?.rows)?result.rows:[];
  for(const row of ranked) state.latency[row.id]=row.ok?Math.round(row.median):0;
  const best=ranked.find(row=>row.success>0);
  showDialog('Результаты проверки',`
    <p class="sub">По ${escapeText(result?.requests)} запросов к каждому серверу. Сначала учитывается доля успешных ответов, затем медианная задержка.</p>
    <div class="rank-list">
      <div class="rank head-row"><span>Сервер</span><span>Задержка</span><span>Успешно</span><span>Ошибки</span></div>
      ${ranked.map((row,i)=>{ const s=providers.find(provider=>provider.id===row.id); return `<div class="rank ${row===best?'best':''}"><span><small>${i+1}</small>${s?logo(s):''}<b>${escapeText(row.name||s?.name||'')}</b></span><span>${row.ok?escapeText(String(row.median).replace('.',','))+' мс':'—'}</span><span>${escapeText(String(row.success).replace('.',','))} %</span><span>${escapeText(row.failed)}</span></div>`; }).join('')}
    </div>
    ${ranked.filter(row=>!row.ok).map(row=>`<p class="sub red">${escapeText(row.name)}: ${escapeText(row.error||'не ответил')}</p>`).join('')}
    <div class="modal-foot"><button class="btn" data-action="compare">Повторить</button>${best?`<button class="btn primary" data-action="best" data-i="${escapeText(best.id)}" data-protocol="${escapeText(best.protocol)}">${icon('check')}Применить лучший</button>`:''}</div>`,'wide');
  if(state.tab===1) serverList();
}

function switcher(action,label,value,attr=''){
  return `<button class="switch" role="switch" aria-checked="${!!value}" data-action="${escapeText(action)}" aria-label="${escapeText(label)}" ${attr}></button>`;
}

function filtersCount(){return (cfg().filters||[]).filter(Boolean).length}

// Для списка, который ещё грузится, вместо числа доменов — «загружается…»
function listLabel(f){
  if(!f||!f.on) return f?f.source:'';
  if(state.st?.running&&!f.loaded) return f.source+' · загружается…';
  return f.size?`${f.source} · ${format(f.size)}`:f.source;
}
function filterList(){
  const profile=cfg(), own=Array.isArray(profile.filters)?profile.filters:[], all=(state.st&&Array.isArray(state.st.filters))?state.st.filters:[];
  const count=filtersCount(), rules=own[RULES];
  page.innerHTML=heading('Центр фильтрации',`Профиль ${escapeText(profile.name)} · <span id="counter">Включено ${count} из ${own.length}</span>`,
    `<button class="btn" data-action="rules">${icon('layers')}Мои правила<span class="badge" id="rules-count">${(profile.rules||[]).length}</span></button>`)+`
    <div class="panel rows categories">${all.map((f,i)=>`
      <div class="setting-row" data-enabled="${!!f.on}">
        <span class="category-icon">${icon(CATEGORY_ICONS[i]||'layers')}</span>
        <div class="setting-label"><b>${escapeText(f.name)}</b><span class="sub">${escapeText(f.desc)}</span></div>
        ${i===RULES?`<button class="text-link list-label" data-action="rules">Настроить ${icon('right')}</button>`:`<span class="list-label ${f.on&&state.st?.running&&!f.loaded?'loading':''}">${escapeText(listLabel(f))}</span>`}
        ${switcher('filter',f.name,f.on,`data-i="${i}"`)}
      </div>`).join('')}
      <div class="setting-row" data-enabled="true">
        <span class="category-icon">${icon('vpn')}</span>
        <div class="setting-label"><b>Блокировать всегда</b><span class="sub">Список из настроек VPN, действует при любом профиле</span></div>
        <span class="list-label">${state.st?.always?.size?format(state.st.always.size):'—'}</span>
      </div></div>`;
}

const ruleActions=['Разрешить всегда','Заблокировать всегда','Разрешить на 10 минут'];

function ruleText(rule){
  return rule.mode===2?'Разрешено ещё '+Math.max(1,Math.ceil((rule.until-Date.now())/60000))+' мин':rule.mode===1?'Заблокировано':'Разрешено';
}

let expiryTimer;

// Истёкшие временные разрешения убирает само приложение: здесь перечитываем состояние к моменту истечения.
// После ошибки повторяем реже (1 → 2 → 4 → 8 → 10 с), а после нескольких неудач ждём действия пользователя.
let expiryBusy=false, expiryDelay=1000, expiryTries=0, expiryBlocked=false;
const EXPIRY_ATTEMPTS=5;
function resetExpiry(){
  expiryBlocked=false; expiryTries=0; expiryDelay=1000; scheduleExpiry();
}
function scheduleExpiry(delay){
  clearTimeout(expiryTimer);
  if(expiryBlocked) return;
  const ends=(state.st?cfg().rules:[]).filter(r=>r.mode===2).map(r=>r.until);
  if(!ends.length) return;
  const wait=Math.max(1000, delay===undefined?expiryDelay:delay, Math.min(...ends)-Date.now()+50);
  expiryTimer=setTimeout(async()=>{
    if(expiryBusy)return scheduleExpiry(expiryDelay);
    expiryBusy=true;
    try{
      expiryDelay=1000; expiryTries=0;
      await apply(call('DnsPruneRules'));
      if(modal.open&&$('#rule-form')){
        const domain=$('#domain').value, mode=$('#rule-form').elements.mode.value;
        rules();$('#domain').value=domain;$('#rule-form').elements.mode.value=mode;
      }
      else if(state.tab===2) filterList();
      else if(state.tab===3&&$('#records')) updateRecords();
    }catch(error){
      console.warn('[dns] истёкшие правила не убраны',error);
      expiryTries++;
      if(expiryTries>=EXPIRY_ATTEMPTS) expiryBlocked=true;
      else { const next=expiryDelay; expiryDelay=Math.min(expiryDelay*2,10000); scheduleExpiry(next); }
    }
    finally{ expiryBusy=false; }
  },wait);
}

function setRule(domain,mode){
  return apply(call('DnsSetRule',domain,mode));
}

function rules(){
  const p=cfg(), filters=Array.isArray(p.filters)?p.filters:[], own=Array.isArray(p.rules)?p.rules:[];
  showDialog('Мои правила',`
  <p class="sub">Для профиля ${escapeText(p.name)}. Правило действует на следующие запросы к домену.${filters[RULES]?'':' Сейчас списки выключены. Новое правило включит их.'}</p>
  <form id="rule-form" class="rule-form">
    <label class="field">Домен<input id="domain" name="domain" placeholder="ads.example.com" required maxlength="253" autocomplete="off" spellcheck="false"></label>
    <label class="field">Действие<select name="mode">${ruleActions.map((m,i)=>`<option value="${i}">${m}</option>`).join('')}</select></label>
    <button type="submit" class="btn primary" title="Добавить правило" aria-label="Добавить правило">${icon('add')}</button>
  </form>
  <p class="sub red form-error" id="form-error" role="alert"></p>
  <div class="rule-items">${own.map(r=>`<div><b>${escapeText(r.domain)}</b><span class="${r.mode===1?'red':'green'}">${ruleText(r)}</span><button class="mini" data-action="removeRule" data-domain="${escapeText(r.domain)}" aria-label="Удалить правило">${icon('trash')}</button></div>`).join('')||`<p class="empty">Пока нет своих правил</p>`}</div>`,'wide');
  const input=$('#domain');input.oninput=()=>input.setCustomValidity('');
  $('#rule-form').onsubmit=e=>{
    e.preventDefault();
    // как в приложении: срезаем все точки в конце, IP-адрес доменом не считается
    const domain=input.value.trim().toLowerCase().replace(/\.+$/,''), labels=domain.split('.');
    const isIp=/^\d{1,3}(?:\.\d{1,3}){3}$/.test(domain)&&labels.every(v=>Number(v)<=255);
    if(domain.length>253||labels.length<2||isIp||labels.some(v=>!v||v.length>63||v.startsWith('-')||v.endsWith('-')||!/^[a-z0-9_-]+$/.test(v))){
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
    `<div class="control">Запись журнала ${switcher('logging','Запись журнала',!!state.st?.logging)}</div>`);
  if(!state.st?.logging){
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
  loadJournal().catch(error=>console.warn('[dns] журнал',error));
}
// Дочитываем то, что появилось после нашей последней строки; reset — резолвер перезапущен.
// Курсор двигает только один запрос за раз, иначе параллельные чтения теряют строки.
let journalLoading=false;
async function loadJournal(){
  if(journalLoading) return;
  journalLoading=true;
  try{
    const before=state.rows.length;
    const pageData=await call('DnsJournal',state.cursor,state.cursorPid);
    const incoming=Array.isArray(pageData.rows)?pageData.rows:[];
    if(pageData.reset||pageData.pid!==state.cursorPid) state.rows=incoming;
    else { const known=new Set(state.rows.map(r=>r&&r.id)); for(const row of incoming) if(row&&!known.has(row.id)) state.rows.push(row); }
    state.cursorPid=pageData.pid; state.cursor=pageData.next;
    if(state.rows.length>JOURNAL_LIMIT) state.rows=state.rows.slice(-JOURNAL_LIMIT);
    if($('#records')&&(state.rows.length!==before||pageData.reset)) updateRecords();
  } finally { journalLoading=false; }
}

function updateRecords(){
  document.querySelectorAll('.journal-tools .segment button').forEach((b,i)=>b.setAttribute('aria-pressed',i===state.result));
  const query=state.query.trim().toLowerCase();
  // домен от приложения может прийти не строкой; поиск не зависит от регистра
  const matches=state.rows.filter(row=>{
    const domain=typeof row.domain==='string'?row.domain.toLowerCase():'';
    return domain.includes(query)&&(!state.result||(row.blocked?2:1)===state.result);
  }).reverse();
  const target=$('#records'); if(!target) return;
  target.innerHTML=matches.map(r=>`
    <button class="record" data-action="record" data-i="${escapeText(r.id)}" aria-haspopup="dialog">
      <span class="time">${clock(r.at)}</span>
      <span class="domain">${escapeText(r.domain)}${hasRule(r.domain)?icon('filter'):''}</span>
      <span class="type">${escapeText(r.qtype)}</span>
      <span class="result ${r.blocked?'red':'green'}">${icon(r.blocked?'ban':'check')}${r.blocked?'Заблокировано':'Разрешено'}</span>
      <span class="speed">${escapeText(r.ms)} мс</span>${icon('right')}
    </button>`).join('')||`<div class="empty">${state.st?.running?'Совпадений нет <button class="text-link" data-action="clear">Сбросить фильтры</button>':'DNS-защита выключена — журнал пуст до её включения'}</div>`;
}

function record(i){
  const r=state.rows.find(row=>row.id===i); if(!r)return;
  const blocked=r.blocked, custom=r.category===RULES, forced=r.category===ALWAYS;
  const category=(state.st?.filters||[])[r.category]||{};
  const reason=custom?'Моё правило':forced?'Список «Блокировать всегда» из настроек VPN':category.name||'Фильтр';
  const source=r.via?`CNAME → ${escapeText(r.via)}`:custom?'Мои правила':forced?'Настройки VPN':escapeText(category.source);
  const rule=(cfg().rules||[]).find(rule=>rule.domain===r.domain);
  showDialog(r.domain,`
    <p class="sub">${clock(r.at)} · ${escapeText(r.qtype)} · ${escapeText(r.ms)} мс</p>
    <dl class="details">
      <div><dt>Результат</dt><dd class="${blocked?'red':'green'}">${blocked?'Заблокировано':'Разрешено'}</dd></div>
      <div><dt>Причина</dt><dd>${blocked?escapeText(reason):'Нет совпадений с фильтрами'}</dd></div>
      ${blocked&&source?`<div><dt>Источник</dt><dd>${source}</dd></div>`:''}
      ${rule?`<div><dt>Моё правило</dt><dd>${(cfg().filters||[])[RULES]?ruleText(rule):'Списки отключены'}</dd></div>`:''}
    </dl>
    <p class="sub">Для следующих запросов в профиле ${escapeText(cfg().name)}</p>
    <div class="choices">${ruleActions.map((a,k)=>`<button data-action="rule" data-i="${escapeText(r.id)}" data-mode="${k}">${icon(['check','ban','clock'][k],['green','red','purple'][k])}${a}${icon('right')}</button>`).join('')}</div>`);
}

function showProfiles(){
  const profiles=(state.st&&Array.isArray(state.st.profiles))?state.st.profiles:[], canDelete=profiles.length>1;
  showDialog('DNS-профили',`
    <p class="sub">Каждый профиль хранит свой сервер, протокол и фильтры.</p>
    <div class="profile-options">${profiles.map((p,i)=>`
      <div class="profile-row" style="display:flex;gap:6px;align-items:stretch">
        <button class="profile-option ${state.st.active===i?'picked':''}" data-action="profile" data-i="${i}" aria-pressed="${state.st.active===i}" style="flex:1;min-width:0">
          <span class="category-icon">${icon(p.icon||'server')}</span>
          <span class="setting-label"><b>${escapeText(p.name)}</b><span class="sub">${escapeText(p.desc)}</span></span>
          ${state.st.active===i?icon('check','purple'):''}
        </button>
        <div class="profile-actions" style="display:flex;flex-direction:column;gap:4px;justify-content:center">
          <button class="mini" data-action="renameProfile" data-i="${i}" aria-label="Переименовать профиль ${escapeText(p.name)}" title="Переименовать">${icon('settings')}</button>
          <button class="mini" data-action="deleteProfile" data-i="${i}" aria-label="Удалить профиль ${escapeText(p.name)}" title="Удалить" ${canDelete?'':'disabled'}>${icon('trash')}</button>
        </div>
      </div>`).join('')}</div>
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
    const profiles=(state.st&&Array.isArray(state.st.profiles))?state.st.profiles:[];
    if(!name||profiles.some(p=>String(p.name).toLowerCase()===name.toLowerCase())){
      input.setCustomValidity('Укажи уникальное название'); input.reportValidity();return;
    }
    const submit=e.target.querySelector('[type=submit]');
    if(submit.disabled)return;   // повторная отправка, пока идёт предыдущая
    submit.disabled=true; state.busy++;
    try{ selectProfile((await withTimeout(apply(call('DnsCreateProfile',name)),ACTION_TIMEOUT)).active); }   // apply здесь ожидается: профили приходят из его ответа
    catch(error){ if($('#form-error'))$('#form-error').textContent=String(error?.message||error); submit.disabled=false; }
    finally{ state.busy--; }
  };
}
// Переименование: диалог поверх диалога профилей, после ответа обновляем и страницу, и список
function renameProfile(i){
  const profiles=(state.st&&Array.isArray(state.st.profiles))?state.st.profiles:[], p=profiles[i];
  if(!p) return;
  showDialog('Переименовать профиль',`
    <form id="rename-form">
      <label class="field">Название<input id="name" name="profileName" autofocus required maxlength="24" value="${escapeText(p.name)}" autocomplete="off"></label>
      <p class="sub red form-error" id="form-error" role="alert"></p>
      <div class="modal-foot"><button class="btn" type="button" data-action="profiles">Назад</button><button class="btn primary" type="submit">Сохранить</button></div>
    </form>`);
  const input=$('#name');
  input.oninput=()=>input.setCustomValidity('');
  $('#rename-form').onsubmit=async e=>{
    e.preventDefault();
    const name=input.value.trim();
    if(!name){ input.setCustomValidity('Укажи название'); input.reportValidity(); return; }
    const submit=e.target.querySelector('[type=submit]');
    if(submit.disabled)return;   // повторная отправка, пока идёт предыдущая
    submit.disabled=true; if($('#form-error'))$('#form-error').textContent='';
    try{
      await withTimeout(apply(call('DnsRenameProfile',i,name)),ACTION_TIMEOUT);
      updateHeader(); render(); showProfiles(); tell('Профиль переименован');
    }catch(error){
      if($('#form-error'))$('#form-error').textContent=String(error?.message||error);
      submit.disabled=false;
    }
  };
}
// Удаление: подтверждение в диалоге; активный профиль после удаления берём из ответа приложения
function deleteProfile(i){
  const profiles=(state.st&&Array.isArray(state.st.profiles))?state.st.profiles:[], p=profiles[i];
  if(!p||profiles.length<2) return;
  showDialog('Удалить профиль',`
    <p class="sub">Профиль «${escapeText(p.name)}» и его настройки будут удалены. Отменить это нельзя.</p>
    <form id="delete-form">
      <p class="sub red form-error" id="form-error" role="alert"></p>
      <div class="modal-foot"><button class="btn" type="button" data-action="profiles">Отмена</button><button class="btn primary" type="submit">${icon('trash')}Удалить</button></div>
    </form>`);
  $('#delete-form').onsubmit=async e=>{
    e.preventDefault();
    const submit=e.target.querySelector('[type=submit]');
    if(submit.disabled)return;   // повторное подтверждение, пока идёт удаление
    submit.disabled=true; if($('#form-error'))$('#form-error').textContent='';
    try{
      await withTimeout(apply(call('DnsDeleteProfile',i)),ACTION_TIMEOUT);
      updateHeader(); render(); showProfiles(); tell('Профиль удалён');
    }catch(error){
      if($('#form-error'))$('#form-error').textContent=String(error?.message||error);
      submit.disabled=false;
    }
  };
}

function selectProfile(i){
  return apply(call('DnsSelectProfile',i)).then(()=>{ closeDialog(); render(); tell('Выбран профиль '+cfg().name); });
}

// Действия идут по одному, но закрытие, переключение вкладок и проверка сервера не ждут очередь:
// зависший IPC не должен «замораживать» крестик, навигацию и остальные карточки. У остальных действий есть таймаут.
const ACTION_TIMEOUT=30000;
function guard(map){
  let chain=Promise.resolve();
  const urgent=new Set(['close','tab','checkServer']);
  const guarded={};
  const report=error=>{ console.error('[dns]',error); tell(error?.message||error,true); };
  for(const [name,action] of Object.entries(map)){
    guarded[name]=(i,button)=>{
      if(!state.connected&&name!=='close'){ tell('Нет связи с приложением',true); return Promise.resolve(); }
      const run=()=>Promise.resolve().then(()=>action(i,button));
      if(urgent.has(name)) return run().catch(report);
      state.busy++;
      const next=chain.then(run,run);
      let timer;
      const timeout=new Promise((_,reject)=>{ timer=setTimeout(()=>reject(new Error('Приложение не отвечает')),ACTION_TIMEOUT); });
      // зависшее действие не держит очередь вечно; запоздавший ответ отбросит проверка версии в apply
      chain=Promise.race([next.catch(()=>{}),timeout]).catch(()=>{}).finally(()=>clearTimeout(timer));
      return Promise.race([next,timeout]).catch(report).finally(()=>{ state.busy--; });
    };
  }
  return guarded;
}
const actions=guard({
  close:closeDialog,
  profiles:()=>showProfiles(), newProfile, profile:selectProfile, renameProfile, deleteProfile,
  tab:i=>{ const index=Number(i); if(Number.isInteger(index)&&index>=0&&index<4) render(index); },
  power:()=>apply(call('DnsSetPower',!state.st?.power)).then(()=>{ if(state.tab===0)updateConnection(); else render(); }),
  line:i=>{
    if(i!==0&&i!==1) return;
    if(state.lines[i]&&!state.lines[1-i])state.lines[1-i]=true;
    state.lines[i]=!state.lines[i];drawChart();
  },
  range:async i=>{
    const index=Number(i), range=RANGES[index];
    // период меняем только после успешной загрузки: подписи не должны разъезжаться с данными
    if(!range) return;
    await loadChart(range); state.period=index;
    if($('#stats'))updateStats();
  },
  server:chooseServer, checkServer, compare,
  newCustom:()=>customServer(), editCustom:i=>customServer(i), removeCustom:i=>removeCustom(i),
  best:async(i,button)=>{
    const protocol=button?.dataset.protocol||'', label=button?.innerHTML||'';
    if(button){ button.disabled=true; button.innerHTML=icon('clock')+'Проверяем сервер…'; }
    try{
      await apply(call('DnsSetServer',i,protocol,''));
      closeDialog(); render(); tell('Выбран '+current().name+' · '+String(protocol).toUpperCase());
    }catch(error){
      if(button){ button.disabled=false; button.innerHTML=label; }
      // ошибку оставляем в диалоге, чтобы можно было повторить, не теряя результаты
      if(modal.open){
        const line=document.createElement('p'); line.className='sub red'; line.setAttribute('role','alert');
        line.textContent=String(error?.message||error);
        const foot=modal.querySelector('.modal-foot');
        foot?foot.before(line):modal.append(line);
      } else tell(String(error?.message||error),true);
    }
  },
  filter:async(i,button)=>{
    // переключатель отвечает сразу, после ответа приложения строка перерисовывается
    const index=Number(i), before=!!(cfg().filters||[])[index];
    if(button)button.setAttribute('aria-checked',!before);
    try{ await apply(call('DnsSetFilter',index,!before)); }
    catch(error){
      // оптимистичный тумблер откатываем: приложение не приняло переключение
      if(button)button.setAttribute('aria-checked',before);
      throw error;
    }
    if(state.tab===2) filterList();
  },
  rules:()=>{ resetExpiry(); rules(); },
  removeRule:async(i,button)=>{
    // индекс мог устареть, пока открыт диалог: удаляем по домену
    const domain=button?.dataset.domain||(cfg().rules||[])[i]?.domain;
    if(!domain)return;
    await apply(call('DnsRemoveRule',domain));
    resetExpiry(); rules();
  },
  logging:async()=>{
    const on=!state.st?.logging;
    await apply(call('DnsSetLogging',on));
    // выключенный журнал резолвер стирает: локальная копия тоже не должна оставаться
    if(!on){ state.rows=[]; state.cursor=0; state.cursorPid=0; }
    if(state.tab===3)journal();
  },
  result:i=>{ state.result=Number(i); if($('#records'))updateRecords(); },
  clear:()=>{ state.query='';state.result=0; const input=$('#domain-search'); if(input)input.value=''; updateRecords(); },
  record,
  rule:async(i,button)=>{
    const r=state.rows.find(row=>row.id===i); if(!r)return;
    const mode=Number(button?.dataset.mode);
    if(!Number.isInteger(mode)||!RULE_TOASTS[mode])return;
    await setRule(r.domain,mode);
    resetExpiry(); closeDialog(); if($('#records'))updateRecords();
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

{
  const live=document.createElement('div'); live.id='live-status'; live.setAttribute('role','status');
  document.querySelector('header')?.after(live);
}
TrafficLive.setup('dns');
TrafficLive.status('');
// Опрос: состояние приложения всегда; открытой вкладке — её данные
async function tick(){
  if(state.busy||!state.connected) return;   // во время действия опрос молчит: ответ действия свежее
  const tab=state.tab, before=signature();
  await apply(call('DnsState'));
  if(tab===0){
    await loadChart().catch(error=>console.warn('[dns] график',error));
    if(state.tab===0&&$('#stats')){ updateConnection(); updateStats(); }
  } else if(tab===3&&state.st?.logging&&!modal.open){
    await loadJournal().catch(error=>console.warn('[dns] журнал',error));
  }
  // изменилось вне вкладки: тумблер на странице VPN, правило, профиль
  if(signature()!==before&&!modal.open) [overview,serverList,filterList,journal][state.tab]?.();
}
// Первое состояние: без связи показываем экран и повторяем с нарастающей паузой; кнопки до успеха заблокированы
(async()=>{
  let delay=1000;
  while(!state.connected){
    try{ await apply(call('DnsState')); state.connected=true; }
    catch(error){
      page.innerHTML=heading('DNS','')+`<div class="panel empty-screen">${icon('info')}<h3>Нет связи с приложением</h3><p class="sub">${escapeText(String(error?.message||error))}</p><p class="sub">Повторяем подключение автоматически…</p></div>`;
      await new Promise(resolve=>setTimeout(resolve,delay));
      delay=Math.min(delay*2,10000);
    }
  }
  render();
  TrafficLive.poll(tick,2000);
})();
})();
