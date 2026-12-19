/* HTTP-отладчик внутри существующей вкладки «Трафик». */
const hdS={st:null,error:'',notice:'',busy:false,httpsBusy:false,pollBusy:false,epoch:0,selected:null,detail:null,detailSeq:0};

async function hdPoll(){
 if(!trPageVis()||trS.view!=='http'||hdS.pollBusy||(hdS.busy&&!hdS.httpsBusy))return;
 hdS.pollBusy=true;
 const epoch=hdS.epoch;
 try{
  const st=await window.go.main.App.HttpDebugState();
  if(epoch!==hdS.epoch)return;
  hdS.st=st;hdS.error='';
  if(trPageVis()&&trS.view==='http'){
   hdRender();
   if(hdS.selected!==null)hdLoadDetail();
  }
 }catch(e){if(epoch===hdS.epoch){hdS.error=String(e);if(trPageVis()&&trS.view==='http')hdRender()}}
 finally{hdS.pollBusy=false}
}

async function hdAction(action){
 if(hdS.busy)return;
 hdS.busy=true;hdS.epoch++;
 if(action==='clear'){hdS.selected=null;hdS.detail=null;hdS.detailSeq++}
 hdRender();
 try{
  const app=window.go.main.App;
  hdS.st=await (action==='start'?app.HttpDebugStart():action==='stop'?app.HttpDebugStop():app.HttpDebugClear());
  hdS.error='';
 }catch(e){hdS.error=String(e)}
 finally{
  hdS.busy=false;
  if(trPageVis()&&trS.view==='http'){hdRender();if(hdS.selected!==null)hdLoadDetail()}
 }
}

async function hdFirewall(allow){
 if(hdS.busy)return;
 hdS.busy=true;hdS.epoch++;hdS.notice='';hdRender();
 try{
  hdS.notice=await window.go.main.App.HttpDebugFirewall(allow);
  hdS.error='';
 }catch(e){hdS.error=String(e)}
 finally{
  hdS.busy=false;
  if(trPageVis()&&trS.view==='http')hdRender();
 }
}

async function hdHttps(action){
 if(hdS.busy)return;
 hdS.busy=true;hdS.httpsBusy=true;hdS.epoch++;hdS.notice='';hdRender();
 try{
  hdS.st=await window.go.main.App.HttpDebugHttps(action);
  hdS.error='';
  hdS.notice=action==='enable'?'HTTPS включён и будет запускаться вместе с Sentor. Создай новое соединение.':action==='disable'?'HTTPS-захват выключен.':action==='remove_certificate'?'HTTPS-захват остановлен, его сертификат удалён из доверенных.':action==='autostart_on'?'Sentor будет запускаться в трее при входе в Windows.':'Автозапуск Sentor выключен.';
 }catch(e){hdS.error=String(e)}
 finally{
  hdS.busy=false;hdS.httpsBusy=false;hdS.epoch++;
  if(trPageVis()&&trS.view==='http')hdRender();
 }
}

function hdRender(){
 if(trS.view!=='http')return;
 const det=$('trDet');
 if(!det)return;
 const st=hdS.st||{requests:[],running:false,limit:500,evicted:0};
 const groups=new Map();
 for(const r of st.requests||[]){
  if(trS.q&&!(r.app+' '+r.url+' '+r.method+' '+(r.status||'')).toLowerCase().includes(trS.q))continue;
  let app=groups.get(r.app);
  if(!app){app={name:r.app,path:r.path,count:0};groups.set(r.app,app)}
  if(!app.path)app.path=r.path;
  app.count++;
 }
 trRenderAppList([...groups.values()],a=>a.count+' запросов','пока нет записанных запросов');
 if(!$('hdRows')){
  det.innerHTML='<div class="tr-dhead"><div><div class="tr-dt" id="hdTitle"></div><div class="tr-dd" id="hdStatus" role="status"></div></div><div class="tr-dbtns"><button class="btn ghost" id="hdAll">Все приложения</button></div></div>'
   +'<div class="hd-toolbar"><button class="btn" id="hdStart">Продолжить наблюдение</button><button class="btn ghost" id="hdStop">Пауза</button><button class="btn ghost" id="hdClear">Очистить журнал</button></div>'
    +'<div class="hd-toolbar"><button class="btn" id="hdHttpsEnable">Включить HTTPS</button><button class="btn ghost" id="hdHttpsDisable">Выключить HTTPS</button><label class="hd-note"><input type="checkbox" id="hdHttpsAutostart"> Запускать Sentor при входе в Windows</label></div>'
    +'<div class="hd-note" id="hdHttpsStatus" role="status"></div>'
    +'<details class="hd-help"><summary>Как работает HTTPS</summary><div>После первого включения HTTPS-захват запускается автоматически вместе с Sentor для новых соединений приложений. Прокси вручную настраивать не нужно. При включении загружается движок mitmproxy и устанавливается локальный доверенный сертификат текущего пользователя. Ключ создаётся на этом компьютере и хранится отдельно от программы. Сертификаты сайтов на стороне сервера продолжают проверяться.</div><div>Приложения с закреплёнными сертификатами или собственным хранилищем доверия могут отклонить перехват. Транспорт VPN и сам Sentor исключены из захвата. При выходе из Sentor перехват останавливается; при следующем запуске включается снова. Пауза останавливает запись в журнал, HTTPS-соединения продолжают проходить через движок.</div><div>В таблице сохраняются URL и заголовки, стандартные секретные заголовки скрываются; тела только считаются. Состояние сертификата можно сбросить кнопкой ниже.</div><button class="btn ghost" id="hdHttpsRemove">Удалить сертификат HTTPS</button></details>'
    +'<details class="hd-help"><summary>Что попадает в журнал</summary><div>Обычный HTTP/1.x наблюдается при запуске Sentor через IPv4. HTTPS добавляется после включения отдельного режима выше. Требуются права администратора. HTTP-запрос для проверки:</div><code id="hdExample">curl.exe -4 --http1.1 --noproxy "*" http://example.com/</code><div>Если приложение получило HTTP-ответ, а здесь виден только запрос, разреши входящий захват кнопкой ниже. Будет добавлено входящее правило брандмауэра Windows только для текущего sentor.exe во всех сетях. Разрешение можно убрать соседней кнопкой. После изменения создай новое HTTP-соединение.</div><div class="hd-toolbar"><button class="btn ghost" id="hdAllowCapture">Разрешить входящий захват</button><button class="btn ghost" id="hdRemoveCapture">Убрать разрешение</button></div><div>Пассивный HTTP-захват читает копии пакетов активных IPv4-адаптеров и требует начало TCP-соединения. Localhost, IPv6 и HTTP/2 этим наблюдателем не разбираются. Брандмауэр или VPN могут ограничить видимость входящих пакетов. Неполная запись описывает качество захвата и не означает ошибку запроса в приложении.</div><div>В памяти хранятся последние 500 запросов. Тела не сохраняются. Стандартные заголовки авторизации и cookies скрываются.</div></details>'
   +'<div class="hd-note hd-error" id="hdError" role="alert" hidden></div><div class="hd-note" id="hdNotice" role="status" hidden></div><div class="hd-note" id="hdCount"></div>'
   +'<div class="hd-scroll"><table class="tr-table tr-http"><thead><tr><th>Время</th><th>Приложение</th><th>Метод</th><th>Полный URL</th><th>Статус</th><th>Длительность</th><th>Данные ↓ / ↑</th></tr></thead><tbody id="hdRows"></tbody></table></div>'
   +'<div class="hd-detail" id="hdDetail"></div>';
  $('hdStart').onclick=()=>hdAction('start');
  $('hdStop').onclick=()=>hdAction('stop');
   $('hdClear').onclick=()=>hdAction('clear');
   $('hdAllowCapture').onclick=()=>hdFirewall(true);
    $('hdRemoveCapture').onclick=()=>hdFirewall(false);
   $('hdHttpsEnable').onclick=()=>hdHttps('enable');
   $('hdHttpsDisable').onclick=()=>hdHttps('disable');
   $('hdHttpsRemove').onclick=()=>hdHttps('remove_certificate');
   $('hdHttpsAutostart').onchange=e=>hdHttps(e.target.checked?'autostart_on':'autostart_off');
  $('hdAll').onclick=()=>{trS.app=null;hdRender()};
  const select=e=>{
   const row=e.target.closest('[data-hd-id]');if(!row)return;
   hdS.selected=Number(row.dataset.hdId);hdS.detail=null;
   hdRender();hdLoadDetail();
  };
  $('hdRows').onclick=select;
  $('hdRows').onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select(e)}};
 }
 $('hdTitle').textContent=trS.app?'HTTP · '+trS.app:'HTTP-запросы';
  $('hdStatus').textContent=!hdS.st?'Загрузка состояния…':!st.running?'Наблюдение на паузе':st.capture_interfaces?'Системное наблюдение · IPv4-адресов: '+st.capture_interfaces:'Ожидание системного захвата…';
 $('hdAll').hidden=!trS.app;
 $('hdStart').disabled=hdS.busy||st.running||!hdS.st;
 $('hdStop').disabled=hdS.busy||!st.running;
  $('hdClear').disabled=hdS.busy||!(st.requests||[]).length;
  $('hdAllowCapture').disabled=hdS.busy||!hdS.st;
   $('hdRemoveCapture').disabled=hdS.busy||!hdS.st;
  const https=st.https||{enabled:false,phase:'off',autostart:false};
    const phases={off:'выключен',directory:'подготовка каталога…',downloading:'загрузка движка…',certificate:'создание сертификата…',certificate_prompt:'заверши мастер установки сертификата Windows',starting:'запуск…',checking:'проверка сертификата Windows…',running:'работает · '+(https.automatic?'автонастройка Windows':'ручное подключение')+' · 127.0.0.1:'+https.proxy_port,restarting:'повторный запуск…',error:'не запущен'};
   $('hdHttpsStatus').textContent='HTTPS: '+(hdS.httpsBusy&&https.phase==='off'?'применяю настройку…':phases[https.phase]||https.phase)+(https.enabled?' · включать вместе с Sentor':'')+(https.tls_failures?' · отклонённых TLS-соединений: '+https.tls_failures:'');
  $('hdHttpsStatus').title=https.last_tls_error||'';
  $('hdHttpsEnable').disabled=hdS.busy||!hdS.st||https.phase==='running';
  $('hdHttpsEnable').textContent=https.enabled?'Перезапустить HTTPS':'Включить HTTPS';
  $('hdHttpsDisable').disabled=hdS.busy||!https.enabled;
  $('hdHttpsRemove').disabled=hdS.busy||!https.certificate_installed;
  $('hdHttpsAutostart').checked=!!https.autostart;
  $('hdHttpsAutostart').disabled=hdS.busy||!hdS.st;
  const error=hdS.error||https.error||st.error||'';
  $('hdError').hidden=!error;$('hdError').textContent=error;
  $('hdNotice').hidden=!hdS.notice;$('hdNotice').textContent=hdS.notice;
 const rows=(st.requests||[]).filter(r=>(!trS.app||r.app===trS.app)&&(!trS.q||(r.app+' '+r.url+' '+r.method+' '+(r.status||'')).toLowerCase().includes(trS.q))).slice().reverse();
 $('hdCount').textContent=rows.length+' запросов · всего в журнале '+(st.requests||[]).length+' / '+st.limit+(st.evicted?' · удалено старых: '+st.evicted:'');
 const tbody=$('hdRows'),ids=new Set(rows.map(r=>String(r.id)));
 for(const row of tbody.querySelectorAll('[data-hd-id]'))if(!ids.has(row.dataset.hdId))row.remove();
 const existing=new Map([...tbody.querySelectorAll('[data-hd-id]')].map(row=>[row.dataset.hdId,row]));
 let next=tbody.firstElementChild;
 for(const r of rows){
  let row=existing.get(String(r.id));
  if(!row){row=document.createElement('tr');row.dataset.hdId=String(r.id);row.tabIndex=0}
   const status=r.error?'Ошибка':r.state==='partial'?(r.status?r.status+' · неполный':'Неполный'):r.kind==='tunnel'?(r.status===200?'Туннель':r.state==='sending'?'Подключение…':'—'):r.status||'Ожидание…';
  const content='<td class="tr-rown">'+trEsc(new Date(r.started_at).toLocaleTimeString('ru-RU'))+'</td>'
   +'<td title="'+trEsc(r.path||r.app)+'">'+trIconHtml(r.app,r.path,1)+trEsc(r.app)+'</td><td>'+trEsc(r.method)+'</td><td class="hd-url">'+trEsc(r.url)+'</td>'
    +'<td title="'+trEsc(r.error||r.capture_note||(r.kind==='tunnel'?'Статус подключения к туннелю; ответ HTTPS зашифрован':r.state))+'">'+trEsc(status)+'</td>'
   +'<td class="tr-rown">'+(r.duration_ms===null?'…':trEsc(r.duration_ms)+' мс')+'</td><td class="tr-rown">↓ '+trFmt(r.response_bytes)+'<br>↑ '+trFmt(r.request_bytes)+'</td>';
  if(row._hdContent!==content){row.innerHTML=content;row._hdContent=content}
  row.classList.toggle('selected',r.id===hdS.selected);
  row.setAttribute('aria-selected',String(r.id===hdS.selected));
  if(row===next)next=next.nextElementSibling;else tbody.insertBefore(row,next);
 }
 const empty=tbody.querySelector('.hd-empty');
 if(rows.length){if(empty)empty.remove()}
   else if(!empty){const row=document.createElement('tr');row.className='hd-empty';const cell=document.createElement('td');cell.colSpan=7;cell.className='hd-note';cell.textContent=st.running?'Пока нет запросов. Создай новое HTTP-соединение или включи HTTPS.':'Наблюдение на паузе. Нажми «Продолжить наблюдение».';row.appendChild(cell);tbody.appendChild(row)}
   else {empty.firstElementChild.textContent=st.running?'Пока нет запросов. Создай новое HTTP-соединение или включи HTTPS.':'Наблюдение на паузе. Нажми «Продолжить наблюдение».'}
 if(hdS.selected!==null&&!ids.has(String(hdS.selected))){hdS.selected=null;hdS.detail=null;hdS.detailSeq++}
 hdRenderDetail();
}

async function hdLoadDetail(){
 const id=hdS.selected,seq=++hdS.detailSeq,epoch=hdS.epoch;
 if(id===null)return;
 try{
  const detail=await window.go.main.App.HttpDebugDetail(id);
  if(seq!==hdS.detailSeq||epoch!==hdS.epoch||id!==hdS.selected)return;
  hdS.detail=detail;
  if(trPageVis()&&trS.view==='http')hdRenderDetail();
 }catch(e){
  if(seq===hdS.detailSeq&&epoch===hdS.epoch&&id===hdS.selected&&trS.view==='http'&&$('hdDetail'))$('hdDetail').textContent=String(e);
 }
}

function hdRenderDetail(){
 const el=$('hdDetail');if(!el)return;
 if(hdS.selected===null){el.textContent='Выбери запрос, чтобы посмотреть заголовки.';el._hdHtml=null;return}
 const detail=hdS.detail;
 if(!detail||detail.request.id!==hdS.selected){el.textContent='Загрузка заголовков…';el._hdHtml=null;return}
 const r=detail.request;
 const headers=items=>(items||[]).map(h=>h.name+': '+h.value).join('\n')||'Нет заголовков';
 const html='<div class="tr-dt">'+trEsc(r.method)+' <span class="hd-url">'+trEsc(r.url)+'</span></div>'
   +'<div class="hd-note">'+trEsc(r.app)+(r.pid?' · PID '+r.pid:'')+' · '+trEsc(r.version)+(r.duration_ms!==null?' · '+r.duration_ms+' мс':r.state==='partial'?' · наблюдение прервано':' · передача продолжается')+'</div>'
   +(r.error?'<div class="hd-note hd-error">'+trEsc(r.error)+'</div>':'')
   +(r.capture_note?'<div class="hd-note">'+trEsc(r.capture_note)+'</div>':'')
  +(r.kind==='tunnel'?'<div class="hd-note">HTTPS передаётся без расшифровки. Путь URL, заголовки и содержимое HTTPS пока недоступны.</div>':'')
  +'<div class="tr-cap">Заголовки запроса'+(detail.request_headers_truncated?' · показана часть':'')+'</div><pre>'+trEsc(headers(detail.request_headers))+'</pre>'
  +'<div class="tr-cap">Заголовки ответа'+(detail.response_headers_truncated?' · показана часть':'')+'</div><pre>'+trEsc(headers(detail.response_headers))+'</pre>'
  +'<div class="hd-note">Тела запроса и ответа на этом этапе не сохраняются.</div>';
 if(el._hdHtml!==html){el.innerHTML=html;el._hdHtml=html}
}
