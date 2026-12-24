// Isolated IPC fixture for Sentor DNS UI checks. Mirrors the JSON shapes of
// commands.rs / dns.rs. This file is outside frontendDist.
(() => {
  const now = Date.now(), calls = [];
  const providers = [
    {id:0,name:'Cloudflare',desc:'Универсальный DNS',color:'#ff9426',logo:'CF',protocols:['dns','doh','dot'],ips:['1.1.1.1','1.0.0.1']},
    {id:1,name:'Google',desc:'Глобальная сеть серверов',color:'#74a3ff',logo:'G',protocols:['dns','doh','dot'],ips:['8.8.8.8','8.8.4.4']},
    {id:2,name:'Quad9',desc:'Защита от вредоносных доменов',color:'#fc7796',logo:'9',protocols:['dns','dot'],ips:['9.9.9.9','149.112.112.112']},
    {id:3,name:'AdGuard',desc:'Блокировка рекламы',color:'#62cf99',logo:'A',protocols:['dns','doh','dot'],ips:['94.140.14.14','94.140.15.15']},
    {id:4,name:'NextDNS',desc:'Персональные настройки',color:'#50b8ff',logo:'N',protocols:['dns','doh','dot'],ips:['45.90.28.0','45.90.30.0']},
    {id:5,name:'Mullvad DNS',desc:'Готовые наборы фильтров',color:'#efba53',logo:'M',protocols:['doh','dot'],ips:['194.242.2.2']},
    {id:6,name:'Control D',desc:'Настраиваемые профили',color:'#ac8aff',logo:'D',protocols:['dns','doh','dot'],ips:['76.76.2.0','76.76.10.0']},
    {id:7,name:'Свой DNS',desc:'Адрес вашего сервера',color:'#abaec5',logo:'+',protocols:['dns','doh','dot'],ips:[]}
  ];
  const categories = [
    ['Реклама','Рекламные сети и баннеры','HaGeZi Multi NORMAL'],
    ['Аналитика и трекеры','Сбор статистики и отслеживание','HaGeZi Multi PRO'],
    ['Вредоносные домены','Сайты с вредоносным ПО','HaGeZi TIF'],
    ['Фишинговые сайты','Поддельные страницы входа','Phishing Army'],
    ['Азартные игры','Онлайн-казино и ставки','HaGeZi Gambling'],
    ['Пользовательские списки','Свои запреты и исключения','Мои правила']
  ];
  const sizes = [177837, 236496, 848300, 720629, 151070];
  const profile = (name, icon, desc, server, protocol, bits) =>
    ({name, icon, desc, server, protocol, address:'', filters:[...bits].map(v => v === '1'), rules:[]});
  // То, что в приложении лежит в dns.json, settings.json и памяти резолвера
  const db = {
    power:true, running:true, ready:true, active:0, logging:true, vpn:false, always:3,
    // задержка следующего ответа DnsSetServer: приложение проверяет новый сервер, прежде чем ответить
    holdServer:0,
    // причина неудачного включения защиты (null — попытка ещё идёт или защиты нет)
    error:null,
    // резолвер работает, но DNS адаптеров смотрит мимо него (null — всё переключено)
    unswitched:null,
    link:{mode:'secure', tier:0, upstream:'doh:cloudflare-dns.com', ms:42, at:now},
    profiles:[
      profile('Privacy','lock','Шифрование DNS и блокировка трекеров',0,'doh','111101'),
      profile('Gaming','zap','Низкая задержка и базовая защита',0,'dns','001101'),
      profile('Family','users','Фильтрация рекламы, фишинга и азартных игр',3,'dot','111111'),
      profile('Maximum','protect','Все категории фильтрации',3,'dot','111111'),
      profile('Custom','filter','Пользовательские настройки',0,'doh','111101')
    ]
  };
  const active = () => db.profiles[Math.min(db.active, db.profiles.length - 1)];
  let nextId = 1;
  const journal = [];
  for (const [domain, qtype, category, ms, via] of [
    ['discord.com','A',-1,13], ['ads.example.com','A',0,0], ['googlevideo.com','AAAA',-1,14], ['youtube.com','A',-1,11],
    ['metrics.example.org','HTTPS',1,0], ['api.github.com','A',-1,16], ['my-site.example','A',5,0], ['alias.example.net','A',6,0,'bad.target.example']
  ]) journal.push({id:nextId++, at:now - (journal.length + 1) * 900, domain, qtype, blocked:category >= 0, category:category < 0 ? null : category, ms, via:via || null});

  const protocols = [
    {key:'dns', label:'Обычный DNS', note:'Обычные DNS-запросы передаются без шифрования.', placeholder:'192.0.2.1'},
    {key:'doh', label:'DNS-over-HTTPS', note:'DNS-запросы передаются по защищённому соединению HTTPS.', placeholder:'https://dns.example/dns-query'},
    {key:'dot', label:'DNS-over-TLS', note:'Для шифрования DNS-запросов используется TLS.', placeholder:'dns.example'}
  ];
  const clone = x => structuredClone(x);
  const validDomain = d => d.includes('.') && d.split('.').every(v => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(v));
  function state() {
    const p = active();
    return clone({
      power:db.power, running:db.running,
      // приложение: starting — тумблер ещё поднимает резолвер; error — попытка кончилась, а резолвера нет
      starting:db.power && !db.running && !db.error,
      error:db.power ? (db.running ? (db.unswitched || null) : (db.error || null)) : null,
      ready:db.ready, active:db.active,
      profiles:db.profiles, logging:db.logging, link:db.running ? db.link : null, upstreams:[],
      filters:categories.map(([name, desc, source], i) => ({index:i, name, desc, source, on:p.filters[i],
        size:i < 5 && p.filters[i] ? sizes[i] : 0, loaded:i >= 5 || !p.filters[i] || db.ready})),
      always:{name:'«Блокировать всегда» из настроек VPN', size:db.running ? db.always : null},
      vpn:db.vpn, providers, protocols, ranges:['1h','24h','7d','30d']
    });
  }
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  const api = {
    DnsState: () => { calls.push({method:'DnsState'}); return state(); },
    DnsJournal: (since, pid) => {
      calls.push({method:'DnsJournal', args:[since, pid]});
      const reset = since === 0 || pid !== 7;
      return {reset, pid:7, next:nextId, rows:clone(reset ? journal : journal.filter(row => row.id > since))};
    },
    DnsChart: range => {
      calls.push({method:'DnsChart', args:[range]});
      const points = Array.from({length:{'1h':60,'24h':96,'7d':168,'30d':30}[range]}, (_, i) => [i % 7 === 3 ? 0 : 20 + (i * 13) % 30, i % 5 === 0 ? 4 : 1]);
      return {range, points, total:points.reduce((sum, point) => sum + point[0], 0), blocked:points.reduce((sum, point) => sum + point[1], 0)};
    },
    DnsClearJournal: () => { journal.length = 0; return {ok:true}; },
    DnsSelectProfile: index => { calls.push({method:'DnsSelectProfile', args:[index]}); db.active = index; return state(); },
    DnsCreateProfile: name => {
      if (!name.trim() || db.profiles.some(p => p.name.toLowerCase() === name.toLowerCase())) throw new Error('Профиль с таким названием уже есть');
      calls.push({method:'DnsCreateProfile', args:[name]});
      db.profiles.push({...clone(active()), name:name.trim(), icon:'filter', desc:'Пользовательские настройки'});
      db.active = db.profiles.length - 1;
      return state();
    },
    DnsRenameProfile: (index, name) => {
      calls.push({method:'DnsRenameProfile', args:[index, name]});
      const profile = db.profiles[index];
      if (!profile) throw new Error('Нет такого профиля');
      const trimmed = String(name).trim();
      if (!trimmed || db.profiles.some((p, i) => i !== index && p.name.toLowerCase() === trimmed.toLowerCase())) throw new Error('Профиль с таким названием уже есть');
      profile.name = trimmed;
      return state();
    },
    DnsDeleteProfile: index => {
      calls.push({method:'DnsDeleteProfile', args:[index]});
      if (!db.profiles[index]) throw new Error('Нет такого профиля');
      if (db.profiles.length < 2) throw new Error('Нельзя удалить единственный профиль');
      db.profiles.splice(index, 1);
      // приложение возвращает state() с уже пересчитанным active
      if (db.active > index) db.active--;
      else if (db.active === index) db.active = Math.min(index, db.profiles.length - 1);
      return state();
    },
    // Один сервер из списка: успешная медиана или причина ошибки, как в commands.rs
    DnsCheckServer: async (server, protocol, address) => {
      calls.push({method:'DnsCheckServer', args:[server, protocol, address]});
      const provider = providers.find(p => p.id === server);
      if (!provider) throw new Error('Нет такого провайдера');
      if (server === 7 && !String(address || '').trim()) throw new Error('Укажи адрес сервера');
      await sleep(300);
      if (server === 2) return {id:server, name:provider.name, protocol, ok:0, failed:5, success:0, min:0, median:0, p95:0, max:0, error:'DoT dns.quad9.net: таймаут подключения'};
      const median = Math.round((18 + server * 4.3) * 10) / 10;
      return {id:server, name:provider.name, protocol, ok:10, failed:0, success:100, min:median - 5, median, p95:median + 11, max:median + 17, error:''};
    },
    DnsSetServer: async (server, protocol, address) => {
      const hold = db.holdServer;
      db.holdServer = 0;
      if (hold) await sleep(hold);
      const provider = providers.find(p => p.id === server);
      if (!provider) throw new Error('Нет такого провайдера');
      if (!provider.protocols.includes(protocol)) throw new Error('Этот провайдер не поддерживает такой протокол');
      if (server === 7 && !/^https:\/\/[^\s/]+\/\S*$/.test(address.trim())) throw new Error('Адрес DoH начинается с https://');
      calls.push({method:'DnsSetServer', args:[server, protocol, address]});
      Object.assign(active(), {server, protocol, address:server === 7 ? address.trim() : ''});
      return state();
    },
    DnsSetFilter: (index, on) => { calls.push({method:'DnsSetFilter', args:[index, on]}); active().filters[index] = on; return state(); },
    DnsSetRule: (domain, mode) => {
      if (!validDomain(domain)) throw new Error('Это не похоже на домен');
      calls.push({method:'DnsSetRule', args:[domain, mode]});
      const p = active();
      p.rules = [{domain, mode, until:mode === 2 ? Date.now() + 600000 : 0, previous:null}, ...p.rules.filter(r => r.domain !== domain)];
      p.filters[5] = true;
      return state();
    },
    DnsRemoveRule: domain => { calls.push({method:'DnsRemoveRule', args:[domain]}); active().rules = active().rules.filter(r => r.domain !== domain); return state(); },
    DnsSetLogging: on => { calls.push({method:'DnsSetLogging', args:[on]}); db.logging = on; if (!on) journal.length = 0; return state(); },
    DnsPruneRules: () => {
      calls.push({method:'DnsPruneRules'});
      // как в бэкенде: временные правила с истёкшим until удаляются
      const now = Date.now(), p = active();
      p.rules = p.rules.filter(r => !r.until || r.until > now);
      return state();
    },
    DnsSetPower: on => { calls.push({method:'DnsSetPower', args:[on]}); db.power = on; db.running = on; return state(); },
    DnsCompare: async () => {
      calls.push({method:'DnsCompare'});
      await sleep(500);
      return {requests:100, parallel:8, rows:[
        {id:0, name:'Cloudflare', protocol:'doh', ok:100, failed:0, success:100, min:11.2, median:14.4, p95:31, max:44, error:''},
        {id:1, name:'Google', protocol:'doh', ok:100, failed:0, success:100, min:14.1, median:18.3, p95:39, max:52, error:''},
        {id:3, name:'AdGuard', protocol:'doh', ok:99, failed:1, success:99, min:19.4, median:24, p95:52, max:70, error:''},
        {id:4, name:'NextDNS', protocol:'doh', ok:99, failed:1, success:99, min:20.2, median:29.1, p95:61, max:80, error:''},
        {id:6, name:'Control D', protocol:'doh', ok:100, failed:0, success:100, min:25.3, median:33.4, p95:77, max:90, error:''},
        {id:2, name:'Quad9', protocol:'dot', ok:0, failed:6, success:0, min:0, median:0, p95:0, max:0, error:'DoT dns.quad9.net: TCP 9.9.9.9:853: таймаут подключения'},
        {id:5, name:'Mullvad DNS', protocol:'doh', ok:0, failed:6, success:0, min:0, median:0, p95:0, max:0, error:'DoH doh.mullvad.net: нет ответа'}
      ]};
    }
  };
  // Приложение отвечает промисами — так же ведёт себя и стенд
  for (const name of Object.keys(api)) {
    const method = api[name];
    api[name] = (...args) => Promise.resolve().then(() => method(...args));
  }
  window.go = {main:{App:api}};
  window.fixture = {calls, db, journal, api};
})();
