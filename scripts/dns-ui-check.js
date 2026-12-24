// Click-through check of the Sentor DNS tab against the IPC fixture.
// Open scripts/dns-ui-test.html?run=1 in a browser (same-origin file access):
// the report lands in #report and the page title. ?tab=N&shot=NAME only poses
// the tab for a screenshot.
(() => {
  'use strict';
  const params = new URL(location.href).searchParams;
  const frame = () => document.getElementById('screen');
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  async function wait(condition, limit = 6000) {
    const started = Date.now();
    while (!condition()) {
      if (Date.now() - started > limit) return false;
      await sleep(40);
    }
    return true;
  }
  function finish(out) {
    document.getElementById('report').textContent = out.join('\n');
    const failed = out.filter(line => line.startsWith('FAIL')).length;
    document.title = (failed ? 'FAIL ' : 'PASS ') + (out.length - failed) + '/' + out.length;
  }

  async function run() {
    if (!(await wait(() => frame().contentDocument?.querySelector('#status')?.textContent))) return finish(['FAIL вкладка не отрисовала состояние']);
    const w = frame().contentWindow, d = frame().contentDocument, calls = window.fixture.calls, out = [];
    const check = (name, ok, why) => out.push((ok ? 'PASS ' : 'FAIL ') + name + (ok || !why ? '' : ' — ' + why()));
    const last = method => calls.filter(call => call.method === method).at(-1);
    const text = selector => (d.querySelector(selector)?.textContent || '').replace(/\s+/g, ' ').trim();
    const count = method => calls.filter(call => call.method === method).length;
    const click = async selector => {
      const element = d.querySelector(selector);
      if (!element) throw new Error('нет элемента ' + selector);
      element.click();
      await sleep(100);
    };
    const submit = async selector => { d.querySelector(selector).requestSubmit(); await sleep(140); };
    const type = (selector, value) => {
      const element = d.querySelector(selector);
      element.value = value;
      element.dispatchEvent(new w.Event('input', { bubbles: true }));
    };
    // Что показывал элемент за отрезок времени: последовательность различных значений
    const watch = async (selector, ms = 700) => {
      const seen = [];
      for (let left = ms; left > 0; left -= 25) {
        const value = text(selector);
        if (seen.at(-1) !== value) seen.push(value);
        await sleep(25);
      }
      return seen;
    };
    const step = async (name, body) => {
      try { await body(); } catch (error) { out.push('FAIL ' + name + ' — ' + (error.message || error)); console.error(error); }
    };

    await step('обзор', async () => {
      check('заголовок', text('h1') === 'DNS');
      check('нет боковой панели и кнопок макета', !d.querySelector('.rail,.demo,#theme,noscript'));
      check('статус защиты', text('#status') === 'Защита активна');
      check('четыре вкладки', [...d.querySelectorAll('#tabs .tab')].map(tab => tab.textContent.trim()).join('|') === 'Обзор|Серверы|Фильтры|Журнал');
      check('три метрики с числами', d.querySelectorAll('#stats .metric').length === 3 && /\d/.test(text('#stats .number')));
      check('график нарисован по данным приложения', d.querySelectorAll('#chart path').length > 8 && last('DnsChart')?.args[0] === '24h');
      check('провайдер и протокол в герое', /Cloudflare/.test(text('#connection')) && /DNS-over-HTTPS/.test(text('#connection')) && /42\s*мс/.test(text('#connection')));
      check('профиль в шапке', text('#profile b') === 'Privacy');
      const charts = count('DnsChart');
      await click('#period button[data-i="2"]');
      check('период запрашивает свой график', count('DnsChart') === charts + 1 && last('DnsChart').args[0] === '7d' && d.querySelectorAll('#period [aria-pressed=true]').length === 1);
      check('ось графика подписана днями', /\d+ [а-я]{3}/.test(text('#chart')));
      await click('#legend button[data-i="1"]');
      check('легенда скрывает линию', d.querySelector('#legend button[data-i="1"]').getAttribute('aria-pressed') === 'false');
    });

    await step('серверы', async () => {
      await click('#tabs .tab[data-i="1"]');
      check('восемь серверов', d.querySelectorAll('.server').length === 8);
      check('выбранный отмечен', text('.server.picked strong') === 'Cloudflare' && text('.server.picked .chip.selected') === 'DOH');
      check('заголовок называет профиль', /для профиля Privacy/.test(text('.section-head .sub')));
      await click('.server[data-i="3"]');
      check('диалог протокола', d.querySelector('#modal').open && d.querySelectorAll('#protocol option').length === 3 && text('#proto-note') === 'DNS-запросы передаются по защищённому соединению HTTPS.');
      d.querySelector('#protocol').value = 'dot';
      d.querySelector('#protocol').dispatchEvent(new w.Event('change'));
      d.querySelector('#server-form').requestSubmit();
      const seen = await watch('.server.picked strong', 2600);
      check('протокол применён через DnsSetServer', JSON.stringify(last('DnsSetServer')?.args) === '[3,"dot",""]');
      check('выбор виден в списке сразу и не мигает', !d.querySelector('#modal').open && seen.at(-1) === 'AdGuard' && seen.indexOf('AdGuard') === seen.length - 1 && text('.server.picked .chip.selected') === 'DOT' && text('#toast') === 'Выбран AdGuard · DOT', () => seen.join(' → ') + ' | ' + text('.server.picked .chip.selected'));
      await click('.server[data-i="5"]');
      check('без обычного DNS остаются DoH и DoT', [...d.querySelectorAll('#protocol option')].map(option => option.value).join('|') === 'doh|dot');
      await click('#modal [data-action="close"]');
      await click('.server[data-i="7"]');
      d.querySelector('#protocol').value = 'doh';
      d.querySelector('#protocol').dispatchEvent(new w.Event('change'));
      type('#address', 'http://dns.example/q');
      const before = count('DnsSetServer');
      await submit('#server-form');
      check('неверный адрес своего DNS — ошибка в диалоге, конфиг не тронут', d.querySelector('#modal').open && /https/.test(text('#form-error')) && count('DnsSetServer') === before && window.fixture.db.profiles[0].server === 3, () => [d.querySelector('#modal')?.open, text('#form-error'), count('DnsSetServer') - before, window.fixture.db.profiles[0].server].join(' | '));
      // Приложение проверяет новый сервер, прежде чем ответить: пока оно занято, кнопка говорит об этом
      const applyButton = '#server-form [type=submit]';
      window.fixture.db.holdServer = 600;
      type('#address', 'http://dns.example/q');
      d.querySelector('#server-form').requestSubmit();
      await sleep(120);
      check('пока адрес проверяется — кнопка занята, говорит об этом, старая ошибка стёрта', d.querySelector(applyButton).disabled && text(applyButton).includes('Проверяем сервер') && !text('#form-error'),
        () => [d.querySelector(applyButton)?.disabled, text(applyButton), text('#form-error')].join(' | '));
      await wait(() => text('#form-error'));
      check('после ошибки кнопка снова готова', !d.querySelector(applyButton).disabled && text(applyButton).includes('Применить') && /https/.test(text('#form-error')) && count('DnsSetServer') === before && window.fixture.db.profiles[0].server === 3,
        () => [d.querySelector(applyButton)?.disabled, text(applyButton), text('#form-error'), count('DnsSetServer') - before, window.fixture.db.profiles[0].server].join(' | '));
      // Верный адрес: пока идёт проверка, повторная отправка (Enter) не уходит в приложение
      window.fixture.db.holdServer = 600;
      type('#address', 'https://dns.example/dns-query');
      const sent = count('DnsSetServer');
      d.querySelector('#server-form').requestSubmit();
      await sleep(120);
      d.querySelector('#address').dispatchEvent(new w.KeyboardEvent('keydown', {key:'Enter', bubbles:true}));
      d.querySelector('#server-form').requestSubmit();
      await wait(() => !d.querySelector('#modal').open);
      await sleep(150);
      check('верный адрес принят — и один раз, сколько бы ни нажимали Enter во время проверки', JSON.stringify(last('DnsSetServer')?.args) === '[7,"doh","https://dns.example/dns-query"]' && count('DnsSetServer') === sent + 1 && text('.server.picked strong') === 'Свой DNS',
        () => [JSON.stringify(last('DnsSetServer')?.args), d.querySelector('#modal')?.open, text('#form-error'), count('DnsSetServer') - sent, text('.server.picked strong')].join(' | '));
      check('адрес не отображается списком доменов', !/example/.test(text('.server-grid')));
    });

    await step('сравнение', async () => {
      await click('.section-head [data-action="compare"]');
      check('пока идёт замер — индикатор', d.querySelector('#modal').open && d.querySelector('#modal .progress.loop'));
      await wait(() => d.querySelectorAll('#modal .rank:not(.head-row)').length === 7, 4000);
      check('семь провайдеров в таблице', d.querySelectorAll('#modal .rank:not(.head-row)').length === 7);
      check('лучший отмечен и первым', d.querySelector('#modal .rank.best b')?.textContent === 'Cloudflare' && d.querySelector('#modal .rank:not(.head-row)') === d.querySelector('#modal .rank.best'));
      check('не ответившие — с причиной', /Mullvad DNS: DoH doh\.mullvad\.net: нет ответа/.test(text('#modal')));
      check('у не ответивших нет задержки', [...d.querySelectorAll('#modal .rank:not(.head-row)')].some(row => /Mullvad DNS/.test(row.textContent) && /—/.test(row.textContent)));
      await click('#modal [data-action="best"]');
      check('применить лучший', JSON.stringify(last('DnsSetServer')?.args) === '[0,"doh",""]' && !d.querySelector('#modal').open);
      check('задержки из замера — в списке серверов', /мс/.test(text('.server[data-i="0"] .delay')) && !/мс/.test(text('.server[data-i="5"] .delay')));
      await click('.section-head [data-action="compare"]');
      await wait(() => d.querySelectorAll('#modal .rank:not(.head-row)').length === 7, 4000);
      await click('#modal [data-action="close"]');
      check('диалог закрывается', !d.querySelector('#modal').open);
    });

    await step('фильтры', async () => {
      await click('#tabs .tab[data-i="2"]');
      check('шесть категорий и «Блокировать всегда»', d.querySelectorAll('.categories .setting-row').length === 7 && /Блокировать всегда/.test(text('.categories .setting-row:last-child')));
      check('счётчик категорий', text('#counter') === 'Включено 5 из 6');
      check('источник и размер списка', /HaGeZi Multi PRO/.test(text('.categories .setting-row:nth-child(2) .list-label')) && /236/.test(text('.categories .setting-row:nth-child(2) .list-label')));
      check('число доменов «Блокировать всегда»', text('.categories .setting-row:last-child .list-label') === '3');
      await click('.categories .setting-row:nth-child(5) [data-action="filter"]');
      check('категория включается', JSON.stringify(last('DnsSetFilter')?.args) === '[4,true]' && text('#counter') === 'Включено 6 из 6' && d.querySelector('.categories .setting-row:nth-child(5)').dataset.enabled === 'true');
      await click('.categories .setting-row:nth-child(1) [data-action="filter"]');
      check('категория выключается', JSON.stringify(last('DnsSetFilter')?.args) === '[0,false]' && text('#counter') === 'Включено 5 из 6' && !/177/.test(text('.categories .setting-row:nth-child(1) .list-label')));
    });

    await step('правила', async () => {
      await click('.section-head [data-action="rules"]');
      check('диалог правил пуст', d.querySelector('#modal').open && /Пока нет своих правил/.test(text('#modal')));
      type('#domain', 'ads.example.com');
      await submit('#rule-form');
      check('правило добавлено', text('#modal .rule-items b') === 'ads.example.com' && JSON.stringify(last('DnsSetRule')?.args) === '["ads.example.com",0]' && text('#rules-count') === '1');
      type('#domain', 'My-Site.Example.');
      d.querySelector('#rule-form').elements.mode.value = '1';
      await submit('#rule-form');
      check('домен с дефисом приводится к нижнему регистру', [...d.querySelectorAll('#modal .rule-items b')].map(b => b.textContent).join('|') === 'my-site.example|ads.example.com');
      type('#domain', 'не домен');
      const before = count('DnsSetRule');
      await submit('#rule-form');
      check('не-домен не уходит в приложение', count('DnsSetRule') === before && d.querySelectorAll('#modal .rule-items b').length === 2);
      type('#domain', '');
      check('пустой домен не уходит, а своё правило уже включает категорию', count('DnsSetRule') === before && window.fixture.db.profiles[0].filters[5] === true);
      await click('#modal .rule-items [data-action="removeRule"]');
      check('правило удаляется по домену', JSON.stringify(last('DnsRemoveRule')?.args) === '["my-site.example"]' && d.querySelectorAll('#modal .rule-items b').length === 1);
      await click('#modal [data-action="close"]');
    });

    await step('журнал', async () => {
      await click('#tabs .tab[data-i="3"]');
      check('записи журнала', d.querySelectorAll('#records .record').length === 8);
      check('новые сверху', text('#records .record .domain').startsWith('alias.example.net'));
      check('домен со своим правилом отмечен', !!d.querySelector('#records .record .domain .ico'));
      await click('.journal-tools .segment button[data-i="2"]');
      check('фильтр «Заблокировано»', d.querySelectorAll('#records .record').length === 4 && d.querySelectorAll('#records .result.red').length === 4);
      await click('.journal-tools .segment button[data-i="1"]');
      check('фильтр «Разрешено»', d.querySelectorAll('#records .record').length === 4 && d.querySelectorAll('#records .result.green').length === 4);
      type('#domain-search', 'github');
      await sleep(60);
      check('поиск по домену', d.querySelectorAll('#records .record').length === 1 && /api\.github\.com/.test(text('#records')));
      type('#domain-search', 'ничего-такого');
      await sleep(60);
      check('нет совпадений — сброс', d.querySelectorAll('#records .record').length === 0 && /Совпадений нет/.test(text('#records')));
      await click('#records [data-action="clear"]');
      check('сброс фильтров', d.querySelectorAll('#records .record').length === 8 && d.querySelector('#domain-search').value === '');
      type('#domain-search', 'alias.example');
      await sleep(60);
      await click('#records .record');
      check('карточка запроса с CNAME', text('#modal-title') === 'alias.example.net' && /Заблокировано/.test(text('#modal .details')) && /CNAME → bad\.target\.example/.test(text('#modal .details')) && /Блокировать всегда/.test(text('#modal .details')));
      await click('#modal [data-action="close"]');
      type('#domain-search', 'ads.example.com');
      await sleep(60);
      await click('#records .record');
      check('причина — категория и источник', /Реклама/.test(text('#modal .details')) && /HaGeZi Multi NORMAL/.test(text('#modal .details')) && /Моё правило\s*Разрешено/.test(text('#modal .details')), () => text('#modal .details'));
      await click('#modal [data-action="rule"][data-mode="2"]');
      check('временное разрешение из карточки', JSON.stringify(last('DnsSetRule')?.args) === '["ads.example.com",2]' && /разрешён на 10 минут/.test(text('#toast')));
      await click('.control [data-action="logging"]');
      check('запись выключена — экран заглушки', !!d.querySelector('.empty-screen') && JSON.stringify(last('DnsSetLogging')?.args) === '[false]');
      await click('.empty-screen [data-action="logging"]');
      check('запись включена обратно и начинается с пустого журнала', !!d.querySelector('#records') && d.querySelectorAll('#records .record').length === 0 && /Совпадений нет/.test(text('#records')), () => text('#records').slice(0, 80));
    });

    await step('профили', async () => {
      await click('#profile');
      check('пять профилей', d.querySelectorAll('#modal .profile-option').length === 5 && text('#modal .profile-option.picked b') === 'Privacy');
      check('без привязок к Browser и Hotspot', !/Browser|Hotspot/.test(text('#modal')));
      await click('#modal [data-action="newProfile"]');
      type('#name', 'gaming');
      const before = count('DnsCreateProfile');
      await submit('#new-form');
      check('дубликат названия отклонён', count('DnsCreateProfile') === before);
      type('#name', 'Работа');
      await submit('#new-form');
      check('новый профиль создан и выбран', JSON.stringify(last('DnsCreateProfile')?.args) === '["Работа"]' && text('#profile b') === 'Работа' && !d.querySelector('#modal').open, () => [JSON.stringify(last('DnsCreateProfile')?.args), d.querySelector('#modal')?.open, text('#form-error'), d.querySelector('#name')?.validationMessage, text('#profile b')].join(' | '));
      await click('#profile');
      check('новый профиль в списке, настройки скопированы', d.querySelectorAll('#modal .profile-option').length === 6 && text('#modal .profile-option[data-i="5"] .sub') === 'Пользовательские настройки', () => text('#modal').slice(0, 200));
      await click('#modal .profile-option[data-i="1"]');
      check('выбор профиля', JSON.stringify(last('DnsSelectProfile')?.args) === '[1]' && text('#profile b') === 'Gaming');
    });

    await step('тумблер и внешние изменения', async () => {
      await click('#tabs .tab[data-i="0"]');
      check('профиль сменил сервер в герое', /Google|Cloudflare|AdGuard/.test(text('#connection')) && /Обычный DNS/.test(text('#connection')));
      await click('.power');
      check('защита выключается', JSON.stringify(last('DnsSetPower')?.args) === '[false]' && text('#status') === 'Защита выключена' && d.querySelector('.power').getAttribute('aria-checked') === 'false' && d.querySelector('.hero').classList.contains('off'));
      check('без защиты задержка неизвестна', /—/.test(text('#connection')));
      await click('.power');
      check('защита включается', JSON.stringify(last('DnsSetPower')?.args) === '[true]' && text('#status') === 'Защита активна');
      const db = window.fixture.db;
      Object.assign(db.link, { mode: 'degraded', upstream: 'dns:Cloudflare', ms: 180 });
      db.vpn = true;
      await sleep(2400);
      check('предупреждение о резервном DNS после опроса', !!d.querySelector('.hero-note.warn') && /Выбранный DNS-сервер не отвечает — запросы идут через резервный сервер dns:Cloudflare\./.test(text('.hero-note.warn')) && /180\s*мс/.test(text('#connection')), () => text('.hero-note') + ' | ' + text('#connection'));
      check('заметка про VPN', /DNS идёт через VPN/.test(text('#connection')));
      Object.assign(db.link, { mode: 'plain' });
      await sleep(2400);
      check('предупреждение уходит, когда канал восстановился', !d.querySelector('.hero-note.warn'));
      db.power = true; db.running = false;
      await sleep(2400);
      check('защита запускается', text('#status') === 'Защита запускается…' && /запускается/i.test(text('.hero-note')));
      // попытка кончилась неудачей: приложение присылает причину, «запускается» уходить должно
      db.error = '❌ DNS-резолвер не запустился — порт 53 на 127.0.0.1 и [::1] занят другим процессом';
      await sleep(2400);
      check('неудачный запуск объяснён вместо вечного «запускается»', text('#status') === 'Защита не запущена' && !!d.querySelector('.hero-note.warn') && /занят другим процессом/.test(text('.hero-note.warn')) && !/запускается/i.test(text('#status') + text('.hero-note')), () => text('#status') + ' | ' + text('.hero-note'));
      // резолвер жив, а DNS адаптера смотрит мимо него: защита ничего не перехватывает
      db.running = true; db.error = null; db.unswitched = 'DNS адаптеров не переключён: «Ethernet 3» — 192.168.42.129';
      await sleep(2400);
      check('резолвер без переключённого DNS не выдаёт себя за защиту', text('#status') === 'Защита не действует' && !!d.querySelector('.hero-note.warn') && /«Ethernet 3» — 192\.168\.42\.129/.test(text('.hero-note.warn')) && /Выключите и включите защиту ещё раз/.test(text('.hero-note.warn')), () => text('#status') + ' | ' + text('.hero-note'));
      db.unswitched = null;
      await sleep(2400);
      check('переключённый DNS возвращает «Защита активна»', text('#status') === 'Защита активна' && !d.querySelector('.hero-note.warn'));
      db.power = false;
      await sleep(2400);
      check('выключенная защита не показывает ошибку запуска', text('#status') === 'Защита выключена' && !d.querySelector('.hero-note.warn'));
    });
    finish(out);
  }

  // Поза для скриншота: вкладка и, по имени, открытый диалог
  async function pose() {
    await wait(() => frame().contentDocument?.querySelector('#status')?.textContent);
    const d = frame().contentDocument;
    const tab = params.get('tab');
    if (tab !== null) d.querySelector('#tabs .tab[data-i="' + tab + '"]').click();
    await sleep(250);
    const shots = {
      compare: ['.section-head [data-action="compare"]', 900],
      server: ['.server[data-i="7"]', 100],
      rules: ['.section-head [data-action="rules"]', 100],
      record: ['#records .record:nth-child(8)', 100],
      profiles: ['#profile', 100],
      off: ['.power', 300],
      journalOff: ['.control [data-action="logging"]', 200],
      newProfile: ['#profile', 100]
    };
    const shot = params.get('shot');
    if (shot && shots[shot]) {
      d.querySelector(shots[shot][0]).click();
      await sleep(shots[shot][1]);
      if (shot === 'newProfile') { d.querySelector('#modal [data-action="newProfile"]').click(); await sleep(100); }
    }
  }

  window.DnsUiCheck = { run, pose };
  const start = () => (params.has('run') ? run() : pose());
  if (frame().contentDocument?.readyState === 'complete' && frame().contentDocument.querySelector('#status')) start();
  else frame().addEventListener('load', () => start());
})();
