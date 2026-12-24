/* Shared bridge for the four traffic screens. No synthetic data is generated. */
window.TrafficLive = (() => {
  'use strict';
  const escape = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const key = value => String(value || '').split(/[\\/]/).pop().trim().replace(/\.exe$/i, '').toLocaleLowerCase('ru-RU');
  const id = name => 'a-' + [...new TextEncoder().encode(key(name))].map(x => x.toString(16).padStart(2, '0')).join('');
  const registry = new Map();
  const stateKey = 'sentor-traffic-v2-';
  const numberFormats = new Map();
  function number(value, digits = 1) {
    let formatter = numberFormats.get(digits);
    if (!formatter) { formatter = new Intl.NumberFormat('ru-RU', { minimumFractionDigits: digits, maximumFractionDigits: digits }); numberFormats.set(digits, formatter); }
    return formatter.format(value);
  }
  let busy = false, holdUntil = 0, settingsBusy = false, lastStatus = '', iconsBusy = false;
  const iconsAsked = new Set();
  // btoa поверх String.fromCharCode(...bytes) падает с RangeError на больших
  // иконках (лимит аргументов) — кодируем кусками.
  function base64(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(binary);
  }
  async function icons() {
    if (iconsBusy) return false;
    const paths = [...registry.values()].map(a => a.path).filter(p => p && !iconsAsked.has(p)).slice(0,12);
    if (!paths.length) return false;
    iconsBusy = true; paths.forEach(p => iconsAsked.add(p));
    try {
      const result = await call('TrafficIcons',paths);
      for (const application of registry.values()) {
        const bytes = result?.[application.path];
        if (Array.isArray(bytes) && bytes.length) application.letter = `<img alt="" src="data:image/png;base64,${base64(Uint8Array.from(bytes))}">`;
      }
      return true;
    } catch (error) {
      // неудачный запрос не должен навсегда «занимать» путь: иначе иконка не
      // запросится никогда
      paths.forEach(p => iconsAsked.delete(p));
      console.warn('Иконки приложений недоступны:', error);
      return false;
    } finally { iconsBusy = false; }
  }
  const routes = { all: 'Вся система', vpn: 'VPN', direct: 'Напрямую', unknown: 'Не определён' };
  function load(view) {
    try {
      // в хранилище может лежать "null"/массив/число от старой версии
      const value = JSON.parse(localStorage.getItem(stateKey + view) || sessionStorage.getItem(stateKey + view) || '{}');
      return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    } catch { return {}; }
  }
  function save(view, state) {
    try { localStorage.setItem(stateKey + view, JSON.stringify(state)); }
    catch (error) { console.warn('Не удалось сохранить состояние вкладки:', error); }
  }
  async function call(method, ...args) {
    const app = window.__SENTOR_TEST_API__ || window.parent?.go?.main?.App || window.go?.main?.App;
    if (typeof app?.[method] !== 'function') throw new Error('Нет связи с Sentor. Открой раздел «Трафик» в приложении.');
    return app[method](...args);
  }
  function status(text, error = false) {
    let element = document.getElementById('live-status');
    if (!element) { element = document.createElement('div'); element.id = 'live-status'; element.setAttribute('role', 'status'); document.querySelector('.topbar')?.after(element); }
    element.textContent = text; element.classList.toggle('error', error); lastStatus = text;
  }
  function app(name, details = {}) {
    const appId = id(name);
    let value = registry.get(appId);
    if (!value) {
      let hash = 0; for (const c of appId) hash = (hash * 31 + c.charCodeAt(0)) | 0;
      const hue = Math.abs(hash) % 360;
      value = { id: appId, name: name || 'Процесс не определён', title: name || 'Процесс не определён',
        color: `hsl(${hue} 57% 66%)`, letter: escape((name || '?')[0].toUpperCase()), icon: 'live', subtitle: '',
        pid: 0, path: '', host: '', hosts: [], protocol: 'TCP / UDP', route: 'Не определён' };
      registry.set(appId, value);
    }
    for (const [field, detail] of Object.entries(details)) {
      if (detail !== '' && detail !== 0 && detail !== null && detail !== undefined) value[field] = detail;
    }
    value.subtitle = value.path || (value.pid ? `PID ${value.pid}` : 'Сетевое приложение');
    return value;
  }
  function apps(names, allowEmpty = true, prune = names.length > 0) {
    for (const item of names) { if (typeof item === 'string') app(item); else if (item?.app || item?.name) app(item.app || item.name, { path: item.path || '', pid: item.pid || 0, host: item.host || item.domain || '' }); }
    // Реестр живёт всю страницу: при большом числе приложений оставляем только
    // те, что есть в этом снимке, и забываем уже неактуальные пути иконок.
    // Пустой список по умолчанию НЕ считается полным снимком: вызывающий код
    // нередко просит apps([]) просто чтобы получить текущий реестр, и раньше
    // это стирало все приложения (>200). Полный снимок, даже пустой, передаётся
    // явно третьим аргументом (prune=true).
    if (prune && registry.size > 200) {
      const present = new Set();
      for (const item of names) {
        if (typeof item === 'string') present.add(id(item));
        else if (item?.app || item?.name) present.add(id(item.app || item.name));
      }
      for (const appId of [...registry.keys()]) if (!present.has(appId)) registry.delete(appId);
      const paths = new Set([...registry.values()].map(a => a.path).filter(Boolean));
      for (const path of [...iconsAsked]) if (!paths.has(path)) iconsAsked.delete(path);
    }
    const result = [...registry.values()].sort((a,b) => a.name.localeCompare(b.name, 'ru'));
    if (!result.length && allowEmpty) return [app('Нет данных', { placeholder: true, title: 'Ожидание трафика' })];
    return result.filter(a => !a.placeholder || registry.size === 1);
  }
  function visible() {
    if (document.hidden) return false;
    try { if (window.frameElement?.closest('section')?.hidden) return false; } catch {}
    return true;
  }
  function poll(callback, interval = 1500) {
    let stopped = false;
    const tick = async () => {
      if (busy || stopped || !visible()) return;
      busy = true;
      try { await callback(); } catch (error) { status('Обновление недоступно: ' + String(error) + ' · Показаны последние полученные данные.', true); }
      finally { busy = false; }
    };
    const timer = setInterval(tick, interval);
    window.addEventListener('pagehide', () => { stopped = true; clearInterval(timer); });
    document.addEventListener('visibilitychange', tick);
    try { const section = window.frameElement?.closest('section'); if (section) new MutationObserver(tick).observe(section, { attributes: true, attributeFilter: ['hidden'] }); } catch {}
    tick(); return tick;
  }
  function syncRows(body, html) {
    const template = document.createElement('template'); template.innerHTML = `<table><tbody>${html}</tbody></table>`;
    const incoming = [...template.content.querySelector('tbody').children];
    const rowKey = row => row.dataset.connection ? 'c:' + row.dataset.connection : row.id || 'r:' + row.dataset.request;
    const existing = new Map([...body.children].map(row => [rowKey(row), row]));
    const wanted = new Set(incoming.map(rowKey));
    for (const row of [...body.children]) if (!wanted.has(rowKey(row))) row.remove();
    let next = body.firstElementChild;
    for (const fresh of incoming) {
      let row = existing.get(rowKey(fresh));
      if (!row) row = fresh;
      else {
        for (const attribute of [...row.attributes]) if (!fresh.hasAttribute(attribute.name)) row.removeAttribute(attribute.name);
        for (const attribute of fresh.attributes) row.setAttribute(attribute.name, attribute.value);
        if (row.innerHTML !== fresh.innerHTML) {
          if (row.children.length === fresh.children.length) [...row.children].forEach((cell, i) => {
            if (cell.innerHTML !== fresh.children[i].innerHTML) cell.innerHTML = fresh.children[i].innerHTML;
            for (const attr of fresh.children[i].attributes) cell.setAttribute(attr.name, attr.value);
          }); else row.innerHTML = fresh.innerHTML;
        }
      }
      if (row === next) next = next.nextElementSibling; else body.insertBefore(row, next);
    }
  }
  function sync(container, html) {
    const template = document.createElement('template'); template.innerHTML = html;
    const nodeKey = node => node.nodeType === 1 ? node.id || ['connection','request','event','app','toggle','edit','test','bucket','host','destination'].map(k => node.hasAttribute('data-'+k) ? k+':'+node.getAttribute('data-'+k) : '').find(Boolean) || '' : '';
    const matches = (a,b) => a && a.nodeType === b.nodeType && a.nodeName === b.nodeName && nodeKey(a) === nodeKey(b);
    function children(target, incoming) {
      let current = target.firstChild;
      let keyed;
      for (const desired of [...incoming.childNodes]) {
        let node = current;
        if (!matches(node, desired)) {
          if (nodeKey(desired) && !keyed) keyed = new Map([...target.childNodes].filter(n => nodeKey(n)).map(n => [nodeKey(n), n]));
          node = keyed?.get(nodeKey(desired));
          if (node && !matches(node, desired)) node = null;
          if (!node) node = desired.cloneNode(true);
          target.insertBefore(node, current);
        }
        if (node.nodeType === 1) {
          for (const attr of [...node.attributes]) if (!desired.hasAttribute(attr.name)) node.removeAttribute(attr.name);
          for (const attr of desired.attributes) if (node.getAttribute(attr.name) !== attr.value) node.setAttribute(attr.name,attr.value);
          children(node,desired);
        } else if (node.nodeValue !== desired.nodeValue) node.nodeValue = desired.nodeValue;
        current = node.nextSibling;
      }
      while (current) { const next = current.nextSibling; current.remove(); current = next; }
    }
    children(container,template.content);
  }
  function setup(view) {
    const names = ['Соединения', 'График', 'Использование', 'Оповещения'];
    const files = ['connections', 'graphs', 'usage', 'alerts'];
    document.querySelectorAll('.rail .rail-item').forEach((button, index) => {
      if (index > 3) return;
      button.setAttribute('role', 'button'); button.tabIndex = 0;
      button.title = names[index];
      if (button.tagName === 'A') button.setAttribute('href', `${files[index]}.html`);
      const navigate = event => { event.preventDefault(); if (files[index] !== view) location.href = `${files[index]}.html`; };
      button.addEventListener('click', navigate);
      button.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') navigate(event); });
    });
    for (const selector of ['.demo', '.demo-badge']) { const element = document.querySelector(selector); if (element) element.textContent = 'Системный мониторинг'; }
    status('Подключение к сборщику…');
    document.addEventListener('pointerdown', event => { if (event.target.closest('table')) holdUntil = Date.now() + 600; }, true);
    // The main window owns the theme, including changes while this iframe is open.
    const applyTheme = () => {
      let theme;
      try { theme = window.parent !== window ? window.parent.document.documentElement.dataset.theme : localStorage.getItem('nc_theme'); } catch {}
      document.documentElement.dataset.theme = theme === 'light' ? 'light' : 'dark';
    };
    applyTheme();
    try {
      if (window.parent !== window) {
        const observer = new MutationObserver(applyTheme);
        observer.observe(window.parent.document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
        window.addEventListener('pagehide', () => observer.disconnect(), { once: true });
      }
    } catch {}
    window.addEventListener('storage', event => { if (event.key === 'nc_theme') applyTheme(); });
    if (view === 'connections') {
      const button = document.createElement('button'); button.className = 'button'; button.textContent = 'HTTP / HTTPS'; button.id = 'capture-settings';
      button.addEventListener('click', settings); document.querySelector('.top-actions').prepend(button);
    }
  }
  let settingsTimer;
  async function settings() {
    let dialog = document.getElementById('capture-dialog');
    if (!dialog) {
      dialog = document.createElement('dialog'); dialog.id = 'capture-dialog'; dialog.className = 'capture-dialog';
      dialog.setAttribute('aria-labelledby', 'capture-title');
      dialog.innerHTML = '<div class="capture-title"><h2 id="capture-title">Наблюдение HTTP / HTTPS</h2><button class="button" data-close>Закрыть</button></div><div id="capture-content"></div>';
      document.body.append(dialog);
      dialog.addEventListener('close', () => clearInterval(settingsTimer));
      dialog.querySelector('[data-close]').onclick = () => dialog.close();
      dialog.addEventListener('click', async event => {
        const button = event.target.closest('[data-action]'); if (!button || settingsBusy) return;
        settingsBusy = true; const action = button.dataset.action;
        dialog.querySelectorAll('[data-action]').forEach(b => b.disabled = true);
        try {
          if (action === 'start') await call('HttpDebugStart');
          else if (action === 'stop') await call('HttpDebugStop');
          else if (action === 'clear') await call('HttpDebugClear');
          else if (action === 'firewall_on' || action === 'firewall_off') {
            const result = await call('HttpDebugFirewall', action === 'firewall_on');
            await renderSettings(); const target = document.getElementById('capture-error');
            if (target) target.textContent = result; else console.warn(result); return;
          }
          else await call('HttpDebugHttps', action);
          await renderSettings();
        } catch (error) {
          // renderSettings мог заменить содержимое диалога текстом ошибки
          const target = document.getElementById('capture-error');
          if (target) target.textContent = String(error); else console.warn(error);
        }
        finally { settingsBusy = false; dialog.querySelectorAll('[data-action]').forEach(b => b.disabled = false); }
      });
    }
    dialog.showModal();
    clearInterval(settingsTimer);
    settingsTimer = setInterval(() => { if (dialog.open && !settingsBusy) renderSettings(true); }, 1500);
    await renderSettings();
  }
  async function renderSettings(update = false) {
    const content = document.getElementById('capture-content');
    try {
      const st = await call('HttpDebugState'), https = st.https || {};
      if (update && settingsBusy) return;
      const phases = { running: 'Работает', disabled: 'Выключено', off: 'Выключено', error: 'Ошибка', directory: 'Подготовка', downloading: 'Загрузка движка', certificate: 'Создание сертификата', certificate_prompt: 'Ожидание установки сертификата', starting: 'Запуск', checking: 'Проверка сертификата Windows', restarting: 'Повторный запуск' };
      const signature = JSON.stringify([https, st.running, st.capture_interfaces, st.error]);
      if (update && content.dataset.signature === signature) {
        content.querySelector('#capture-count').textContent = st.requests?.length || 0;
        return;
      }
      content.dataset.signature = signature;
      const expanded = content.querySelector('details')?.open;
      const button = (action, label) => `<button class="button" data-action="${action}">${label}</button>`;
      content.innerHTML = `<p>HTTP: ${st.running ? 'Наблюдение включено' : 'Пауза'} · <span id="capture-count">${st.requests?.length || 0}</span> / ${st.limit || 500} запросов · адаптеров: ${st.capture_interfaces || 0}</p>
        <div class="capture-actions">${button(st.running ? 'stop' : 'start', st.running ? 'Пауза записи' : 'Продолжить запись')}${button('clear', 'Очистить журнал')}</div>
        <p>HTTPS: ${escape(phases[https.phase] || https.phase || 'Выключено')}${https.enabled ? ' · включать вместе с Sentor' : ''}${https.tls_failures ? ` · ошибок TLS: ${https.tls_failures}` : ''}</p>
        <div class="capture-actions">${button('enable', https.phase === 'running' ? 'HTTPS включён' : 'Включить HTTPS')}${button('disable', 'Выключить HTTPS')}${button('remove_certificate', 'Удалить сертификат')}</div>
        ${https.proxy_port ? `<p>${https.automatic ? 'Автонастройка Windows активна.' : 'Сохранены текущие настройки Windows. Для записи укажи прокси в приложении.'} HTTP-прокси для HTTPS <code>127.0.0.1:${Number(https.proxy_port)}</code></p>` : ''}
        ${https.last_tls_error && https.proxy_port ? `<p>Последняя ошибка TLS — ${escape(https.last_tls_error)}. При отказе клиента повторное подключение к этому домену проходит без расшифровки в течение 10 минут.</p>` : ''}
        <p>Sentor устанавливает локальный сертификат mitmproxy и временно включает автонастройку прокси Windows для HTTPS, если другой прокси не настроен. Открой новое соединение. Приложения со своей проверкой сертификатов или настройками сети могут пропускать захват.</p>
        <div class="capture-actions">${button(https.autostart ? 'autostart_off' : 'autostart_on', https.autostart ? 'Выключить автозапуск Sentor' : 'Запускать Sentor при входе в Windows')}</div>
        <details><summary>Пассивный HTTP и брандмауэр</summary><p>Наблюдение читает копии HTTP/1.x пакетов IPv4 и требует начало соединения. Localhost, IPv6 и HTTP/2 этим наблюдателем не разбираются. Если ответ не виден, можно разрешить входящий захват для Sentor в брандмауэре Windows.</p><div class="capture-actions">${button('firewall_on', 'Разрешить входящий захват')}${button('firewall_off', 'Убрать разрешение')}</div></details>
        <p>Тела запросов и ответов не сохраняются. Стандартные секретные заголовки скрываются. В памяти находятся последние 500 запросов; соединения сопоставляются по процессу и сетевым адресам.</p>
        <p id="capture-error" role="alert">${escape(https.error || st.error || '')}</p>`;
      if (expanded) content.querySelector('details').open = true;
    } catch (error) { delete content.dataset.signature; content.textContent = String(error); }
  }
  return { escape, key, id, app, apps, icons, number, call, poll, status, setup, syncRows, sync, load, save, routes, settings, get held() { return Date.now() < holdUntil; }, get lastStatus() { return lastStatus; } };
})();
