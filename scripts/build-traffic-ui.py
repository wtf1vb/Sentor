"""Build live screens from the four approved, immutable design references.

The design files supply markup, CSS and presentation functions. Blocks in
frontend/traffic/source/*.js replace example data and relevant functions.
Generated screens contain no mock traffic. Run with Python 3 from any directory.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'frontend' / 'traffic'
DESIGNS = dict(connections='sentor-connections-unified-concept.html',
               graphs='sentor-traffic-graphs-concept.html', usage='sentor-traffic-usage-concept.html',
               alerts='sentor-traffic-alerts-concept.html')


def _block_end(script, start):
    """Индекс сразу после парной '}' для '{' в позиции start.

    Считаем глубину скобок, пропуская строки и комментарии. Простое «первая
    строка с отступом 4 и }» могло обрезать функцию раньше, если внутри тела
    встречался такой отступ.
    """
    depth = 0
    i, n, quote = start, len(script), None
    while i < n:
        c = script[i]
        if quote:
            if c == '\\':
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in '\'"`':
            quote = c
        elif c == '/' and i + 1 < n and script[i + 1] == '/':
            j = script.find('\n', i)
            i = n if j < 0 else j
            continue
        elif c == '/' and i + 1 < n and script[i + 1] == '*':
            j = script.find('*/', i + 2)
            i = n if j < 0 else j + 2
            continue
        elif c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def function_replace(script, name, replacement):
    match = re.search(r'^    (?:async )?function ' + re.escape(name) + r'\b[^\n]*', script, re.M)
    if not match:
        raise ValueError('Missing design function: ' + name)
    brace = script.find('{', match.start(), match.end())
    if brace < 0:
        raise ValueError('Missing function body: ' + name)
    end = _block_end(script, brace)
    if end < 0:
        raise ValueError('Missing function boundary: ' + name)
    return script[:match.start()] + replacement.rstrip() + script[end:]


def replace_once(script, old, new, label=None):
    """Замена, которая падает, если образец не найден (или найден дважды)."""
    count = script.count(old)
    if count != 1:
        raise ValueError(f'Design text for {label or old[:60]!r} found {count} times')
    return script.replace(old, new)


def resub_once(script, pattern, repl, label, flags=re.M):
    result, count = re.subn(pattern, repl, script, flags=flags)
    if count != 1:
        raise ValueError(f'Design pattern for {label} matched {count} times')
    return result


def handler_replace(script, element, replacement):
    line = re.search(r"^    \$\('" + re.escape(element) + r"'\)\.addEventListener\('click',.*$", script, re.M)
    if line and line.group().rstrip().endswith('});'):
        return script[:line.start()] + replacement + script[line.end():]
    pattern = r"    \$\('" + re.escape(element) + r"'\)\.addEventListener\('click', \(\) => \{.*?^    \}\);"
    result, count = re.subn(pattern, lambda _: replacement, script, flags=re.M | re.S)
    if count != 1:
        raise ValueError('Missing click handler: ' + element)
    return result


for view, filename in DESIGNS.items():
    document = (ROOT / 'design' / 'traffic' / filename).read_text(encoding='utf-8-sig')
    override = (OUT / 'source' / (view + '.js')).read_text(encoding='utf-8')
    script = document.split('<script>', 1)[1].split('</script>', 1)[0]
    data = re.search(r'/\* @data \*/(.*?)/\* @end \*/', override, re.S).group(1)
    init = re.search(r'/\* @init \*/(.*?)/\* @end \*/', override, re.S).group(1)
    if view == 'connections':
        start = script.index('    const apps = [')
        end = script.index('    function appIcon')
        # Shared helpers originally appear between the example arrays.
        helpers = script[script.index('    const $ ='):script.index('    const appById =')]
        script = script[:start] + helpers + data + script[end:]
        script = handler_replace(script, 'pause-toggle', "    $('pause-toggle').addEventListener('click', toggleViewing);")
        script = script[:script.index("    $('stat-connections').innerHTML")] + init
        script = replace_once(script, "$('connections').innerHTML = visible.map(renderConnection).join('');", "T.syncRows($('connections'), visible.map(renderConnection).join(''));", 'connections rows')
    elif view == 'graphs':
        start = script.index('    const apps = ['); end = script.index('    const speedUnit =')
        script = script[:start] + data + script[end:]
        script = resub_once(script, r'^    buildSamples\(\); render\(\);$', lambda _: init, 'graphs init')
    elif view == 'usage':
        start = script.index('    const apps = ['); end = script.index('    function volumeParts')
        script = script[:start] + data + script[end:]
        script = replace_once(script, "dateRangeLabel(bounds.start, bounds.end) + ' 2026'", "dateRangeLabel(bounds.start, bounds.end)", 'usage date label')
        script = replace_once(script, 'Демонстрационный отчёт Sentor', 'Отчёт Sentor по системному трафику', 'usage report title')
        script = replace_once(script, 'sentor-usage-demo', 'sentor-usage', 'usage report id')
        script = replace_once(script, 'destinationsFor(bucket.stats)', 'destinationsFor(bucket.stats, bucket.bounds)', 'destinationsFor')
        script = resub_once(script, r'^    render\(\);$', lambda _: init, 'usage init')
    else:
        start = script.index('    const demoNow ='); end = script.index('    function badge')
        script = script[:start] + data + script[end:]
        script = handler_replace(script, 'mark-visible', "    $('mark-visible').addEventListener('click', markVisible);")
        script = replace_once(script, "$('rule-form').addEventListener('submit', event => {", "$('rule-form').addEventListener('submit', async event => {", 'rule form submit')
        start = script.index('      if (editingRuleId) rules[')
        end = script.index("    $('rule-list').addEventListener", start)
        script = script[:start] + "      await submitRule(rule);\n    });\n" + script[end:]
        script = replace_once(script, "if (toggle) { const rule = ruleById(toggle.dataset.toggle); rule.enabled = !rule.enabled; render(); }", "if (toggle) toggleRule(toggle.dataset.toggle);", 'rule toggle')
        script = replace_once(script, "$('pause-rules').addEventListener('click', () => { rulesPaused = !rulesPaused; render(); });", "$('pause-rules').addEventListener('click', pauseRules);", 'pause rules')
        script = resub_once(script, r'^    render\(\);$', lambda _: init, 'alerts init')
        script = script.replace("`12 декабря · ${clock(simulationTime)} · демоданные`", "`${dateLabel(Date.now())} · ${clock(Date.now())} · системный сборщик`")
        script = script.replace('`${app.name} · ${app.pid}`', '`${app.name} · ${event.pid || "—"}`')
        script = script.replace('${app.host}:443', '${escapeHtml(event.host || "Не определено")}')
        script = script.replace('${app.name} · ${app.pid}', '${escapeHtml(app.name)} · ${event.pid || "—"}')
        script = script.replace('event.occurrences.length > 1', 'event.count > 1').replace('${event.occurrences.length}', '${event.count}')
        script = script.replace('appById(event.app).host}:443', 'event.host || "назначение не записано"}')
        script = script.replace('${appById(event.app).host}', '${event.host || ""}')
        script = script.replace('`Новое соединение по маршруту «${sourceNames[rule.source]}»`', '`Соединение по маршруту «${sourceNames[rule.source]}» при включённом VPN`')
    for match in re.finditer(r'/\* @replace (\w+) \*/(.*?)/\* @end \*/', override, re.S):
        script = function_replace(script, match[1], match[2])
    script = handler_replace(script, 'theme-toggle', '')
    # Reuse Intl formatters instead of constructing thousands during a report render.
    script = re.sub(r"const number = .*?;\s*$", "const number = (value, digits = 1) => TrafficLive.number(value, digits);", script, flags=re.M)
    # Process names and host names are external data, including inside tooltips.
    escape_pattern = r'\$\{([\w.]+\.(?:name|title|host|protocol|route))\}'
    script = re.sub(escape_pattern, r'${escapeHtml(\1)}', script)
    if re.search(escape_pattern, script):
        raise ValueError('Unescaped external value interpolation left in ' + view)
    script = script.replace(' / allDown *', ' / Math.max(allDown, .000001) *').replace(' / stats[0].down *', ' / Math.max(stats[0].down, .000001) *')
    script = script.replace('демоданные', 'системные данные').replace('Демоданные', 'Системные данные')
    script = script.replace('Демонстрационный отчёт экспортирован в CSV', 'Отчёт экспортирован в CSV')
    script = script.replace('destination.apps.map(item => item.app.title)', 'destination.apps.map(item => escapeHtml(item.app.title))')
    script = script.replace('</div>`; return;', '</div>`;\n        return;')
    for element in ['app-list', 'event-feed', 'rule-list', 'event-detail', 'ranking', 'destinations', 'destination-detail', 'history-bars', 'mix-legend']:
        direct = re.compile(r"^[ \t]*\$\('" + element + r"'\)\.innerHTML = ", re.M)
        had = direct.search(script)
        script = re.sub(r"^([ \t]*)\$\('" + element + r"'\)\.innerHTML = (.*\.map\(.*=> \{[\s\S]*?^      \}\)\.join.*);$", lambda m: m[1] + "T.sync($('" + element + "'), " + m[2] + ");", script, flags=re.M)
        script = re.sub(r"^(\s*)\$\('" + element + r"'\)\.innerHTML = (.*);$", lambda m: m[1] + "T.sync($('" + element + "'), " + m[2] + ");", script, flags=re.M)
        if had and direct.search(script):
            raise ValueError(f'innerHTML for {element} was not converted to T.sync in {view}')
    script = re.sub(r'^    // (?:Автономн.*|Самостоятельный HTML.*|Никаких сетевых.*|Объёмы хранятся.*|TEST-NET.*|Все значения.*|Макет не подключается.*)\n', '', script, flags=re.M)
    # Inline presentation logic becomes an isolated file; HTML contains no data.
    script = "(() => {\n" + script + "\n})();\n"
    (OUT / (view + '.js')).write_text(script, encoding='utf-8')
    document = document.split('<script>', 1)[0] + f'<script src="./live.js"></script>\n<script src="./{view}.js"></script>\n</body>\n</html>\n'
    document = document.replace('</head>', '<link rel="stylesheet" href="./live.css">\n</head>')
    document = re.sub(r'<button\b[^>]*\bid="theme-toggle"[^>]*>.*?</button>', '', document, flags=re.S)
    if 'id="theme-toggle"' in document:
        raise ValueError('Theme toggle button was not removed from ' + view)
    if view == 'usage':
        document = document.replace('<div id="ranking"></div>', '<div id="ranking"></div><div id="ranking-pages" class="usage-pages" aria-label="Страницы приложений"></div>')
        document = document.replace('<div class="sidebar-note">', '<div id="sidebar-pages" class="usage-pages" aria-label="Страницы списка приложений"></div><div class="sidebar-note">')
    document = re.sub(r'<title>.*?</title>', f'<title>Sentor — {view}</title>', document)
    document = document.replace('HTML-макет · демоданные', 'Системный мониторинг').replace('HTML-макет', 'Sentor')
    document = document.replace('Пример статистики трафика', 'Статистика трафика')
    document = document.replace('Пример соединения', 'Соединение').replace('пример соединения', 'соединение')
    document = document.replace('Демонстрационные данные', 'Системные данные').replace('Демоданные', 'Системные данные').replace('демоданные', 'системные данные')
    for target, original in DESIGNS.items():
        document = document.replace(f'href="{original}"', f'href="./{target}.html"')
    document = document.replace('Пример статистики', 'Статистика').replace('Пример отчёта', 'Отчёт')
    document = document.replace('Приостановить просмотр демоданных', 'Приостановить обновление таблицы').replace('Пауза — пример состояния', 'Пауза просмотра · сбор продолжается')
    document = document.replace('Клик по назначению — пример связанного соединения.', 'Клик по назначению — записанный расход и маршрут.')
    document = document.replace('Системные данные · завершённые дни до 12 декабря 2026', 'Сохранённая история · местное время')
    document = document.replace('Система = VPN + напрямую', 'Маршрут учитывается, когда он определён')
    document = document.replace('«Проверить» создаёт пример события в этой ленте.', '«Проверить» показывает текущее измерение и условие правила.')
    document = document.replace('<option value="today">12 декабря</option>', '<option value="today">Сегодня</option>')
    document = document.replace('Макет соединений ↗', 'Соединения ↗').replace('Системные данные · связь с назначениями условная', 'Системные измерения · сохранение последнего часа')
    document = document.replace('Приостановить просмотр системных данных', 'Приостановить обновление таблицы')
    (OUT / (view + '.html')).write_text(document, encoding='utf-8')
    print(f'Built {view}: {len(script)} bytes of live JavaScript')
