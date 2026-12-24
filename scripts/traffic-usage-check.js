// Browser-only diagnostic, outside frontendDist. Load from the fixture shell.
// Сравниваемые деревья передаются явно:
//   checkUsageHistory([['before', 'http://host/old/frontend/traffic/'],
//                      ['after',  'http://host/new/frontend/traffic/']])
// или через window.usageCheckRoots. Без аргумента берётся текущее дерево
// frontend/traffic относительно document.baseURI — никаких путей конкретной машины.
window.checkUsageHistory = async roots => {
  const results = [];
  const withSlash = root => String(root).replace(/\/?$/, '/');
  roots = roots || window.usageCheckRoots || [['current', withSlash(new URL('frontend/traffic/', document.baseURI).href)]];
  for (const [label, root] of roots) {
    root = withSlash(root);
    const [html, live, usage] = await Promise.all(['usage.html', 'live.js', 'usage.js'].map(name => fetch(root + name).then(response => response.text())));
    const frame = document.createElement('iframe');
    frame.style.cssText = 'position:absolute;left:0;top:0;width:1440px;height:900px;z-index:-1';
    document.body.append(frame);
    try {
      const doc = frame.contentDocument;
      doc.open();
      doc.write(html.replace(/<script[\s\S]*?<\/script>/g, '').replace('<head>', '<head><base href="' + root + '">'));
      doc.close();
      const add = text => { const script = doc.createElement('script'); script.textContent = text; doc.body.append(script); };
      add(live);
      const instrumented = usage.replace(/\}\)\(\);\s*$/, 'window.__usageCheck={run:action=>eval(action),stats:()=>({report,chartBuckets,apps,csvText})};})();');
      const start = performance.now();
      add(instrumented);
      await Promise.resolve();
      await new Promise(requestAnimationFrame);
      const firstMs = +(performance.now() - start).toFixed(1), api = frame.contentWindow.__usageCheck;
      const actions = [];
      for (const action of [
        "period=30;source='all';activeApp='all';selectedBucket=null;render()",
        "source='direct';render()", "source='all';render()",
        "selectedDestination='Назначение не записано';renderDestinations()",
      ]) {
        const t = performance.now(); api.run(action); doc.body.offsetHeight;
        actions.push(+(performance.now() - t).toFixed(1));
      }
      const exactTotal = api.stats().report.total.down * 1e6 + api.stats().report.total.up * 1e6;
      const nodes = doc.querySelectorAll('*').length;
      const checks = [];
      const rows = window.realHistory.buckets;
      for (const days of [1, 7, 30]) for (const route of ['all', 'vpn', 'direct']) {
        api.run(`period=${days};source='${route}';activeApp='all';selectedBucket=null;render()`);
        const { report, chartBuckets } = api.stats();
        const begin = new Date(); begin.setHours(0, 0, 0, 0); begin.setDate(begin.getDate() - days + 1);
        const date = `${begin.getFullYear()}-${String(begin.getMonth() + 1).padStart(2, '0')}-${String(begin.getDate()).padStart(2, '0')}`;
        const selected = rows.filter(row => row.date >= date && (route === 'all' || row.route === route));
        const expected = selected.reduce((sum, row) => sum + row.down + row.up, 0);
        const actual = (report.total.down + report.total.up) * 1e6;
        let hoursCorrect = true;
        if (days === 1) for (const bucket of chartBuckets) {
          const expectedHour = selected.filter(row => row.hour === bucket.index).reduce((sum, row) => sum + row.down + row.up, 0);
          if (Math.abs((bucket.total.down + bucket.total.up) * 1e6 - expectedHour) > .1) hoursCorrect = false;
        }
        checks.push({ days, route, expected, actual, correct: Math.abs(expected - actual) < .1 && hoursCorrect });
      }
      results.push({ label, firstMs, actionMs: actions, exactTotal, nodes, checks });
    } finally { frame.remove(); }
  }
  window.usageBenchmark = results;
  return results;
};
