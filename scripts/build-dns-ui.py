"""Build the Sentor DNS tab from the approved, immutable design reference.

design/dns/Sentor-DNS.html supplies the markup, CSS and the presentation
functions (tabs, dialogs, chart, sparklines). Blocks in frontend/dns/source/
dns.js replace the example data and everything that read it with calls to the
application. The generated tab contains no demo values. Run with Python 3
from any directory: the result is frontend/dns/dns.html + dns.js.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
DESIGN = ROOT / 'design' / 'dns' / 'Sentor-DNS.html'
OUT = ROOT / 'frontend' / 'dns'
SOURCE = OUT / 'source' / 'dns.js'

# Стилизованные строки состояния прямо в «герое» и мелочи, которых в макете нет
EXTRA_CSS = """
/* Вкладка приложения: без боковой панели, кнопок «Демо» и темы из макета */
:root {--railWidth:0px}
.connection {flex-wrap:wrap; row-gap:10px}
.conn-note b {color:var(--secondary)}
.conn-note .ico {color:var(--accent)}
.hero-note {display:flex; align-items:flex-start; gap:8px; margin-top:12px; font-size:13px; color:var(--text); max-width:60ch}
.hero-note .ico {color:var(--green); margin-top:1px}
.hero-note.warn .ico {color:var(--pink)}
#toast.error {border-color:var(--pink); color:var(--pink)}
.progress.loop span {animation:progress 1.1s infinite ease-in-out}
.form-error {margin-top:12px}
.form-error:empty {display:none}
.rank-errors {margin-top:8px; display:grid; gap:4px}
.rank-errors p {margin:0}
.list-label.loading {color:var(--accent)}
"""


def top_level(script):
    """Top-level statements of the design script: each one starts at column 0."""
    chunks, current = [], []
    for line in script.split('\n'):
        if line[:1] not in ('', ' ', '\t') and line[0] not in '})]':
            if current:
                chunks.append('\n'.join(current).rstrip('\n'))
            current = [line]
        else:
            current.append(line)
    if current:
        chunks.append('\n'.join(current).rstrip('\n'))
    return chunks


def name_of(chunk):
    first = chunk.split('\n', 1)[0]
    match = re.match(r"(?:async )?function (\w+)\(", first) or re.match(r"(?:const|let|var) (\w+)\s*=", first)
    if match:
        return match[1]
    match = re.match(r"\$\('#([\w-]+)'\)", first)
    return 'element-' + match[1] if match else None


def block(override, kind, name=None):
    label = kind if name is None else kind + ' ' + name
    match = re.search(r'/\* @' + re.escape(label) + r' \*/(.*?)/\* @end \*/', override, re.S)
    if not match:
        raise ValueError('Missing block in the override: ' + label)
    return match[1].strip('\n')


document = DESIGN.read_text(encoding='utf-8-sig')
override = SOURCE.read_text(encoding='utf-8')
style = document.split('<style>', 1)[1].split('</style>', 1)[0]
body = document.split('<body>', 1)[1].split('<script>', 1)[0].rstrip()
script = document.split('<script>', 1)[1].split('</script>', 1)[0].replace('\r\n', '\n')

chunks = top_level(script)
names = [name_of(chunk) for chunk in chunks]
drops = set()
for match in re.finditer(r'/\* @drop ([\w-]+(?:\s+[\w-]+)*) \*/', override):
    drops.update(match[1].split())
replacements = {}
for match in re.finditer(r'/\* @replace ([\w-]+) \*/(.*?)/\* @end \*/', override, re.S):
    replacements[match[1]] = match[2].strip('\n')

# Every named block must point at exactly one statement of the design, and the
# example data is replaced by exactly one block.
for wanted in sorted(drops | replacements.keys()):
    if names.count(wanted) != 1:
        raise ValueError(f'Design statement {wanted!r} found {names.count(wanted)} times')
for gone in ('servers', 'categories', 'profiles', 'historyRows', 'samples'):
    if gone not in drops:
        raise ValueError('Example data of the design must be dropped: ' + gone)
# The design ends with the first render(); the tab starts with its own init block.
if chunks[-1].strip() != 'render();':
    raise ValueError('Design script no longer ends with render()')
kept = []
data = block(override, 'data')
for chunk, name in zip(chunks, names):
    if name is None:
        # unnamed statements stay as they are, except the demo comments and render()
        if not chunk.startswith('//') and chunk.strip() != 'render();':
            kept.append(chunk)
        continue
    if name in drops:
        continue
    kept.append(replacements[name] if name in replacements else chunk)
    # The data block takes the place of the design's example tables.
    if name == 'protocols':
        kept.append(data)
kept.append(block(override, 'init'))
script = '(() => {\n' + '\n\n'.join(chunk.strip('\n') for chunk in kept) + '\n})();\n'

# Standalone page of the design: no rail, no demo/theme buttons, no own CSP.
body = re.sub(r'<aside class="rail".*?</aside>\n', '', body, flags=re.S)
body = re.sub(r'<button class="demo".*?</button>', '', body)
body = re.sub(r'<button class="btn square" id="theme".*?</button>', '', body)
body = re.sub(r'<noscript>.*?</noscript>\n', '', body)
for leftover in ('class="rail"', 'class="demo"', 'id="theme"', 'rail-links'):
    if leftover in body:
        raise ValueError('Design markup left a standalone-only element: ' + leftover)

html = f"""<!doctype html>
<html lang="ru" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light">
  <title>Sentor — DNS</title>
  <style>{style}{EXTRA_CSS}</style>
</head>
{body}
  <script src="../traffic/live.js"></script>
  <script src="./dns.js"></script>
</body>
</html>
"""
OUT.mkdir(parents=True, exist_ok=True)
(OUT / 'dns.html').write_text(html, encoding='utf-8', newline='\n')
(OUT / 'dns.js').write_text(script, encoding='utf-8', newline='\n')
print('dns.html and dns.js built from', DESIGN.name, f'({len(kept)} blocks, {len(script)} bytes of script)')
