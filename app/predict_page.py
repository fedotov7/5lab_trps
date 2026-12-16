"""Страница визуализации: HTML5 Canvas без внешних библиотек."""
PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<title>Цифровой двойник SAST Analyzer</title>
<style>
body{font-family:sans-serif;max-width:860px;margin:20px auto}
input{width:90px;margin-right:14px}
canvas{border:1px solid #ccc;width:100%}
#out{font-size:20px;margin:12px 0}
</style></head><body>
<h2>Цифровой двойник: прогноз времени сканирования</h2>
<label>Правил <input id="r" type="number" value="20"></label>
<label>Строк кода <input id="l" type="number" value="500"></label>
<label>Находок <input id="f" type="number" value="25"></label>
<button onclick="run()">Прогноз</button>
<div id="out"></div>
<canvas id="c" width="840" height="460"></canvas>
<p>Серые точки: замеры с близким числом правил. Синяя линия: прогноз
модели. Красная точка: ваш запрос.</p>
<script>
async function run(){
  const rules = +r.value, lines = +l.value, found = +f.value;
  const res = await fetch('/predict', {method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({num_rules:rules, num_lines:lines,
                         num_findings:found})});
  if (!res.ok) { out.textContent = 'Ошибка ' + res.status; return; }
  const p = await res.json();
  out.textContent = 'Прогноз: ' + p.predicted_time_ms + ' мс. SLA '
    + p.sla_ms + ' мс: ' + (p.within_sla ? 'выполняется' : 'нарушается');
  const share = lines ? found / lines : 0;
  const curve = await (await fetch('/predict/curve?num_rules=' + rules
    + '&findings_share=' + share)).json();
  const all = await (await fetch('/predict/data?limit=1000')).json();
  const near = all.filter(d => Math.abs(d.num_rules - rules) <= 5);
  draw(curve, near, {x:lines, y:p.predicted_time_ms});
}
function draw(curve, data, point){
  const g = c.getContext('2d');
  g.clearRect(0, 0, c.width, c.height);
  const maxX = Math.max(1000, point.x);
  const maxY = 1.1 * Math.max(point.y, ...curve.map(d => d.y),
                              ...data.map(d => d.scan_time_ms), 1);
  const X = v => 60 + v / maxX * 750, Y = v => 420 - v / maxY * 390;
  g.fillStyle = '#000'; g.strokeStyle = '#999'; g.font = '12px sans-serif';
  g.beginPath(); g.moveTo(60, 20); g.lineTo(60, 420);
  g.lineTo(820, 420); g.stroke();
  for (let i = 0; i <= 5; i++) {
    g.fillText(Math.round(maxX*i/5), X(maxX*i/5) - 10, 438);
    g.fillText((maxY*i/5).toFixed(1), 15, Y(maxY*i/5) + 4);
  }
  g.fillText('строк кода', 400, 456); g.fillText('мс', 40, 16);
  const dot = (x, y, size, color) => { g.fillStyle = color;
    g.beginPath(); g.arc(X(x), Y(y), size, 0, 7); g.fill(); };
  data.forEach(d => dot(d.num_lines, d.scan_time_ms, 3, '#aaa'));
  g.strokeStyle = '#1565c0'; g.lineWidth = 2; g.beginPath();
  curve.forEach((d, i) => i ? g.lineTo(X(d.x), Y(d.y))
                            : g.moveTo(X(d.x), Y(d.y)));
  g.stroke(); g.lineWidth = 1;
  dot(point.x, point.y, 6, '#d32f2f');
}
run();
</script></body></html>
"""
