"""简易 Web 界面：浏览器里输入 IP（或上传列表），实时查看探测进度与结果。

启动： python web.py   然后访问 http://127.0.0.1:8000
"""
import asyncio
import ipaddress
import json
import threading
import time
import uuid

from flask import Flask, Response, jsonify, render_template_string, request

from main import DEFAULT_SEMAPHORE, PORT, TIMEOUT, load_ips, scan

app = Flask(__name__)

# job_id -> {'total','done','results','alive','finished','started','error'}
JOBS: dict[str, dict] = {}


def parse_input(text: str) -> list[str]:
    """解析用户输入：每行/每逗号一个 IP、IP 段 a.b.c.d-e、或 CIDR a.b.c.d/24。"""
    ips: list[str] = []
    seen: set[str] = set()

    def add(ip):
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)

    for raw in text.replace(",", "\n").splitlines():
        item = raw.split("#", 1)[0].strip()
        if not item:
            continue
        try:
            if "/" in item:
                for ip in ipaddress.IPv4Network(item, strict=False).hosts():
                    add(str(ip))
            elif "-" in item:
                start, end = [x.strip() for x in item.split("-", 1)]
                a = ipaddress.IPv4Address(start)
                b = ipaddress.IPv4Address(end)
                if int(b) < int(a):
                    a, b = b, a
                if int(b) - int(a) > 65536:
                    raise ValueError("IP 段过大")
                for n in range(int(a), int(b) + 1):
                    add(str(ipaddress.IPv4Address(n)))
            else:
                add(str(ipaddress.IPv4Address(item)))
        except ValueError:
            raise ValueError(f"无效的 IP / 网段: {item!r}")
    return ips


def run_job(job_id: str, ips: list[str], semaphore: int, timeout: float):
    job = JOBS[job_id]

    def on_result(ip, res, done, total):
        job["done"] = done
        job["results"].append(res)
        if res["alive"]:
            job["alive"].append(ip)

    try:
        asyncio.run(scan(ips, semaphore=semaphore, timeout=timeout, on_result=on_result))
        job["finished"] = True
    except Exception as e:  # noqa: BLE001
        job["error"] = str(e)
        job["finished"] = True
    job["elapsed"] = round(time.time() - job["started"], 2)


@app.get("/")
def index():
    return render_template_string(INDEX_HTML, port=PORT)


@app.post("/api/scan")
def api_scan():
    data = request.get_json(silent=True) or {}
    text = (data.get("ips") or "").strip()
    if data.get("use_file"):
        try:
            text = "\n".join(load_ips())
        except OSError as e:
            return jsonify(error=f"读取 ipData.txt 失败: {e}"), 400
    try:
        ips = parse_input(text)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    if not ips:
        return jsonify(error="请至少输入一个 IP"), 400
    if len(ips) > 65536:
        return jsonify(error="IP 数量过多（上限 65536）"), 400

    try:
        semaphore = min(max(int(data.get("semaphore", DEFAULT_SEMAPHORE)), 1), 500)
        timeout = min(max(float(data.get("timeout", TIMEOUT)), 0.5), 30)
    except (TypeError, ValueError):
        return jsonify(error="并发数/超时参数无效"), 400

    job_id = uuid.uuid4().hex[:12]
    JOBS[job_id] = {
        "total": len(ips), "done": 0, "results": [], "alive": [],
        "finished": False, "started": time.time(), "elapsed": 0, "error": None,
    }
    threading.Thread(target=run_job, args=(job_id, ips, semaphore, timeout), daemon=True).start()
    return jsonify(job_id=job_id, total=len(ips))


@app.get("/api/status/<job_id>")
def api_status(job_id):
    job = JOBS.get(job_id)
    if not job:
        return jsonify(error="任务不存在"), 404
    return jsonify(job)


@app.get("/api/download/<job_id>")
def api_download(job_id):
    job = JOBS.get(job_id)
    if not job:
        return jsonify(error="任务不存在"), 404
    lines = [f"http://{ip}:{PORT}" for ip in job["alive"]]
    body = "\n".join(lines) + ("\n" if lines else "")
    return Response(body, mimetype="text/plain",
                    headers={"Content-Disposition": f"attachment; filename=alive_{job_id}.txt"})


INDEX_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>端口扫描工具</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --line:#334155; --text:#e2e8f0; --ok:#22c55e; --bad:#64748b; --accent:#3b82f6; }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.5 system-ui,"Microsoft YaHei",sans-serif; background:var(--bg); color:var(--text); }
  header { padding:16px 24px; border-bottom:1px solid var(--line); display:flex; align-items:center; gap:12px; }
  header h1 { font-size:18px; margin:0; }
  header small { color:#94a3b8; }
  main { display:grid; grid-template-columns: 360px 1fr; gap:16px; padding:16px 24px; height:calc(100vh - 58px); }
  .card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px; display:flex; flex-direction:column; min-height:0; }
  textarea { flex:1; min-height:180px; resize:vertical; background:#0b1220; color:var(--text); border:1px solid var(--line); border-radius:6px; padding:8px; font:12px/1.5 ui-monospace,monospace; }
  textarea:focus { outline:none; border-color:var(--accent); }
  label { display:flex; align-items:center; gap:6px; margin:8px 0; color:#94a3b8; }
  .row { display:flex; gap:10px; }
  .row input { flex:1; width:100%; background:#0b1220; color:var(--text); border:1px solid var(--line); border-radius:6px; padding:6px 8px; }
  button { background:var(--accent); color:#fff; border:none; border-radius:6px; padding:8px 14px; cursor:pointer; font-size:14px; }
  button:disabled { opacity:.5; cursor:not-allowed; }
  button.ghost { background:transparent; border:1px solid var(--line); color:var(--text); }
  .hint { color:#64748b; font-size:12px; margin:6px 0 10px; }
  .progress { height:8px; background:#0b1220; border-radius:4px; overflow:hidden; margin:10px 0; }
  .progress > div { height:100%; width:0; background:var(--accent); transition:width .2s; }
  .stats { display:flex; gap:16px; color:#94a3b8; font-size:13px; flex-wrap:wrap; }
  .stats b { color:var(--text); }
  .stats b.ok { color:var(--ok); }
  .err { color:#f87171; margin-top:8px; white-space:pre-wrap; }
  .toolbar { display:flex; gap:8px; align-items:center; margin:12px 0 8px; }
  .toolbar input[type=search] { flex:1; background:#0b1220; color:var(--text); border:1px solid var(--line); border-radius:6px; padding:6px 8px; }
  .table-wrap { overflow:auto; flex:1; border:1px solid var(--line); border-radius:6px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { padding:6px 10px; text-align:left; border-bottom:1px solid #273449; }
  th { position:sticky; top:0; background:#182234; color:#94a3b8; font-weight:500; z-index:1; }
  tr.alive td:first-child { color:var(--ok); }
  td.ip { font-family:ui-monospace,monospace; }
  td.detail { color:#94a3b8; }
  tr.alive td.detail { color:#86efac; }
</style>
</head>
<body>
<header>
  <h1>端口扫描工具</h1>
  <small>探测目标端口 {{ port }}/login 接口</small>
</header>
<main>
  <section class="card">
    <b>目标 IP</b>
    <p class="hint">每行一个 IP，支持 a.b.c.d/24 网段、a.b.c.d-a.b.c.e 区间；# 开头为注释</p>
    <textarea id="ips" placeholder="91.149.191.193&#10;70.39.179.0/24&#10;# 注释"></textarea>
    <label><input type="checkbox" id="useFile"> 使用 ipData.txt</label>
    <div class="row" style="margin-bottom:8px">
      <label style="margin:0;flex:1">并发 <input type="number" id="sem" value="50" min="1" max="500"></label>
      <label style="margin:0;flex:1">超时(秒) <input type="number" id="timeout" value="3" min="0.5" max="30" step="0.5"></label>
    </div>
    <button id="start">开始扫描</button>
    <div id="err" class="err"></div>
  </section>

  <section class="card">
    <div class="stats">
      <span>总数 <b id="s-total">-</b></span>
      <span>已完成 <b id="s-done">-</b></span>
      <span>可用 <b class="ok" id="s-alive">-</b></span>
      <span>状态 <b id="s-state">空闲</b></span>
      <span>耗时 <b id="s-elapsed">-</b></span>
    </div>
    <div class="progress"><div id="bar"></div></div>
    <div class="toolbar">
      <input type="search" id="filter" placeholder="过滤：输入 IP 或关键字">
      <label style="margin:0"><input type="checkbox" id="onlyAlive"> 只看可用</label>
      <button class="ghost" id="download" disabled>导出可用 IP</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th style="width:160px">IP</th><th style="width:70px">结果</th><th>详情</th></tr></thead>
        <tbody id="rows"><tr><td colspan="3" style="color:#64748b">暂无数据</td></tr></tbody>
      </table>
    </div>
  </section>
</main>

<script>
const $ = id => document.getElementById(id);
let jobId = null, timer = null, lastCount = 0;

$('start').onclick = async () => {
  clearTimeout(timer);
  $('err').textContent = '';
  const body = {
    ips: $('ips').value,
    use_file: $('useFile').checked,
    semaphore: $('sem').value,
    timeout: $('timeout').value,
  };
  const res = await fetch('/api/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
  const data = await res.json();
  if (!res.ok) { $('err').textContent = data.error || '请求失败'; return; }
  jobId = data.job_id;
  lastCount = 0;
  $('rows').innerHTML = '';
  $('s-state').textContent = '运行中';
  $('download').disabled = true;
  $('start').disabled = true;
  $('s-total').textContent = data.total;
  $('s-done').textContent = '0';
  $('s-alive').textContent = '0';
  $('bar').style.width = '0%';
  poll();
};

async function poll() {
  if (!jobId) return;
  let r;
  try { r = await fetch('/api/status/' + jobId); } catch(e) { timer = setTimeout(poll, 1000); return; }
  if (!r.ok) { $('s-state').textContent = '任务丢失'; finish(); return; }
  const job = await r.json();
  const pct = job.total ? Math.round(job.done / job.total * 100) : 0;
  $('bar').style.width = pct + '%';
  $('s-done').textContent = job.done;
  $('s-alive').textContent = job.alive.length;
  $('s-elapsed').textContent = job.finished ? job.elapsed + 's' : '...';
  renderRows(job.results);
  if (job.finished) {
    $('s-state').textContent = job.error ? '出错' : '完成';
    if (job.error) $('err').textContent = job.error;
    finish();
  } else {
    timer = setTimeout(poll, 700);
  }
}

function finish() {
  $('start').disabled = false;
  $('download').disabled = !jobId;
  clearTimeout(timer); timer = null;
}

function visible(list) {
  const q = $('filter').value.trim().toLowerCase();
  const only = $('onlyAlive').checked;
  return list.filter(r => (!only || r.alive) && (!q || r.ip.includes(q) || r.detail.toLowerCase().includes(q)));
}

function renderRows(results) {
  const list = visible(results);
  if (!list.length) {
    $('rows').innerHTML = '<tr><td colspan="3" style="color:#64748b">' +
      (results.length ? '无匹配结果' : '暂无数据') + '</td></tr>';
    return;
  }
  // 可用结果置顶，其余保持输入顺序
  const alive = list.filter(r => r.alive), bad = list.filter(r => !r.alive);
  const rows = [...alive, ...bad];
  $('rows').innerHTML = rows.map(r =>
    `<tr class="${r.alive ? 'alive' : ''}"><td class="ip">${r.ip}</td><td>${r.alive ? '可用' : '不可用'}</td><td class="detail">${escapeHtml(r.detail)}</td></tr>`
  ).join('');
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

$('filter').oninput = () => jobId && refresh();
$('onlyAlive').onchange = () => jobId && refresh();
async function refresh() {
  const r = await fetch('/api/status/' + jobId);
  if (r.ok) renderRows((await r.json()).results);
}

$('download').onclick = () => { if (jobId) location.href = '/api/download/' + jobId; };
</script>
</body>
</html>
"""


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False, threaded=True)
