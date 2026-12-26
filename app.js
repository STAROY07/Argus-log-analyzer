(function(){
  'use strict';

  // ---------- Detection rules ----------
  // Each rule has an id (used by the Settings toggles), a risk tier, a human label,
  // and a regex tested against the raw log line.
  const RULES = [
    { id:'sqli', risk:'critical', label:'SQL injection pattern',
      re:/(\bor\b\s*['"]?\s*\d+\s*=\s*\d+)|('\s*or\s*')|(\bunion\s+select\b)|(--\s)|(;--)|(\bdrop\s+table\b)|(\bxp_cmdshell\b)|(\bselect\b.+\bfrom\b)/i },
    { id:'xss', risk:'critical', label:'Cross-site scripting (XSS) pattern',
      re:/<script[^>]*>|onerror\s*=|onload\s*=|javascript:|%3Cscript/i },
    { id:'cmdi', risk:'critical', label:'Command injection pattern',
      re:/;\s*(rm|cat|wget|curl|nc)\s|\|\s*(nc|bash|sh)\b|\$\(.+\)|`[^`]+`/i },
    { id:'traversal', risk:'high', label:'Path traversal attempt',
      re:/(\.\.\/){2,}|%2e%2e%2f|\betc\/passwd\b/i },
    { id:'sensitive', risk:'medium', label:'Sensitive or admin path access',
      re:/\/(wp-admin|phpmyadmin|\.env|\.git|admin\/config)\b/i },
    { id:'useragent', risk:'medium', label:'Known scanner user-agent',
      re:/\b(sqlmap|nikto|nmap|acunetix|nessus)\b/i },
    { id:'authfail', risk:'low', label:'Failed authentication attempt',
      re:/\b(401|403)\b|failed\s+login|invalid\s+password|authentication\s+failure/i }
  ];

  const RISK_ORDER = { critical:0, high:1, medium:2, low:3 };
  const RISK_WEIGHT = { critical:14, high:8, medium:4, low:2 };

  // ---------- State ----------
  let findings = [];      // {lineNo, risk, label, raw, ip, ts}
  let allLines = [];
  let ruleEnabled = {};
  RULES.forEach(r => ruleEnabled[r.id] = true);

  // ---------- DOM ----------
  const $ = id => document.getElementById(id);
  const input = $('logInput');
  const lineCount = $('lineCount');
  const tabsNav = $('tabs');
  const exportBtn = $('exportBtn');

  function updateLineCount(){
    const n = input.value.split('\n').filter(l => l.trim().length).length;
    lineCount.textContent = n + (n === 1 ? ' line loaded' : ' lines loaded');
  }
  input.addEventListener('input', updateLineCount);
  updateLineCount();

  function escapeHtml(s){
    return s.replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }

  // ---------- Parsing helpers ----------
  const IP_RE = /^(\d{1,3}(?:\.\d{1,3}){3})/;
  const TS_RE = /\[(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})/;
  const MONTHS = {Jan:0,Feb:1,Mar:2,Apr:3,May:4,Jun:5,Jul:6,Aug:7,Sep:8,Oct:9,Nov:10,Dec:11};

  function extractIp(line){
    const m = line.match(IP_RE);
    return m ? m[1] : null;
  }
  function extractTimestamp(line){
    const m = line.match(TS_RE);
    if(!m) return null;
    const [, dd, mon, yyyy, hh, mm, ss] = m;
    if(!(mon in MONTHS)) return null;
    return new Date(Number(yyyy), MONTHS[mon], Number(dd), Number(hh), Number(mm), Number(ss)).getTime();
  }

  // ---------- Core scan ----------
  function scan(){
    const bruteThreshold = Math.max(2, Number($('bruteThreshold').value) || 3);
    const rateThreshold = Math.max(5, Number($('rateThreshold').value) || 20);

    allLines = input.value.split('\n');
    findings = [];

    // Pass 1: per-line rule matches
    const parsedLines = allLines.map((line, i) => ({
      i, line, ip: extractIp(line), ts: extractTimestamp(line)
    }));

    const failedLoginsByIp = {};
    const requestsByIpMinute = {};

    parsedLines.forEach(p => {
      if(!p.line.trim()) return;

      if(/\b(401|403)\b|failed\s+login|invalid\s+password/i.test(p.line) && p.ip){
        (failedLoginsByIp[p.ip] = failedLoginsByIp[p.ip] || []).push(p.i);
      }
      if(p.ip && p.ts !== null){
        const bucket = p.ip + '|' + Math.floor(p.ts / 60000);
        (requestsByIpMinute[bucket] = requestsByIpMinute[bucket] || []).push(p.i);
      }
    });

    const bruteForceLines = new Set();
    Object.values(failedLoginsByIp).forEach(idxs => {
      if(idxs.length >= bruteThreshold) idxs.forEach(i => bruteForceLines.add(i));
    });

    const rateAnomalyLines = new Set();
    Object.values(requestsByIpMinute).forEach(idxs => {
      if(idxs.length >= rateThreshold) idxs.forEach(i => rateAnomalyLines.add(i));
    });

    parsedLines.forEach(p => {
      if(!p.line.trim()) return;
      const matches = [];

      RULES.forEach(rule => {
        if(ruleEnabled[rule.id] && rule.re.test(p.line)){
          matches.push({ risk: rule.risk, label: rule.label });
        }
      });
      if(ruleEnabled['bruteforce'] !== false && bruteForceLines.has(p.i)){
        matches.push({ risk:'high', label:'Repeated failed logins (brute force)' });
      }
      if(ruleEnabled['rateanomaly'] !== false && rateAnomalyLines.has(p.i)){
        matches.push({ risk:'medium', label:'Abnormally high request rate from one source' });
      }

      if(matches.length){
        matches.sort((a,b) => RISK_ORDER[a.risk] - RISK_ORDER[b.risk]);
        const top = matches[0];
        const label = matches.length > 1
          ? top.label + ' (+' + (matches.length - 1) + ' more signal' + (matches.length > 2 ? 's' : '') + ')'
          : top.label;
        findings.push({ lineNo: p.i + 1, risk: top.risk, label, raw: p.line, ip: p.ip, ts: p.ts });
      }
    });

    render();
  }

  // ---------- Render: overview ----------
  function render(){
    tabsNav.hidden = false;
    exportBtn.disabled = findings.length === 0 && allLines.filter(l=>l.trim()).length === 0;

    const total = allLines.filter(l => l.trim()).length;
    const counts = { critical:0, high:0, medium:0, low:0 };
    findings.forEach(f => counts[f.risk]++);
    const clean = Math.max(total - findings.length, 0);

    $('statTotal').textContent = total;
    $('statCritical').textContent = counts.critical;
    $('statHigh').textContent = counts.high;
    $('statMedium').textContent = counts.medium;
    $('statLow').textContent = counts.low;
    $('statClean').textContent = clean;

    // Exposure score: weighted sum, normalized, capped at 100
    const rawScore = counts.critical*RISK_WEIGHT.critical + counts.high*RISK_WEIGHT.high
                   + counts.medium*RISK_WEIGHT.medium + counts.low*RISK_WEIGHT.low;
    const score = total > 0 ? Math.min(100, Math.round((rawScore / Math.max(total,1)) * 18)) : 0;

    const dialFill = $('dialFill');
    const circumference = 2 * Math.PI * 52;
    const offset = circumference - (score/100) * circumference;
    dialFill.style.strokeDashoffset = offset;
    let dialColor = 'var(--teal)';
    if(score >= 70) dialColor = 'var(--red)';
    else if(score >= 40) dialColor = 'var(--amber)';
    else if(score >= 15) dialColor = 'var(--violet)';
    dialFill.style.stroke = dialColor;
    $('scoreNum').textContent = score;

    let title = 'Low exposure', desc = 'This log shows mostly normal traffic with few or no suspicious patterns.';
    if(total === 0){ title = 'No scan yet'; desc = 'Load a log and run a scan to see an overall exposure score for this traffic sample.'; }
    else if(score >= 70){ title = 'Critical exposure'; desc = 'Multiple high-confidence attack patterns were found. Treat this as an active incident and investigate immediately.'; }
    else if(score >= 40){ title = 'Elevated exposure'; desc = 'Several suspicious events were detected. Review the Findings and IP Watchlist tabs to decide on a response.'; }
    else if(score >= 15){ title = 'Moderate exposure'; desc = 'A small number of suspicious events were detected, worth a closer look.'; }
    $('scoreTitle').textContent = title;
    $('scoreDesc').textContent = desc;

    // Category breakdown
    const byLabelRoot = {};
    findings.forEach(f => {
      const key = f.label.replace(/\s*\(\+\d+ more signals?\)$/, '');
      byLabelRoot[key] = (byLabelRoot[key] || 0) + 1;
    });
    const maxCount = Math.max(1, ...Object.values(byLabelRoot));
    const bars = Object.entries(byLabelRoot)
      .sort((a,b) => b[1]-a[1])
      .map(([label,count]) => `
        <div class="cat-row">
          <span class="cat-name">${escapeHtml(label)}</span>
          <span class="cat-track"><span class="cat-fill" style="width:${(count/maxCount*100).toFixed(0)}%"></span></span>
          <span class="cat-count">${count}</span>
        </div>`).join('');
    $('categoryBars').innerHTML = bars || '<p class="empty">No findings yet.</p>';

    renderFindings();
    renderWatchlist();
    renderTimeline();
  }

  function renderFindings(){
    const filter = $('riskFilter').value;
    const body = $('findingsBody');
    const list = findings
      .filter(f => filter === 'all' || f.risk === filter)
      .sort((a,b) => RISK_ORDER[a.risk] - RISK_ORDER[b.risk]);

    body.innerHTML = list.map(f => `
      <tr>
        <td class="mono">${f.lineNo}</td>
        <td><span class="tag ${f.risk}">${f.risk.toUpperCase()}</span></td>
        <td>${escapeHtml(f.label)}</td>
        <td class="mono">${f.ip ? escapeHtml(f.ip) : '—'}</td>
        <td class="raw">${escapeHtml(f.raw)}</td>
      </tr>`).join('');

    $('findingsEmpty').hidden = list.length !== 0;
  }
  $('riskFilter').addEventListener('change', renderFindings);

  function renderWatchlist(){
    const byIp = {};
    findings.forEach(f => {
      if(!f.ip) return;
      byIp[f.ip] = byIp[f.ip] || { count:0, worst:'low', labels:new Set() };
      byIp[f.ip].count++;
      if(RISK_ORDER[f.risk] < RISK_ORDER[byIp[f.ip].worst]) byIp[f.ip].worst = f.risk;
      byIp[f.ip].labels.add(f.label.replace(/\s*\(\+\d+ more signals?\)$/, ''));
    });

    const rows = Object.entries(byIp)
      .sort((a,b) => RISK_ORDER[a[1].worst] - RISK_ORDER[b[1].worst] || b[1].count - a[1].count);

    $('watchlistBody').innerHTML = rows.map(([ip, d]) => `
      <tr>
        <td class="mono">${escapeHtml(ip)}</td>
        <td class="mono">${d.count}</td>
        <td><span class="tag ${d.worst}">${d.worst.toUpperCase()}</span></td>
        <td>${Array.from(d.labels).map(escapeHtml).join(', ')}</td>
      </tr>`).join('');

    $('watchlistEmpty').hidden = rows.length !== 0;
  }

  function renderTimeline(){
    const withTs = findings.filter(f => f.ts !== null);
    const chart = $('timelineChart');
    if(withTs.length === 0){
      chart.innerHTML = '';
      $('timelineEmpty').hidden = false;
      return;
    }
    $('timelineEmpty').hidden = true;

    const buckets = {};
    withTs.forEach(f => {
      const key = Math.floor(f.ts / 60000);
      buckets[key] = buckets[key] || { count:0, worst:'low' };
      buckets[key].count++;
      if(RISK_ORDER[f.risk] < RISK_ORDER[buckets[key].worst]) buckets[key].worst = f.risk;
    });
    const keys = Object.keys(buckets).map(Number).sort((a,b) => a-b);
    const maxCount = Math.max(...keys.map(k => buckets[k].count));

    chart.innerHTML = keys.map(k => {
      const d = buckets[k];
      const h = Math.max(6, Math.round((d.count / maxCount) * 150));
      const cls = d.worst === 'critical' ? 'has-critical' : d.worst === 'high' ? 'has-high' : '';
      const time = new Date(k * 60000).toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'});
      return `<div class="timeline-bar ${cls}" style="height:${h}px" title="${time} — ${d.count} event${d.count>1?'s':''}"></div>`;
    }).join('');
  }

  // ---------- Tabs ----------
  document.querySelectorAll('.tab').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('[data-panel]').forEach(p => p.hidden = true);
      $('panel-' + btn.dataset.tab).hidden = false;
    });
  });

  // ---------- Settings: rule toggles ----------
  const EXTRA_TOGGLES = [
    { id:'bruteforce', label:'Brute-force login detection' },
    { id:'rateanomaly', label:'Request-rate anomaly detection' }
  ];
  function buildToggles(){
    const all = RULES.map(r => ({ id:r.id, label:r.label })).concat(EXTRA_TOGGLES);
    $('ruleToggles').innerHTML = all.map(r => `
      <label class="rule-toggle">
        <span>${escapeHtml(r.label)}</span>
        <input type="checkbox" data-rule="${r.id}" checked>
      </label>`).join('');
    document.querySelectorAll('[data-rule]').forEach(cb => {
      cb.addEventListener('change', () => { ruleEnabled[cb.dataset.rule] = cb.checked; });
    });
  }
  buildToggles();

  // ---------- Sample log ----------
  const sampleLog =
`192.168.1.10 - - [26/Dec/2026:14:02:11] "GET /filter?category=Gifts'+OR+1=1-- HTTP/1.1" 200
192.168.1.14 - - [26/Dec/2026:14:02:40] "POST /login HTTP/1.1" 401
192.168.1.14 - - [26/Dec/2026:14:02:46] "POST /login HTTP/1.1" 401
192.168.1.14 - - [26/Dec/2026:14:02:52] "POST /login HTTP/1.1" 401
192.168.1.14 - - [26/Dec/2026:14:02:58] "POST /login HTTP/1.1" 401
192.168.1.22 - - [26/Dec/2026:14:03:05] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200
192.168.1.30 - - [26/Dec/2026:14:03:40] "GET /../../etc/passwd HTTP/1.1" 403
192.168.1.44 - - [26/Dec/2026:14:04:02] "GET /products?id=5 HTTP/1.1" 200
192.168.1.50 - - [26/Dec/2026:14:04:30] "GET /wp-admin/ HTTP/1.1" 404
192.168.1.60 - - [26/Dec/2026:14:04:55] "GET / HTTP/1.1" 200 "sqlmap/1.7"
192.168.1.70 - - [26/Dec/2026:14:05:10] "GET /products?id=9;rm -rf / HTTP/1.1" 500`;

  $('scanBtn').addEventListener('click', scan);
  $('sampleBtn').addEventListener('click', () => {
    input.value = sampleLog;
    updateLineCount();
    scan();
  });
  $('clearBtn').addEventListener('click', () => {
    input.value = '';
    updateLineCount();
    findings = [];
    allLines = [];
    tabsNav.hidden = true;
    exportBtn.disabled = true;
  });

  // ---------- Export report ----------
  exportBtn.addEventListener('click', () => {
    const total = allLines.filter(l => l.trim()).length;
    const counts = { critical:0, high:0, medium:0, low:0 };
    findings.forEach(f => counts[f.risk]++);

    let out = 'ARGUS LOG ANALYSIS REPORT\n';
    out += 'Generated: ' + new Date().toString() + '\n';
    out += '='.repeat(60) + '\n\n';
    out += `Lines scanned: ${total}\n`;
    out += `Critical: ${counts.critical}  High: ${counts.high}  Medium: ${counts.medium}  Low: ${counts.low}\n\n`;
    out += 'FINDINGS\n' + '-'.repeat(60) + '\n';
    findings
      .sort((a,b) => RISK_ORDER[a.risk] - RISK_ORDER[b.risk])
      .forEach(f => {
        out += `[Line ${f.lineNo}] ${f.risk.toUpperCase()} — ${f.label}\n`;
        out += `  IP: ${f.ip || 'unknown'}\n`;
        out += `  Raw: ${f.raw}\n\n`;
      });
    if(findings.length === 0) out += '(No suspicious activity detected.)\n';

    const blob = new Blob([out], { type:'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'argus-report.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  });

})();
