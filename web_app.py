"""Password Cracking & Strength Analyzer — Flask Web Dashboard"""

from flask import Flask, render_template_string, request, jsonify
from flask_cors import CORS
import json
from password_analyzer import PasswordAnalyzer, generate_length_vs_time_graph

app = Flask(__name__)
CORS(app)
analyzer = PasswordAnalyzer()

HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>PassCrack — Password Strength & Attack Analyzer</title>
<meta name="description" content="Analyze password strength, simulate dictionary and brute-force attacks, and visualize cracking time graphs."/>
<link rel="preconnect" href="https://fonts.googleapis.com"/>
<link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet"/>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#06060f;--panel:#0d0d1f;--card:#111128;--border:#1e1e40;
  --accent:#7c3aed;--accent2:#06b6d4;--accent3:#f59e0b;
  --green:#22c55e;--red:#ef4444;--orange:#f97316;
  --text:#e2e2f0;--muted:#6666aa;--mono:'JetBrains Mono',monospace;
}
html{scroll-behavior:smooth}
body{background:var(--bg);color:var(--text);font-family:'Outfit',sans-serif;min-height:100vh;overflow-x:hidden}

/* BG grid */
body::before{content:'';position:fixed;inset:0;
  background-image:linear-gradient(rgba(124,58,237,.04) 1px,transparent 1px),
    linear-gradient(90deg,rgba(124,58,237,.04) 1px,transparent 1px);
  background-size:44px 44px;pointer-events:none;z-index:0}

.wrap{position:relative;z-index:1;max-width:1200px;margin:0 auto;padding:0 20px}

/* HEADER */
header{padding:28px 0 20px;text-align:center;border-bottom:1px solid var(--border)}
.logo{font-size:2.4rem;font-weight:800;background:linear-gradient(135deg,#7c3aed,#06b6d4);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;letter-spacing:-1px}
.logo span{-webkit-text-fill-color:#f59e0b}
.tagline{color:var(--muted);font-size:.95rem;margin-top:6px;font-weight:400}

/* MAIN GRID */
.grid{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-top:28px}
@media(max-width:800px){.grid{grid-template-columns:1fr}}
.full{grid-column:1/-1}

/* PANEL */
.panel{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:24px;position:relative;overflow:hidden}
.panel::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;
  background:linear-gradient(90deg,var(--accent),var(--accent2))}
.panel-title{font-size:.8rem;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:2px;margin-bottom:16px}

/* INPUT */
.input-wrap{position:relative}
#pwd-input{width:100%;background:#080818;border:1.5px solid var(--border);border-radius:12px;
  padding:16px 54px 16px 18px;font-size:1.15rem;color:var(--text);font-family:var(--mono);
  outline:none;transition:border .2s}
#pwd-input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(124,58,237,.15)}
.eye-btn{position:absolute;right:16px;top:50%;transform:translateY(-50%);background:none;border:none;
  cursor:pointer;color:var(--muted);font-size:1.2rem;transition:color .2s}
.eye-btn:hover{color:var(--accent2)}

/* ANALYZE BTN */
#analyze-btn{width:100%;margin-top:14px;padding:15px;border:none;border-radius:12px;
  background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;
  font-size:1.05rem;font-weight:700;cursor:pointer;transition:opacity .2s,transform .1s;
  font-family:'Outfit',sans-serif;letter-spacing:.5px}
#analyze-btn:hover{opacity:.9}
#analyze-btn:active{transform:scale(.98)}
#analyze-btn:disabled{opacity:.5;cursor:not-allowed}

/* QUICK PICKS */
.quick-row{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.quick-btn{background:#080818;border:1px solid var(--border);border-radius:8px;
  padding:6px 12px;color:var(--muted);font-family:var(--mono);font-size:.8rem;
  cursor:pointer;transition:all .2s}
.quick-btn:hover{border-color:var(--accent);color:var(--text)}

/* STRENGTH METER */
.meter-row{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px}
.meter-label{font-size:.85rem;color:var(--muted)}
.meter-score{font-size:1.5rem;font-weight:700;font-family:var(--mono)}
.meter-bar-bg{height:10px;background:#080818;border-radius:99px;overflow:hidden;margin-bottom:10px}
.meter-bar{height:100%;border-radius:99px;transition:width .6s cubic-bezier(.4,0,.2,1),background .4s;width:0}
.level-badge{display:inline-block;padding:4px 14px;border-radius:99px;font-size:.78rem;font-weight:700;letter-spacing:1px;text-transform:uppercase}
.VERY_WEAK  {background:rgba(239,68,68,.15);color:#ef4444;border:1px solid #ef444440}
.WEAK       {background:rgba(249,115,22,.15);color:#f97316;border:1px solid #f9731640}
.MEDIUM     {background:rgba(234,179,8,.15);color:#eab308;border:1px solid #eab30840}
.STRONG     {background:rgba(34,197,94,.15);color:#22c55e;border:1px solid #22c55e40}
.VERY_STRONG{background:rgba(6,182,212,.15);color:#06b6d4;border:1px solid #06b6d440}

/* COMPOSITION */
.comp-row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.comp-pill{display:flex;align-items:center;gap:6px;padding:5px 12px;border-radius:8px;font-size:.8rem;font-weight:600}
.comp-on {background:rgba(34,197,94,.12);color:#22c55e;border:1px solid #22c55e30}
.comp-off{background:rgba(239,68,68,.12);color:#ef4444;border:1px solid #ef444430}

/* STATS GRID */
.stats{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:14px}
.stat-card{background:#080818;border:1px solid var(--border);border-radius:10px;padding:12px 14px}
.stat-label{font-size:.72rem;color:var(--muted);text-transform:uppercase;letter-spacing:1.5px}
.stat-value{font-size:1.1rem;font-weight:700;font-family:var(--mono);color:var(--accent2);margin-top:4px;word-break:break-all}

/* ATTACK CARDS */
.atk-card{background:#080818;border-radius:12px;padding:16px;margin-top:10px;border:1px solid var(--border);transition:border .3s}
.atk-card.cracked {border-color:rgba(239,68,68,.5)}
.atk-card.safe    {border-color:rgba(34,197,94,.3)}
.atk-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.atk-name{font-size:.8rem;font-weight:700;color:var(--accent2);text-transform:uppercase;letter-spacing:1px}
.atk-badge{padding:3px 10px;border-radius:99px;font-size:.72rem;font-weight:700}
.badge-cracked{background:rgba(239,68,68,.2);color:#ef4444}
.badge-safe   {background:rgba(34,197,94,.2);color:#22c55e}
.atk-msg{font-size:.82rem;color:#a0a0c0;line-height:1.5;font-family:var(--mono)}
.atk-stats{display:flex;gap:16px;margin-top:8px;flex-wrap:wrap}
.atk-stat{font-size:.78rem;color:var(--muted)}
.atk-stat b{color:var(--text)}

/* FEEDBACK */
.fb-list{list-style:none;margin-top:8px}
.fb-list li{padding:6px 0;font-size:.83rem;color:#a0a0c0;display:flex;align-items:flex-start;gap:8px;border-bottom:1px solid #0d0d20}
.fb-list li:last-child{border:none}
.fb-list li::before{content:'›';color:var(--accent3);font-weight:700;flex-shrink:0;margin-top:1px}

/* GRAPH */
#graph-img{width:100%;border-radius:10px;display:none}
#graph-placeholder{text-align:center;padding:60px 20px;color:var(--muted);font-size:.9rem}

/* SPINNER */
.spinner{display:inline-block;width:18px;height:18px;border:2px solid rgba(255,255,255,.3);
  border-top-color:#fff;border-radius:50%;animation:spin .7s linear infinite;vertical-align:middle;margin-right:8px}
@keyframes spin{to{transform:rotate(360deg)}}

/* SCROLL TO TOP */
.hidden{display:none!important}
.fade-in{animation:fadeIn .5s ease}
@keyframes fadeIn{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}

footer{text-align:center;padding:28px 0;color:var(--muted);font-size:.8rem;margin-top:30px;border-top:1px solid var(--border)}
</style>
</head>
<body>
<div class="wrap">

<header>
  <div class="logo">Pass<span>Crack</span> Analyzer</div>
  <div class="tagline">Evaluate strength · Simulate dictionary & brute-force attacks · Visualize cracking time</div>
</header>

<div class="grid" style="margin-top:28px">

  <!-- LEFT: INPUT + STRENGTH -->
  <div>
    <div class="panel">
      <div class="panel-title">Password Input</div>
      <div class="input-wrap">
        <input id="pwd-input" type="password" placeholder="Enter a password to analyze…" autocomplete="off" spellcheck="false"/>
        <button class="eye-btn" onclick="toggleEye()" id="eye-btn" title="Show/hide">👁</button>
      </div>
      <div class="quick-row">
        <span style="font-size:.75rem;color:var(--muted);align-self:center">Quick try:</span>
        <button class="quick-btn" onclick="setpwd('123456')">123456</button>
        <button class="quick-btn" onclick="setpwd('P@ssword1')">P@ssword1</button>
        <button class="quick-btn" onclick="setpwd('Xy#8kL!2mQ')">Xy#8kL!2mQ</button>
        <button class="quick-btn" onclick="setpwd('Tr0ub4dor&3')">Tr0ub4dor&3</button>
      </div>
      <button id="analyze-btn" onclick="analyze()">Analyze Password</button>
    </div>

    <div class="panel" style="margin-top:20px" id="strength-panel">
      <div class="panel-title">Strength Analysis</div>
      <div id="strength-content">
        <div style="text-align:center;padding:30px 0;color:var(--muted);font-size:.9rem">Enter a password and click Analyze.</div>
      </div>
    </div>
  </div>

  <!-- RIGHT: ATTACK RESULTS -->
  <div>
    <div class="panel">
      <div class="panel-title">Attack Simulation</div>
      <div id="attack-content">
        <div style="text-align:center;padding:30px 0;color:var(--muted);font-size:.9rem">Attack results will appear here after analysis.</div>
      </div>
    </div>

    <div class="panel" style="margin-top:20px">
      <div class="panel-title">Feedback & Suggestions</div>
      <div id="feedback-content">
        <div style="text-align:center;padding:30px 0;color:var(--muted);font-size:.9rem">Improvement tips will appear here.</div>
      </div>
    </div>
  </div>

  <!-- FULL WIDTH: GRAPH -->
  <div class="panel full">
    <div class="panel-title">Analysis Graph — Password Length vs Cracking Time</div>
    <div id="graph-placeholder">Click <b>Generate Graph</b> to visualize cracking time across charset sizes.</div>
    <img id="graph-img" alt="Password length vs cracking time graph"/>
    <div style="margin-top:14px;text-align:center">
      <button onclick="loadGraph()" style="background:linear-gradient(135deg,#7c3aed,#06b6d4);border:none;padding:11px 28px;
        border-radius:10px;color:#fff;font-weight:700;cursor:pointer;font-size:.95rem;font-family:'Outfit',sans-serif">
        Generate Graph
      </button>
    </div>
  </div>

</div>

<footer>PassCrack Analyzer &nbsp;·&nbsp; Password Cracking &amp; Strength Analysis Tool &nbsp;·&nbsp; Educational Use Only</footer>
</div>

<script>
function setpwd(v){document.getElementById('pwd-input').value=v}
function toggleEye(){
  const i=document.getElementById('pwd-input');
  i.type=i.type==='password'?'text':'password';
}

async function analyze(){
  const pwd=document.getElementById('pwd-input').value.trim();
  if(!pwd){alert('Please enter a password first.');return;}
  const btn=document.getElementById('analyze-btn');
  btn.disabled=true;
  btn.innerHTML='<span class="spinner"></span>Analyzing…';
  try{
    const res=await fetch('/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pwd})});
    const d=await res.json();
    if(d.error){alert('Error: '+d.error);return;}
    renderStrength(d);
    renderAttacks(d);
    renderFeedback(d);
  }catch(e){alert('Server error: '+e);}
  finally{btn.disabled=false;btn.innerHTML='Analyze Password';}
}

function renderStrength(d){
  const colors={VERY_WEAK:'#ef4444',WEAK:'#f97316',MEDIUM:'#eab308',STRONG:'#22c55e',VERY_STRONG:'#06b6d4'};
  const c=colors[d.level]||'#aaa';
  const comp=d.composition;
  document.getElementById('strength-content').innerHTML=`
    <div class="meter-row">
      <div>
        <span class="level-badge ${d.level}">${d.level.replace('_',' ')}</span>
      </div>
      <div class="meter-score" style="color:${c}">${d.score}<span style="font-size:.7em;color:var(--muted)">/100</span></div>
    </div>
    <div class="meter-bar-bg"><div class="meter-bar" id="mbar" style="width:${d.score}%;background:${c}"></div></div>
    <div class="comp-row">
      <div class="comp-pill ${comp.uppercase?'comp-on':'comp-off'}">${comp.uppercase?'✓':'✗'} Uppercase</div>
      <div class="comp-pill ${comp.lowercase?'comp-on':'comp-off'}">${comp.lowercase?'✓':'✗'} Lowercase</div>
      <div class="comp-pill ${comp.digits?'comp-on':'comp-off'}">${comp.digits?'✓':'✗'} Digits</div>
      <div class="comp-pill ${comp.special?'comp-on':'comp-off'}">${comp.special?'✓':'✗'} Special</div>
    </div>
    <div class="stats">
      <div class="stat-card"><div class="stat-label">Length</div><div class="stat-value">${d.password_length} chars</div></div>
      <div class="stat-card"><div class="stat-label">Entropy</div><div class="stat-value">${d.entropy_bits} bits</div></div>
      <div class="stat-card"><div class="stat-label">Charset Size</div><div class="stat-value">${d.charset_size} symbols</div></div>
      <div class="stat-card"><div class="stat-label">Est. Crack Time</div><div class="stat-value" style="font-size:.85rem">${d.time_to_crack}</div></div>
    </div>
  `;
}

function renderAttacks(d){
  const da=d.dictionary_attack, bf=d.brute_force;
  document.getElementById('attack-content').innerHTML=`
    <div class="atk-card ${da.cracked?'cracked':'safe'} fade-in">
      <div class="atk-header">
        <span class="atk-name">📖 Dictionary Attack</span>
        <span class="atk-badge ${da.cracked?'badge-cracked':'badge-safe'}">${da.cracked?'CRACKED':'SECURE'}</span>
      </div>
      <div class="atk-msg">${da.message}</div>
      <div class="atk-stats">
        <div class="atk-stat">Attempts: <b>${da.attempts.toLocaleString()}</b></div>
        <div class="atk-stat">Time: <b>${da.time_ms.toFixed(3)} ms</b></div>
        <div class="atk-stat">Rate: <b>${da.rate.toLocaleString()} g/s</b></div>
      </div>
    </div>
    <div class="atk-card ${bf.cracked?'cracked':'safe'} fade-in" style="margin-top:0">
      <div class="atk-header">
        <span class="atk-name">⚡ ${bf.attack_type}</span>
        <span class="atk-badge ${bf.cracked?'badge-cracked':'badge-safe'}">${bf.cracked?'CRACKED':'SECURE'}</span>
      </div>
      <div class="atk-msg">${bf.message}</div>
      <div class="atk-stats">
        <div class="atk-stat">Attempts: <b>${bf.attempts.toLocaleString()}</b></div>
        <div class="atk-stat">Time: <b>${bf.time_ms.toFixed(2)} ms</b></div>
        <div class="atk-stat">Rate: <b>${bf.rate.toLocaleString()} g/s</b></div>
      </div>
    </div>
  `;
}

function renderFeedback(d){
  const fbHtml=d.feedback.map(f=>`<li>${f}</li>`).join('');
  const sgHtml=d.suggestions.length
    ? `<div style="margin-top:14px"><div class="panel-title">Suggestions</div><ul class="fb-list">${d.suggestions.map(s=>`<li>${s}</li>`).join('')}</ul></div>` : '';
  document.getElementById('feedback-content').innerHTML=`
    <ul class="fb-list">${fbHtml}</ul>${sgHtml}
  `;
}

async function loadGraph(){
  const ph=document.getElementById('graph-placeholder');
  const img=document.getElementById('graph-img');
  ph.innerHTML='<span class="spinner"></span> Generating graph…';
  ph.style.display='block'; img.style.display='none';
  try{
    const res=await fetch('/graph');
    const d=await res.json();
    img.src='data:image/png;base64,'+d.image;
    img.style.display='block'; ph.style.display='none';
  }catch(e){ph.innerHTML='Failed to generate graph: '+e;}
}

document.getElementById('pwd-input').addEventListener('keydown',e=>{if(e.key==='Enter')analyze();});
</script>
</body>
</html>"""

@app.route('/')
def index():
    return render_template_string(HTML)

@app.route('/analyze', methods=['POST'])
def analyze():
    try:
        data = request.get_json()
        password = data.get('password', '')
        if not password:
            return jsonify({'error': 'Password is empty'}), 400
        result = analyzer.analyze(password)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/graph')
def graph():
    try:
        img = generate_length_vs_time_graph()
        return jsonify({'image': img})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    print("PassCrack Analyzer running at http://localhost:5000")
    app.run(debug=False, port=5000)
