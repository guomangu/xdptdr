// Composants HTML des onglets secondaires (Graphe, SpiderFoot, Sentinel, Dossiers, Outils)
(function mountSecondaryTabs() {
  const anchor = document.getElementById('secondary-tabs-mount');
  if (!anchor) return;
  anchor.outerHTML = `
  <!-- ==================== TAB 1C : GRAPHE RELATIONNEL & TIMELINE ==================== -->
  <div id="tab-graph" class="tab-panel">
    <div id="graph-load-status" class="view-load-state" role="status" aria-live="polite" hidden></div>
    <div id="graph-correlations-banner"></div>
    <div id="graph-conflicts-panel"></div>
    <div class="card">
      <h2>
        <span>🕸️ Graphe Relationnel OSINT &amp; Frise Chronologique (Canvas pur)</span>
        <div class="row">
          <select id="graph-inv-select" onchange="loadGraph()" title="Filtrer par dossier">
            <option value="">🌐 Tout le coffre (vue globale)</option>
          </select>
          <label class="chk" title="Afficher uniquement les pistes classées prioritaires"><input type="checkbox" id="graph-signal-only" onchange="loadGraph()"> Pistes prioritaires</label>
          <button class="sec sm" onclick="loadGraph()">Actualiser</button>
          <button class="sm" onclick="triggerAutoPivot(document.getElementById('graph-inv-select').value)" title="Chercher à partir des informations déjà trouvées">🔄 Recherches complémentaires</button>
          <button class="sec sm" id="btn-merge-mode" onclick="toggleMergeMode()">🔗 Fusionner deux nœuds</button>
          <button class="sec sm" onclick="graphZoom(1.2)">＋</button>
          <button class="sec sm" onclick="graphZoom(0.82)">－</button>
          <button class="sec sm" onclick="graphResetView()">Reset</button>
        </div>
      </h2>
      <div id="graph-merge-bar" class="muted" style="display:none; margin-bottom:10px; padding:8px 12px; background:var(--deep); border:1px solid var(--accent); border-radius:8px;">
        Mode fusion actif : cliquez sur le <strong>1er nœud (à conserver)</strong> puis sur le <strong>2e nœud (à fusionner)</strong>.
        <span id="graph-merge-status"></span>
      </div>
      <div class="grid-2">
        <div class="graph-wrap">
          <div id="graph-empty-state" class="graph-empty-state" hidden>Aucune découverte à afficher dans ce graphe pour cette vue.</div>
          <canvas id="graph-canvas"></canvas>
        </div>
        <div class="card" style="margin-bottom:0; background:var(--deep);">
          <h2><span>🔎 Inspecteur de nœud</span></h2>
          <div id="graph-node-inspector" class="muted">
            Cliquez sur un nœud du graphe pour inspecter ses preuves, sa confiance, ses relations ou pivoter dessus.<br><br>
            <div class="chips">
              <span class="chip"><span class="dot" style="background:#38bdf8;"></span> Identités</span>
              <span class="chip"><span class="dot" style="background:#a78bfa;"></span> Contacts</span>
              <span class="chip"><span class="dot" style="background:#22c55e;"></span> Infra</span>
              <span class="chip"><span class="dot" style="background:#f59e0b;"></span> Documents</span>
              <span class="chip"><span class="dot" style="background:#ef4444;"></span> Fuites</span>
              <span class="chip"><span class="dot" style="background:#94a3b8;"></span> Web</span>
            </div>
          </div>
        </div>
      </div>
      <h3 style="margin-top:16px;">⏱️ Frise chronologique Chrono-OSINT (<span id="timeline-count">—</span>) <span id="chrono-profile-badge" class="badge" style="display:none; margin-left:8px;"></span></h3>
      <div id="timeline-strip" class="timeline-strip">
        <span class="muted">Aucun événement chronologique chargé.</span>
      </div>
    </div>
  </div>

  <!-- ==================== TAB 2 : SPIDERFOOT ==================== -->
  <div id="tab-spiderfoot" class="tab-panel">
    <div class="card">
      <h2>
        <span>🕷️ Gestion des scans SpiderFoot</span>
        <div class="row">
          <button class="sec sm" onclick="loadSpiderfootScans()">Actualiser la liste</button>
          <a id="link-sf-ext" href="http://127.0.0.1:5001" target="_blank"><button class="sec sm" type="button">Ouvrir SpiderFoot (Graphes) ↗</button></a>
        </div>
      </h2>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Nom</th>
              <th>Cible</th>
              <th>Statut</th>
              <th>Événements</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody id="sf-scans-body">
            <tr><td colspan="5" class="muted">Chargement...</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card" id="sf-detail-card" style="display:none;">
      <h2>
        <span id="sf-detail-title">Résultats du scan</span>
        <button class="sec sm" onclick="document.getElementById('sf-detail-card').style.display='none'">Fermer</button>
      </h2>
      <div id="sf-summary-chips" class="chips" style="margin-bottom:14px;"></div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Type</th>
              <th>Donnée trouvée</th>
              <th>Module</th>
              <th>Pivot</th>
            </tr>
          </thead>
          <tbody id="sf-results-body"></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- ==================== TAB 3 : SENTINEL DVPN ==================== -->
  <div id="tab-sentinel" class="tab-panel">
    <div class="grid">
      <div class="card">
        <h2>🛡️ État du Tunnel &amp; IP</h2>
        <div id="sent-tunnel-info" class="muted">Chargement...</div>
        <div class="row" style="margin-top:12px;">
          <button class="sec sm" onclick="refreshHealth()">Actualiser</button>
          <button class="danger sm" onclick="sentinelDisconnect()">Déconnecter VPN</button>
        </div>
      </div>

      <div class="card">
        <h2>🔒 Kill Switch (iptables)</h2>
        <div id="sent-ks-info" class="muted">Chargement...</div>
        <div class="row" style="margin-top:12px;">
          <button class="sm" onclick="sentinelKillswitch(true)">Activer Kill Switch</button>
          <button class="sec sm" onclick="sentinelKillswitch(false)">Désactiver (temporaire)</button>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>⚡ Connexion Automatique — Meilleur Tunnel Gratuit (7 essais)</h2>
      <p class="muted" style="margin-top:0;">
        Classe automatiquement les tunnels gratuits par <strong>débit (Mbps) + latence (ms)</strong> et tente jusqu'à
        <strong>7 connexions du plus performant au moins performant</strong> tout en gardant le Kill Switch actif (zéro fuite IP).
        Également lancé automatiquement au démarrage de la stack.
      </p>
      <div class="row" style="margin-bottom:12px;">
        <select id="auto-country" title="Pays souhaité">
          <option value="">🌍 Meilleur mondial (automatique)</option>
          <option value="JP">🇯🇵 Japon (JP)</option>
          <option value="US">🇺🇸 États-Unis (US)</option>
          <option value="KR">🇰🇷 Corée du Sud (KR)</option>
          <option value="DE">🇩🇪 Allemagne (DE)</option>
          <option value="NL">🇳🇱 Pays-Bas (NL)</option>
          <option value="GB">🇬🇧 Royaume-Uni (GB)</option>
          <option value="FR">🇫🇷 France (FR)</option>
          <option value="CH">🇨🇭 Suisse (CH)</option>
          <option value="CA">🇨🇦 Canada (CA)</option>
        </select>
        <button id="btn-autoconnect" onclick="sentinelAutoConnect()">⚡ Connecter / Changer d'IP (Auto · 7 essais)</button>
        <button class="sec sm" onclick="pollAutoConnect()">Actualiser le journal</button>
      </div>
      <pre id="autoconnect-log">En attente...</pre>
    </div>

    <div class="card">
      <h2>🌐 Connexion manuelle à un nœud Sentinel dVPN</h2>
      <div class="row" style="margin-bottom:10px;">
        <input type="text" id="sent-node-addr" class="grow" placeholder="Adresse du nœud Sentinel (ex: sentnode1...)">
        <button onclick="sentinelConnect()">Connecter au nœud</button>
      </div>
      <pre id="sent-action-log">Prêt. Aucune fuite IP possible tant que le Kill Switch est actif.</pre>
    </div>

    <div class="card">
      <h2>
        <span>📡 Nœuds communautaires gratuits (Sentinel)</span>
        <div class="row">
          <label class="chk"><input type="checkbox" id="sent-free-only" checked> Gratuits uniquement (0 udvpn)</label>
          <button class="sm" onclick="sentinelLoadNodes()">Lister les nœuds</button>
        </div>
      </h2>
      <pre id="sent-nodes-out">Cliquez sur « Lister les nœuds » pour interroger le réseau Sentinel.</pre>
    </div>
  </div>

  <!-- ==================== TAB 4 : DOSSIERS & RAPPORTS ==================== -->
  <div id="tab-dossiers" class="tab-panel">
    <div class="card">
      <div class="row" style="justify-content:space-between; margin-bottom:12px; gap:10px;">
        <div>
          <h2 id="dossiers-title" tabindex="-1" style="margin:0;">Dossiers d'investigation sauvegardés</h2>
          <div class="muted" style="font-size:0.78rem; margin-top:2px;">Portables dans <code>./hub-data/</code> · Cliquez sur un dossier pour l'ouvrir dans Investigation.</div>
        </div>
        <div class="row" style="gap:6px;">
          <input type="text" id="dossiers-filter-q" placeholder="Filtrer par nom, cible ou ID…" oninput="renderDossiersList()" style="min-width:220px; padding:6px 10px; font-size:0.82rem;">
          <button class="sec sm" onclick="loadDossiers()">Actualiser</button>
        </div>
      </div>
      <div id="dossiers-load-status" class="view-load-state" role="status" aria-live="polite" hidden></div>
      <div id="dossiers-list" class="muted"></div>
    </div>
  </div>

  <!-- ==================== TAB 5 : OUTILS CONNECTÉS ==================== -->
  <div id="tab-tools" class="tab-panel">
    <div class="card">
      <h2>🧪 Boîte à Outils Rapides (Exécution directe via le tunnel VPN &amp; injection Coffre)</h2>
      <div class="grid">
        <div class="result-item" style="margin-bottom:0;">
          <div class="title" style="margin-bottom:6px;">🌐 Audit Passif Web-Check</div>
          <div class="row">
            <input type="text" id="tool-wc-input" class="grow" placeholder="exemple.com ou https://...">
            <button class="sm" onclick="runQuickWebCheck()">Auditer</button>
          </div>
        </div>
        <div class="result-item" style="margin-bottom:0;">
          <div class="title" style="margin-bottom:6px;">🧑‍💻 SOCMINT (Maigret / Holehe)</div>
          <div class="row">
            <input type="text" id="tool-soc-input" class="grow" placeholder="pseudo ou email@domaine.com">
            <button class="sm" onclick="runQuickSocmint(this)">Rechercher</button>
          </div>
        </div>
        <div class="result-item" style="margin-bottom:0;">
          <div class="title" style="margin-bottom:6px;">🔬 Document Forensics (EXIF / PDF / OCR)</div>
          <div class="row">
            <input type="text" id="tool-for-input" class="grow" placeholder="https://.../document.pdf">
            <button class="sm" onclick="runQuickForensics(this)">Analyser</button>
          </div>
        </div>
        <div class="result-item" style="margin-bottom:0;">
          <div class="title" style="margin-bottom:6px;">📸 Capture Visuelle SPA (Chromium Headless)</div>
          <div class="row">
            <input type="text" id="tool-ren-input" class="grow" placeholder="https://site-javascript.com">
            <button class="sm" onclick="runQuickVisualCapture(this)">Capturer PNG</button>
          </div>
        </div>
        <div class="result-item" style="margin-bottom:0;">
          <div class="title" style="margin-bottom:6px;">🌊 Deep Web Gratuit (Git .keys / PGP / crt.sh / Wayback / Telegram / Pastes)</div>
          <div class="row">
            <select id="tool-deep-src" style="max-width:155px;">
              <option value="all">Pack complet</option>
              <option value="git">Git Commits &amp; .keys</option>
              <option value="pgp">PGP HKP</option>
              <option value="crtsh">crt.sh TLS</option>
              <option value="wayback">Wayback CDX</option>
              <option value="telegram">Telegram t.me/s/</option>
              <option value="pastes">Pastes / Gists</option>
            </select>
            <input type="text" id="tool-deep-input" class="grow" placeholder="pseudo, email, domaine ou URL">
            <button class="sm" onclick="runQuickDeepEnrich(this)">Enrichir</button>
          </div>
        </div>
        <div class="result-item" style="margin-bottom:0;">
          <div class="title" style="margin-bottom:6px;">🧅 Dark Web (Ahmia passif &amp; Tor-over-VPN .onion v3)</div>
          <div class="row" style="margin-bottom:6px;">
            <input type="text" id="tool-dw-input" class="grow" placeholder="Mot-clé (Ahmia) ou http://...56chars.onion">
            <button class="sm" onclick="runQuickDarkweb(this)">Explorer</button>
          </div>
          <label class="chk" style="font-size:0.74rem;"><input type="checkbox" id="tool-dw-optin"> Mode actif opt-in : résoudre URL <code>.onion</code> v3 via <code>osint-tor:9050</code> (scellé HMAC)</label>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>
        <span>⚙️ Automatisation, Passerelle MCP (9 outils) &amp; Activité unifiée</span>
        <div class="row">
          <button class="sm" onclick="autoConfigSpiderfoot()">⚡ Auto-configurer SearXNG dans SpiderFoot</button>
          <button class="sec sm" onclick="testMcpGateway()">🤖 Tester Passerelle MCP (/api/mcp)</button>
          <button class="sec sm" onclick="clearCallCache()">🧹 Vider cache appels</button>
          <button class="sec sm" onclick="loadActivityFeed()">Actualiser le journal</button>
        </div>
      </h2>
      <p id="autoconfig-msg" class="muted" style="margin-top:0;">
        Le Hub central (8090) orchestre les 10 conteneurs (dont <code>osint-tor</code> en Tor-over-VPN) dans le namespace réseau isolé de Sentinel dVPN.
      </p>
      <pre id="hub-activity-feed" style="max-height:180px; color:var(--accent); font-family:monospace;">Chargement du journal d'activité unifié...</pre>
    </div>

    <div class="grid" id="tools-cards"></div>
  </div>

  </main>
`;
})();
