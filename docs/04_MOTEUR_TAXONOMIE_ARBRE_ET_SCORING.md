# 04 — Facette 3 : Moteur de Taxonomie Multi-Axes, Parsing Multi-Termes & Arbre Récursif

Spécification technique et documentation d'implémentation des modules **`containers/hub/taxonomy.py`** et **`containers/hub/tree_engine.py`** (100 % Python 3.11 stdlib, déterministe, zéro dépendance externe).

---

## 1. Parsing automatique multi-termes (`taxonomy.parse_target_spec`)

Lorsqu'un opérateur saisit une cible libre simple ou composée (ex. `"guillaume anguenot 1998 developpeur web colmar"` ou `"jean dupont 75011 @jdupont j.dupont@acme.fr"`), `parse_target_spec(target)` décompose la chaîne en **6 étapes déterministes** :

1. **Normalisation Unicode (`normalize_text`)** : chemin rapide `isascii()` (évite le coût NFD sur les chaînes ASCII), sinon décomposition NFD + suppression des diacritiques + minuscules.
2. **Extraction des entités techniques intégrées** :
   - `emails` (`EMAIL_RE`), `ips` (`IPV4_RE`), `usernames` (`@handle` via `HANDLE_RE`), `domains` (`DOMAIN_RE` hors e-mails/IP).
3. **Extraction temporelle & géographique numérique** :
   - `years` (`1900–2099` via `YEAR_RE`), `postal_codes` (5 chiffres via `POSTAL_RE`).
4. **Extraction des métiers / rôles (`roles`) et lieux (`locations`)** :
   - Expressions multi-mots prioritaires (`MULTIWORD_ROLES`, ex. `developpeur web`, `assistant comptable`, `chef de projet`, `data scientist`) puis mots simples (`SINGLE_ROLES`) et lexique géographique (`KNOWN_LOCATIONS`).
5. **Détermination du noyau (`core_entity`, `kind`, `sf_target`)** :
   - Si 2+ mots résiduels subsistent → `kind = "person"`, `core_entity = "<mot1> <mot2>"`, `sf_target = '"<mot1> <mot2>"'` (format accepté nativement par SpiderFoot 4.0), et les mots restants deviennent `context_keywords`.
   - Sinon, priorité aux entités techniques extraites (`email` > `domain` > `ip` > `username` > `keyword`).
6. **Génération de la liste pondérée `qualifiers`** :
   - Chaque qualificateur porte `{type, value, norm, weight}` :
     - `email` / `domain` / `ip` (`1.00`) · `username` (`0.95`) · `location` (`0.90`) · `role` (`0.85`) · `year` / `postal_code` (`0.80`) · `keyword` (`0.70`).

### Impact sur `app.build_osint_queries(target, preset)`
- **Recherche par phrase obligatoire** : pour une cible `person` à noyau multi-mots, `app.sanitize_person_queries` garantit que chaque requête contient la **phrase complète citée** (`"anguenot guillaume"`) — aucun token isolé du nom (« guillaume » ou « anguenot » seuls) ne part jamais en requête, et `taxonomy.filter_name_collisions` supprime côté résultats toute page ne contenant qu'un seul token du nom sans la phrase (compteur `dropped_name_collisions` dans la réponse SearXNG).
- Sur une cible composée (ex. `guillaume anguenot 1998 developpeur web colmar`), le Hub génère une clause booléenne de précision :
  - `general` : `["\"guillaume anguenot\" (colmar OR \"developpeur web\" OR 1998)", "\"guillaume anguenot\""]`
  - `social` : ajoute `(site:linkedin.com OR site:github.com OR site:x.com OR site:reddit.com OR site:instagram.com OR site:facebook.com)`
  - `docs` / `leaks` / `all_dorks` : combinent le noyau + clause de précision + opérateurs `filetype:` ou dorks de fuites.

---

## 2. Taxonomie Multi-Axes (`taxonomy.classify_and_tag`)

Chaque découverte reçoit automatiquement des tags normalisés `namespace:valeur`, tout en conservant la catégorie historique (`identity`, `contact`, `infra`, `document`, `leak`, `web`) :

- **Axe 1 — Type technique (`type:*`, 33 tags)** :
  - *Identité* : `type:person_name`, `type:username`, `type:social_profile`, `type:avatar`, `type:bio_text`
  - *Contact* : `type:email`, `type:phone`, `type:pgp_key`, `type:postal_address`
  - *Infra* : `type:domain`, `type:subdomain`, `type:ip_v4`, `type:ip_v6`, `type:asn`, `type:dns_record`, `type:open_port`
  - *Web* : `type:web_page`, `type:tls_cert`, `type:http_header`, `type:tech_stack`, `type:analytics_id`, `type:api_endpoint`
  - *Documents* : `type:document_pdf`, `type:document_office`, `type:spreadsheet`, `type:image_exif`, `type:archive_file`, `type:source_code`
  - *Risques* : `type:credential_leak`, `type:paste`, `type:vulnerability`, `type:secret_token`
- **Axe 2 — Domaine fonctionnel (`domain:*`, 8 tags)** :
  - `domain:web_presence`, `domain:social_network`, `domain:code_devops`, `domain:network_infra`, `domain:documentary_meta`, `domain:security_exposure`, `domain:corporate_legal`, `domain:identity_civil`.
- **Axe 3 — Qualification & Provenance (`qual:*`, `src:*`)** :
  - `qual:exact_anchor`, `qual:phrase_match`, `qual:context_match`, `qual:partial_match`, `qual:corroborated`, `qual:archived_offline`, `qual:has_gps`, `qual:has_author_meta`.
  - `src:searxng`, `src:spiderfoot`, `src:socmint`, `src:webcheck`, `src:forensics`, `src:autopivot`, `src:github`.

---

## 3. Modèle mathématique de scoring & affectation $P_0$

### 3.1 Score d'ancrage lexical, structurel et contextuel ($S_{\text{anchor}}$)
Calculé par `taxonomy.compute_anchor_details(finding, target_spec)` :
- **Domaine (`exemple.fr`)** : hôte exact / `*.exemple.fr` → `1.00` ; preuve technique SAN/DNS/WHOIS → `0.90` ; mention exacte externe → `0.65` (+ boost qualificateurs jusqu'à `0.95`) ; radical seul → `0.25`.
- **E-mail / IP** : correspondance exacte → `1.00` ; domaine d'e-mail → `0.65` ; partie locale → `0.40`.
- **Personne / Pseudo (simple ou multi-termes)** :
  - Noyau dans slug/titre + **2+ qualificateurs** corroborés → `0.94–0.99` (`family:direct`)
  - Noyau dans slug/titre + **1 qualificateur** corroboré → `0.89–0.94` (`family:direct`)
  - Noyau dans snippet + **1+ qualificateur** corroboré → plafonné à `0.84` (`family:homonym` — anti-faux-positifs : seuls un titre/slug ou le graphe BFS confirment `family:direct`)
  - **Variantes d'ordre du nom reconnues** (Nom Prénom ↔ Prénom Nom) + slugs des deux ordres ; un seul token du nom (« guillaume » ou « anguenot » seuls) ne vaut jamais un match noyau (bruit ≤ 0.55)
  - Noyau dans slug/titre (requête simple sans qualificateur) → `0.92` (`family:direct`)
  - Noyau dans slug/titre mais **0 qualificateur** sur une requête qualifiée → `0.70–0.74` (`family:homonym`)
  - Noyau dans snippet seul → `0.62` (`family:homonym`)
  - Mots disjoints ou qualificateurs seuls sans le noyau → `0.10–0.48` (`family:noise`).

### 3.2 Score graphe ($S_{\text{graph}}$), corroboration ($S_{\text{corr}}$) et score composite $C(v)$
Implémenté dans `tree_engine.enrich_and_score_findings` :
- **Graphe d'adjacence** : construit sur les relations explicites (`STRONG_RELATION_TYPES`) **ET** sur les pivots techniques implicites partagés (`same_email`, `analytics_id`, `san_match`, `same_domain` hors plateformes génériques, `same_username`, `same_ip`, `exif_author`), en **excluant strictement `target_root`** (évite toute propagation artificielle vers le bruit).
- **BFS pondéré depuis les ancres ($S_{\text{anchor}} \ge 0.90$)** :
  $$S_{\text{graph}}(v) = \max_{u \in \text{Ancres}} \left( S_{\text{anchor}}(u) \times \gamma^{d(u, v)} \right), \quad \gamma = 0{,}85$$
- **Corroboration multi-sources ($k$ moteurs distincts) + quantité de tags validés combinés** :
  chaque tag du profil retrouvé dans la source (lieu, année, métier, CP, e-mail…) compte, et chaque source distincte supplémentaire valide le tout — la quantité d'informations validées fait la probabilité du bon résultat et donc **l'ordre d'affichage** :
  $$S_{\text{corr}}(v) = \min\left(0{,}30,\; 0{,}04 \times (k - 1) + 0{,}05 \times \min(6,\; n_{\text{matched}})\right),\quad \texttt{validated\_count} = n_{\text{matched}} + (k - 1)$$
  (`validated_count` persisté en colonne `findings.validated_count`, exposé sur les feuilles d'arbre et les résultats de recherche ; tri des feuilles et du flux : `confidence` desc puis `validated_count` desc, badge « ✓ N tags validés » sur les cartes.)
- **Score final** :
  $$C(v) = \min\left(1{,}00,\; \max\left(S_{\text{anchor}}(v),\; S_{\text{graph}}(v)\right) + S_{\text{corr}}(v)\right)$$

### 3.4 Chaîne de fiabilité quantifiée (tags → sources → profils → résultats)
- **Chips** : `build_display_chips` émet aussi des chips `siren` / `siret` (🏢, `tier:unique`) quand le texte mentionne un SIREN/SIRET — pivotables en un clic côté UI.
- **Source** : chaque finding porte `validated_count` (tags du profil retrouvés + sources corroborantes) et `tags_count` (nombre de micro-tags exposés).
- **Profil / cluster** (`tree_engine._cluster_reliability`) : `reliability_pct = 100 × min(1, 0.55·avg(C) + 0.30·min(1, Σvalidated/8) + 0.15·min(1, k_sources/4))`, exposé sur chaque nœud identité/cluster et chaque profil (`reliability`), et agrégé dans `stats.reliability` (`sources_total`, `sources_corroborated`, `validated_sum`, `reliability_pct`) + `portrait.reliability`.
- **Résultats** : tri du flux et des feuilles par `confidence` desc puis `validated_count` desc ; badge « ✓ N tags validés » ; jauge 🔗 de fiabilité dans le portrait et la barre de signal du flux.

### 3.3 Affectation des 4 familles ($P_0$)
| Famille | Condition | Comportement UI par défaut |
| :--- | :--- | :--- |
| `family:direct` | $S_{\text{anchor}} \ge 0{,}85$ | Dépliée en tête |
| `family:ecosystem` | $S_{\text{anchor}} < 0{,}85$ et $S_{\text{graph}} \ge 0{,}60$ | Dépliée |
| `family:homonym` | $0{,}55 \le S_{\text{anchor}} < 0{,}85$ et $S_{\text{graph}} < 0{,}60$ | Repliée en bandeau compact |
| `family:noise` | $S_{\text{anchor}} < 0{,}55$ et $S_{\text{graph}} < 0{,}60$ | Repliée en bandeau compact |

---

## 4. Résolution d'identités ($P_1$) & Arbre Récursif Multi-Paliers ($P_2 \dots P_{N}$)

1. **Union-Find (DSU) (`resolve_identity_clusters`) avec Jaro-Winkler, *First-Token Lock* & `CONFLICTS_WITH`** :
   - Fusionne les découvertes d'une même famille partageant des relations fortes (`SHARES_AVATAR`, `AFFILIATED_WITH`, `PIVOTED_FROM`…) ou pivots techniques.
   - Similarité de **Jaro-Winkler** ($J_w$) avec **First-Token Lock** (`names_compatible_jaro_winkler`) : autorise les initiales (`J. Dupont` ↔ `Jean Dupont`), mais interdit strictement de fusionner deux prénoms distincts (`Pierre Martin` vs `Paul Martin`, $J_w(p_A, p_B) < 0{,}85$).
   - **Détection de contradictions factuelles (`CONFLICTS_WITH`)** : bloque toute fusion DSU entre deux profils ayant des années de naissance incompatibles ($|y_1 - y_2| > 1$), des localisations incompatibles sans intersection, ou une arête explicite `CONFLICTS_WITH`.
   - **Permutations & Enrichissements nominatifs (P1/P4/P5/P6)** : `generate_identity_variants` (jusqu'à 8 variantes avec garde-fou `qual:derived_variant` plafonné à $0{,}74$), pivot passif **Gravatar v3** (SHA-256 + MD5 + comptes vérifiés), empreinte perceptuelle **`dHash` 64-bit** (`POST /avatar-hash` sur `osint-forensics` → `SHARES_AVATAR` si distance de Hamming $d_H \le 6$), connecteurs Open Data (**API Entreprises `gouv.fr`** + **ORCID**) et **auto-rotation VPN** protégée par verrou sur `HTTP 429`/CAPTCHA SearXNG.
2. **Partitionnement $P_2$ (`domain:*`) puis récursion dynamique $P_3 \dots P_{\text{max\_depth}}$ (`partition_recursive`)** :
   - Si $|E| > \text{min\_split\_size}$ (défaut `6`) et `depth < max_depth` (défaut `7`), évalue les 6 extracteurs non encore utilisés sur la branche (`by_data_type`, `by_platform_or_host`, `by_url_prefix`, `by_temporal_bucket`, `by_source_engine`, `by_confidence_band`).
   - Rejette les partitions triviales ($k \le 1$ ou $k = |E|$) et sélectionne l'axe maximisant l'**entropie de Shannon normalisée** :
     $$H_{\text{norm}}(A, E) = -\frac{1}{\ln(k)} \sum_{i=1}^{k} \frac{|E_i|}{m} \ln\left(\frac{|E_i|}{m}\right) \in [0, 1]$$
   - Les feuilles sont triées par `(confidence DESC, len(matched_qualifiers) DESC, anchor_score DESC)`.
3. **Compression ascendante Radix (`compress_single_child_chains`)** :
   - Fusionne tout nœud interne (sous $P_0$) à enfant unique sans feuille directe (`A → B`), tout en préservant `cluster_id`, `primary_finding_id`, `primary_target` et `urls` pour les actions contextuelles de l'UI.
4. **Cache LRU borné** : `_TREE_CACHE` (`OrderedDict`, max 16 entrées, verrou `_CACHE_LOCK`), invalidé par `invalidate_tree_cache()` à chaque écriture SQLite.
5. **Boucle de symbiose automatique & Auto-Pivot récursif multi-niveaux** :
   - **Auto-Pivot récursif centré sur l'identité (`extract_pivot_candidates` + `start_autopivot`)** :
     - **Ne cherche JAMAIS un site/domaine tiers seul** lors d'une enquête d'identité (`person`/`username`/`email`) : les plateformes génériques (`linkedin.com`, `facebook.com`, `wikipedia.org`, `118000.fr`, `dna.fr`, `societe.com`…) sont exclues, un site tiers non générique est requêté en `site:<domaine> "<identité>"` (`site_scoped`), et seul un domaine personnel contenant le nom de la cible est audité en tant que `domain`.
     - Extrait les indices d'identité **même quand l'URL est opaque** : `@handles` dans les titres/snippets, pseudos nettoyés des URLs sociales/forges, e-mails, organisations/entreprises/écoles (`org_context` requêté en `"<identité>" "<organisation>"`), Analytics IDs et auteurs EXIF.
     - **Aucun pivot sur un seul token du nom** en enquête d'identité à noyau multi-mots : un candidat `person` doit contenir tous les tokens du noyau (anti-faux-positifs « Guillaume »/« Anguenot » seuls).
     - **Cache persistant global (`external_call_cache`)** : tous les appels réussis (SearXNG, Maigret, Holehe, Web-Check, Forensics) sont sauvegardés dans SQLite et servis en < 1 ms lors de tout appel identique ultérieur.
   - **Enrichissements externes** (`sync-spiderfoot`, `webcheck`, `forensics/inspect`, `socmint/lookup`, fusion graphe) : déclenchent automatiquement `reclassify_investigation(inv_id)` et `refreshActiveViews()` côté UI.
   - **Archivage en lot (`archive_batch_async`)** : n'active Web-Check automatique que si la cible est un domaine correspondant à l'hôte archivé, empêchant toute pollution d'une enquête personne par des SAN TLS de sites tiers. **Seules les cibles directes (`S_anchor ≥ 0.85`) sont archivées scellées** (Top 5), et l'auto-forensics ne vise que les documents à `S_anchor ≥ 0.70` — plus d'archives HMAC gaspillées sur du bruit.

---

## 5. Guide d'extension pour agents IA

- **Ajouter un métier ou un lieu** : enrichir `MULTIWORD_ROLES`, `SINGLE_ROLES` ou `KNOWN_LOCATIONS` dans `containers/hub/taxonomy.py` (en minuscules sans accents).
- **Ajouter un extracteur de palier $P_3+$** : écrire une fonction `_ext_by_xxx(item) -> (key, label)` et l'ajouter au tuple `FACET_EXTRACTORS` dans `containers/hub/tree_engine.py`.
- **Ajouter un type ou domaine** : ajouter la clé dans `TYPE_LABELS` / `DOMAIN_LABELS` et la règle déterministe dans `_detect_type_and_category` / `_detect_domain_tag` dans `containers/hub/taxonomy.py`.

---

## 7. Extensions V2 : Chrono-OSINT, Normalisation E.164 & Pivots Cryptographiques

1. **Normalisation téléphonique `E.164` (`taxonomy.normalize_phone_e164`)** :
   - Convertit tout numéro national ou international vers le format canonique `+33612345678`, déduit `country_iso` et génère automatiquement les requêtes booléennes (`"+33612345678" OR "06 12 34 56 78" OR "06.12.34.56.78"`).
   - Nouveaux axes taxonomiques : `domain:darkweb`, `type:ssh_key`, `type:onion_service`, et sources `src:tor_onion`, `src:ahmia`, `src:telegram`, `src:pgp_hkp`, `src:crtsh`, `src:wayback`, `src:paste`.
2. **Moteur Chrono-OSINT (`tree_engine.correlate_temporal_lifecycle` & `compute_temporal_profile`)** :
   - **Normalisation UTC multi-formats (`normalize_timestamp_utc`)** : ISO-8601, RFC 2822 / TLS X.509, Unix epoch, Wayback CDX 14 chiffres (`YYYYMMDDHHMMSS`), `YYYY-MM-DD`, `YYYY`.
   - **Co-création (`CO_CREATED_WITH`, $w = 0{,}88$)** : $|\Delta t_{\text{created}}(u, v)| \le 7\text{ jours}$ entre deux artefacts partageant un indice lexical/contextuel.
   - **Migration / Relais (`MIGRATED_TO`, $w = 0{,}82$)** : $-30\text{ jours} \le t_{\text{created}}(v) - t_{\text{end}}(u) \le 90\text{ jours}$.
   - **Anachronisme biographique (`CONFLICTS_WITH`, $w = 0{,}92$)** : si $Y_{\text{created}} - Y_{\text{birth}} < 14$, injecte une contradiction interdisant la fusion DSU.
   - **Profilage circadien (`compute_temporal_profile`)** : agrège les heures UTC des ancres `family:direct` pour estimer la fenêtre de sommeil (6h) et le fuseau horaire probable, pénalisant de $-0{,}15$ (`qual:timezone_mismatch`) tout compte homonyme décalé de plus de 7 heures.
3. **Pivots cryptographiques & immuables (`vault._correlate_crypto_and_uid_in_conn`)** :
   - Corrélation automatique `SHARES_SSH_KEY` ($w = 0{,}99$), `SHARES_PGP_KEY` ($w = 0{,}98$), `SAME_PLATFORM_UID` ($w = 0{,}98$) et `VERIFIED_LINK` ($w = 0{,}92$ via `<a/link rel="me">`).

---

## 7bis. Boucle d'auto-enrichissement des termes (`term_index`)

1. **Normalisation des nombres espacés** : `taxonomy.collapse_spaced_numbers` transforme « 68 000 » en `68000` dès `parse_target_spec` (et dans les chips), pour que `POSTAL_RE` le détecte.
2. **Enrichissement statique** : `DEPARTMENTS` (préfixe CP → département) + `postal_to_department("68000") → "Haut-Rhin"` ; les noms de départements sont ajoutés à `KNOWN_LOCATIONS`.
3. **Apprentissage par co-occurrence** (`taxonomy.extract_term_cooccurrences`) : depuis une requête saisie (`perform_investigation`) ou un contenu ingéré (`vault.store_findings`), ex. « Colmar (Haut-Rhin), CP 68 000 » apprend `68000→colmar`, `68000→haut-rhin`, `colmar→haut-rhin` (transitif via le préfixe CP). Persistance SQLite `term_index`, **+1 preuve** par occurrence et par confirmation utilisateur (`POST /api/terms/confirm`).
4. **Consommation de la boucle** : expansion des requêtes (`app.expand_target_with_terms` dans `run_unified_searxng`/`run_delta_searxng`), libellés de chips enrichis (« CP 68000 — Colmar (Haut-Rhin) » via `term_lookup`), autocomplétion `GET /api/terms?q=`, et regroupement « Organiser par : » des termes du dossier (`vault.get_terms_for_inv`, tri fréquence → preuve : Colmar, Mulhouse, puis zones).

## 8. Extensions Spec 06 : Compilateur d'Entropie, Taxonomie Étendue & Profils Flexibles Probabilistes

1. **Compilateur d'Entropie & Raw Dump Parser (`taxonomy.parse_target_spec`)** :
   - Stratification en 4 strates (`tier:unique`, `tier:rare`, `tier:common`, `tier:characteristic`) avec mode paragraphe multi-lignes ($> 12$ mots), exclusions `-terme`, opérateurs (`site:`, `filetype:`) et contraintes temporelles (`2020..2026`, `avant/depuis YYYY`).
   - Indice de résolvabilité $R_Q \in [0, 1]$ déterminant automatiquement le régime (`chirurgical`, `cible`, `exploration`) et les connecteurs à exécuter (`execution_plan`).
2. **Nouveaux axes taxonomiques** : `art:*` (6 sphères d'activité), `era:*` & `vitality:*` (dynamique temporelle), `char:*` (épistémologie, persistance, ancrage spatial, potentiel de pivot).
3. **Profilage Probabiliste Hiérarchique (`tree_engine.build_probabilistic_profiles`)** :
   - Emboîtement statistique `Profil` → `Sous-Profil` (`art:*`) → `Sous-Sous-Profil` (Lieu · Année) avec score de chance bayésien $C_{\text{profile}} \in [5, 99]\%$, affectation souple (`profile_hypotheses`) et effondrement automatique (*Hypothesis Collapse*) dès qu'un lien graphe/clé unique relie une trace ambiguë à un sous-sous-profil.
   - Pivot d'axe instantané en mémoire (`root_axis` ∈ `profiles`, `identity`, `art`, `time`, `rarity`, `evidence`) mis en cache LRU.
