# Guide humain du Hub

Ce guide présente le parcours courant dans le Hub local : lancer une recherche, vérifier ses sources, décider quoi garder, puis enregistrer le dossier.

## 1. Ouvrir le Hub

Depuis la racine du projet, démarrez les services avec `./osint-stack.sh up`, puis ouvrez `http://127.0.0.1:8090`. Pour arrêter les services, utilisez `./osint-stack.sh down`.

## 2. Commencer une recherche

1. Dans l’onglet **Recherche**, saisissez un nom ou un indice connu dans le champ « Nom ou information connue ». Une adresse e-mail, un téléphone, un nom de compte ou un lieu peuvent aussi servir d’indice.
2. Choisissez une proposition avec les flèches ↑/↓, puis Entrée, ou ajoutez votre précision. Les options supplémentaires et les sources sont repliées au départ; ouvrez-les seulement si vous voulez les modifier.
3. Cliquez sur **Rechercher**. Une seule recherche principale peut tourner à la fois. Un résumé en haut de page indique le résultat et l’état des sources.

Vous pouvez essayer les données fictives `Aster Example` ou `contact@example.invalid`. Elles servent uniquement à vérifier l’interface et ne désignent pas une personne réelle.

## 3. Vérifier les résultats

- Lisez les trois états séparément : **Recherche principale** décrit la requête qui vient de répondre (« Résultats reçus », « Aucun résultat reçu » ou « Recherche en échec »); **Réponse d’enrichissement** résume ce que la réponse initiale a signalé; **Suivi des tâches demandées** montre la progression actuelle des enrichissements asynchrones. Une recherche principale terminée ne signifie donc pas que tous les enrichissements sont terminés. Une tâche affiche « Tâche terminée » ou « Tâche en échec »; l’agrégat affiche « Enrichissements terminés » seulement quand les tâches et moniteurs suivis ont atteint un état terminal.
- Si l’état dit **Suivi des enrichissements indisponible**, le résultat reste à vérifier : utilisez **Actualiser le suivi**. Après un rechargement, l’interface reprend les tâches actives retrouvées. Les scans SpiderFoot et les recherches complémentaires gardent leurs propres lignes de suivi.
- Pour les adresses et numéros extraits, lisez la provenance, l’extrait et ouvrez le lien de la source. Une mention de nom dans une page est un indice à vérifier, pas une confirmation d’identité.
- Dans **Pistes à examiner**, ouvrez les sources avant de choisir **Garder** ou **Refuser**. **Passer** affiche une autre piste sans prendre de décision. Les résultats restent visibles dans les sources, même après un choix.
- Utilisez **Relancer la recherche** pour continuer avec les informations gardées. Les refus restent exclus des recherches suivantes, sauf si vous les réintégrez explicitement.

## 4. Enregistrer et reprendre un dossier

Cliquez sur **Sauvegarder** pour créer ou mettre à jour le dossier. Le bouton reste disponible pendant la recherche afin d’enregistrer un dossier reprenable. Les dossiers récents apparaissent dans la colonne latérale; sélectionnez-en un pour le rouvrir. Sur petit écran, la barre fixe donne accès à Recherche, Dossiers et Coffre; **Plus** ouvre les autres vues et les informations du dossier. La page conserve un dégagement sous le contenu et le focus pour que la navigation ne masque pas les commandes en bas de l’écran.

## 5. Mettre fin à une opération

Les **recherches complémentaires** peuvent être mises en pause, reprises ou arrêtées depuis leur barre de progression. Un scan SpiderFoot dispose également de son propre bouton d’arrêt.

La recherche principale `/api/investigate` ne dispose pas actuellement d’une action d’annulation. Le bouton du journal n’annonce donc un arrêt que lorsqu’un scan SpiderFoot réel est actif. Cette limite concerne l’annulation de la requête principale; sauvegarder le dossier et quitter l’écran restent possibles.

## 6. Clavier et accessibilité

- `/` place le curseur dans la recherche lorsque le focus n’est pas dans un champ.
- ↑/↓ et Entrée parcourent les suggestions de recherche.
- `j` et `k` sélectionnent les sources précédentes ou suivantes; Entrée ouvre les détails de la source sélectionnée.
- `a` archive la source sélectionnée. `Échap` ferme un panneau, une fenêtre ou la fiche mobile.
- Le lien **Aller à la recherche** apparaît au premier focus clavier. Un contour visible indique l’élément actif. Les animations sont réduites si le système demande moins de mouvement.

Sur mobile, les actions principales passent à la ligne et la navigation fixe reste en bas de l’écran. Les panneaux et fenêtres se parcourent au clavier; leur fermeture rend le focus à l’élément qui les a ouverts.

## 7. Autres vues

- **Coffre & Archives** permet de rechercher dans les découvertes déjà enregistrées et les pages archivées. Dans la liste, la mention d’un sceau décrit seulement ce qui est enregistré; utilisez **Vérifier** pour obtenir son état réel. Une archive **v2 vérifiée** confirme les empreintes du contenu, des fichiers annexes et les métadonnées couvertes. Une **legacy v1 à portée limitée** a un HMAC valide sur son empreinte, sa date, son IP VPN et sa cible, mais pas sur l’URL, le titre, le dossier ou les chemins. Une **legacy non scellée** peut avoir un SHA-256 correspondant sans preuve HMAC : elle n’est ni vérifiée cryptographiquement ni déclarée altérée pour autant. Les états **altérée**, **version non prise en charge** et **vérification impossible** sont affichés séparément. La vérification ne réécrit pas et ne re-signe pas les anciennes archives; conserver ou remplacer l’original est une décision explicite de l’opérateur.
- **Graphe & Timeline** organise les liens entre les résultats.
- **Scans SpiderFoot**, **Dossiers & Rapports** et **Outils Connectés** ouvrent les fonctions spécialisées correspondantes.

Les options avancées peuvent déclencher des recherches supplémentaires sur les indices trouvés. Examinez les sources avant de retenir un résultat et vérifiez l’état du réseau et des services avant une investigation.

## 8. Dépannage

| Situation | Action |
| --- | --- |
| Une source est marquée indisponible | Consultez son détail dans le résumé; les autres sources peuvent avoir répondu. |
| Des enrichissements sont encore en cours ou incomplets | Enregistrez le dossier, consultez les sources déjà reçues et relancez plus tard si nécessaire. |
| La recherche semble bloquée | Vérifiez la bannière et l’état des sources. Une recherche principale déjà en cours empêche d’en démarrer une seconde. |
| Un scan SpiderFoot est toujours actif | Utilisez son bouton **Arrêter le scan SpiderFoot** dans le journal en direct. |
| Un ancien dossier n’apparaît pas | Ouvrez **Dossiers & Rapports** et actualisez la liste. |
