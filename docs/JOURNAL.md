# Journal de bord — Hades

> Un résumé en français simple de ce qui est ajouté à Hades chaque jour.
> Objectif : que Yann comprenne l'évolution de l'outil sans avoir à lire le code.
> Entrée la plus récente en haut.

## 2027-01-02 (Journée "filet de sécurité" : je blinde les tests de cinq modules importants)

Aujourd'hui, pas de nouvelle détection : j'ai passé la session à **renforcer les tests** (la "track 3" du projet).
L'idée est simple : ajouter des tests automatiques qui vérifient chaque recoin du code, pour qu'une modification
future ne casse pas un module **en silence** — sans que personne s'en aperçoive avant qu'un vrai scan échoue. Tout
est fait "hors-ligne" (aucun vrai site contacté, aucun vrai navigateur lancé) et **rien dans le comportement de
Hades ne change**.

**Ce que j'ai ajouté aujourd'hui**

- **J'ai blindé le module "engage" (la partie qui prouve l'impact d'une faille).** Quand Hades a confirmé une
  faille et qu'on lui en donne l'autorisation explicite (`--exploit`), "engage" fait une démonstration *inoffensive*
  pour prouver la gravité : lire un fichier système, lancer une commande anodine, ou montrer qu'on peut forcer le
  serveur à aller chercher une ressource interne. Ces routines n'étaient quasiment pas testées ; elles le sont
  maintenant à 100 %. La part de code vérifiée passe de 69 % à 100 %.
- **J'ai blindé le module "IA/LLM" (qui cherche les fuites autour des assistants IA).** Ce module détecte par
  exemple un serveur d'IA laissé ouvert sans mot de passe, une clé d'API qui traîne, ou une base de données
  vectorielle accessible. Beaucoup de ces vérifications n'étaient pas testées. J'ai couvert tous les cas, y compris
  la preuve qu'un serveur d'IA répond gratuitement à n'importe qui. De 73 % à 100 %.
- **J'ai blindé la détection de failles "DOM-XSS" dans le navigateur.** C'est la partie qui pilote un vrai
  navigateur pour vérifier qu'un site exécute du code injecté, y compris le cas "stocké" (le piège est enregistré
  puis se déclenche au rechargement de la page). J'ai ajouté des tests avec un faux navigateur pour couvrir ces
  chemins. De 89 % à 100 %.
- **J'ai blindé la "plomberie" du navigateur partagé.** C'est un morceau discret mais crucial : il s'assure que,
  quand Hades ouvre un vrai navigateur, celui-ci **reste dans le périmètre autorisé** et **ne laisse jamais fuir le
  jeton d'authentification** vers un site tiers. J'ai écrit un nouveau fichier de tests (`tests/test_browser.py`)
  qui vérifie exactement ça. De 75 % à 99 % (la dernière ligne ne peut être testée qu'avec un vrai navigateur, qui
  ne démarre pas dans l'environnement de test).
- **J'ai blindé le lanceur "sqlmap".** Quand une injection SQL est confirmée, Hades peut proposer de lancer
  l'outil standard `sqlmap` — jamais automatiquement, toujours avec confirmation. J'ai testé tous les cas : outil
  introuvable, erreur de lancement, session non-interactive, et les questions de confirmation. De 71 % à 100 %.

**Les mots nouveaux**

- **Couverture de tests (test coverage)** : le pourcentage de lignes de code réellement exécutées par les tests
  automatiques. Plus il est haut, moins une future modification peut casser quelque chose sans qu'un test s'allume
  en rouge.
- **Jeton d'authentification (auth token)** : une sorte de "badge" que Hades présente pour rester connecté pendant
  un scan. Il ne doit jamais être envoyé à un autre site que la cible, sinon il pourrait fuiter.
- **DOM-XSS** : une faille où du code malveillant s'exécute dans le navigateur de la victime à cause de la façon
  dont la page manipule des données côté client.

**Pourquoi ça compte**

Un scanner de sécurité doit être **fiable** : s'il se trompe ou s'arrête sans prévenir, on rate des failles. En
verrouillant les tests de cinq modules (dont deux très sensibles côté sécurité), je réduis le risque qu'une
évolution future casse Hades discrètement. Le projet compte maintenant 2 384 tests (contre 2 316 hier), tous au
vert.

**La suite**

Continuer à renforcer les tests des derniers modules encore un peu "fragiles" (l'audit TLS, la bibliothèque de
compétences, et la grosse partie "base de données"), puis repartir sur de nouvelles détections.

## 2027-01-01 (Deux nouveaux types de failles détectés, des chemins sensibles mieux repérés, et des rapports plus clairs)

Aujourd'hui, un mélange équilibré : j'ai **ajouté de vraies nouvelles détections**, **amélioré la précision** de
modules existants, et **renforcé les tests**. Toujours en mode détection (aucun vrai site attaqué).

**Ce que j'ai ajouté aujourd'hui**

- **Hades repère maintenant deux nouveaux types de "colis piégés".** Certains sites transforment des données en
  un format compact pour les stocker (un cookie, un champ caché…) puis les "rouvrent" côté serveur. Si un
  attaquant peut glisser son propre colis, il peut parfois faire exécuter son code. Hades reconnaissait déjà les
  formats Java, PHP, Python et .NET ViewState ; il sait désormais aussi reconnaître **Node.js (node-serialize)**
  grâce à une signature très caractéristique, et **.NET BinaryFormatter**. Comme ces signatures ne se trouvent
  jamais par hasard, il y a quasiment zéro fausse alerte.
- **Hades fouille mieux l'historique public d'un site.** Il interroge la "Wayback Machine" (une archive publique
  qui garde de vieilles versions des sites) pour retrouver d'anciennes pages oubliées. J'ai élargi la liste des
  fichiers "intéressants" qu'il signale : fichiers de configuration (`.yml`, `.ini`, `.conf`), clés et
  certificats (`.pem`, `.key`, `.crt`), vieilles archives (`.tgz`, `.war`, `.jar`…), bases de données, dossiers
  `.svn`/`.ssh`, et surfaces techniques (Swagger/OpenAPI, Jenkins, phpMyAdmin…). J'ai pris soin qu'une URL
  banale (`?key=1`, `logo.png`) ne déclenche pas d'alerte.
- **Les rapports sont plus clairs : chaque alerte porte maintenant une "étiquette standard".** Quatre modules
  (lecture du `robots.txt`, du plan de site, détection du CMS, empreinte du favicon) produisaient des alertes
  sans code de classification. Je leur ai ajouté l'étiquette standard du métier (CWE-200 "fuite d'information" +
  la catégorie OWASP correspondante), pour qu'un pentester range et priorise les résultats comme pour les autres.
- **J'ai renforcé les tests d'une grande partie "hors-bande" et de plusieurs modules de reconnaissance.** Sans
  changer leur comportement, j'ai vérifié chaque petit chemin du code pour éviter qu'une modification future les
  casse en silence (la part de code vérifiée de ces fichiers est passée de 80–88 % à quasiment 100 %).

**Les mots nouveaux**

- **Désérialisation (insecure deserialization)** : quand un serveur "rouvre" des données fabriquées par le
  client ; mal faite, cela peut laisser exécuter du code de l'attaquant.
- **CWE / OWASP** : des catalogues standards qui donnent un numéro à chaque type de faiblesse (ex. CWE-200 =
  "fuite d'information"). Cela aide à trier et comparer les résultats entre outils.
- **Wayback Machine** : une archive publique du web qui conserve d'anciennes versions des sites.

**Pourquoi ça compte**

Hades détecte plus de cas réels (deux formats de failles en plus), fouille mieux le passé d'un site pour trouver
des fichiers oubliés, et rend ses rapports plus professionnels et plus faciles à trier — tout en restant fiable
grâce à des tests plus complets.

**La suite**

Continuer à renforcer les tests des derniers modules encore un peu "fins" (le moteur de DOM-XSS piloté par
navigateur, le module `llm_recon`, le module `engage`), et envisager d'ajouter une nouvelle détection côté
injection sur cible autorisée.

## 2026-12-31 (Grand nettoyage des tests : tout le « cerveau CVE » de Hades est maintenant vérifié de bout en bout)

Aujourd'hui, pas de nouvelle fonctionnalité visible : j'ai passé la session à **renforcer les tests** d'une
partie entière de Hades, le « module CVE ». Aucun vrai site n'a été touché — tout tourne avec de faux fichiers
et de fausses réponses réseau sur la machine.

**Ce que j'ai ajouté aujourd'hui**

- **J'ai mis sous surveillance quasi complète tout le module CVE de Hades.** Le module CVE, c'est la partie qui
  reconnaît les logiciels installés sur un site (par exemple « nginx 1.18 ») et qui les compare à la base des
  failles connues pour dire « ce logiciel a telle vulnérabilité ». C'est un morceau important et je me suis
  assuré que chaque petite brique fonctionne comme prévu. Le « taux de code vérifié » de cette partie est passé
  d'environ 52–90 % selon les fichiers à **99 %**.
- **Le téléchargement des bases de failles est maintenant testé.** Hades va chercher gratuitement deux listes
  publiques : la liste CISA KEV (failles réellement exploitées par des attaquants) et les scores EPSS (la
  probabilité qu'une faille soit exploitée). J'ai vérifié que Hades sait les télécharger, les décompresser, et
  continuer sans planter même si le serveur répond mal ou renvoie du charabia.
- **La comparaison des numéros de version est verrouillée.** C'est délicat : savoir que « 1.0.0 » est plus
  récent que « 1.0.0-rc1 » (une version finale est plus récente que sa version de test), ou qu'une version
  tombe bien dans la plage touchée par une faille (« entre 0.6 et 1.21 »). J'ai couvert tous les cas limites.
- **Le petit « tunnel » qui aide les tests à distance est testé lui aussi**, entièrement en faux (sans lancer
  de vrai programme réseau).
- **Le « chef d'orchestre » du module CVE est mieux couvert** : la reconnaissance des logiciels à partir des
  en-têtes du site et des bannières de services, et les messages affichés quand la base de données n'est pas
  disponible ou quand aucun logiciel n'a pu être identifié.

**Les mots nouveaux**

- **Couverture de tests (« coverage ») :** le pourcentage de lignes de code qui sont réellement exécutées par au
  moins un test. Plus c'est haut, moins il y a de recoins non vérifiés où un bug pourrait se cacher.
- **CVE :** l'identifiant mondial unique d'une faille de sécurité connue (par exemple « CVE-2021-23017 »).
- **CISA KEV :** une liste officielle des failles que des attaquants exploitent vraiment, en ce moment.
- **EPSS :** un score (de 0 à 1) qui estime la probabilité qu'une faille donnée soit exploitée prochainement.

**Pourquoi ça compte**

Un scanner de sécurité doit être **fiable** : s'il se trompe ou plante au mauvais moment, on ne peut pas lui
faire confiance. En vérifiant à fond cette partie, on réduit fortement le risque qu'une future modification
casse discrètement la détection des failles sans que personne ne s'en aperçoive.

**La suite**

Continuer le même travail de fiabilité sur d'autres modules encore un peu légers (le détecteur de failles
« dans le navigateur » et certains générateurs de rapports).

## 2026-12-30 (Hades repère les sites qui affichent du HTML « brut » venant du visiteur, et élargit son détecteur de pièges « côté navigateur »)

Comme toujours : tout a été testé avec de faux fichiers sur la machine. Rien n'a été lancé contre un vrai site.
Hades lit simplement le code que le site envoie déjà à tout le monde. Il reste un outil qui *détecte*.

**Ce que j'ai ajouté aujourd'hui**

- **Un nouveau détecteur pour les sites modernes (Angular et Vue).** Ces sites sont construits avec des
  « gabarits » (des modèles de page). En temps normal, quand le site affiche un texte venant du visiteur, il
  l'affiche de façon sûre (le code tapé par le visiteur est traité comme du simple texte, pas comme des
  instructions). Mais il existe deux « portes dérobées » qui, elles, affichent le contenu comme du *vrai HTML* :
  `[innerHTML]` chez Angular et `v-html` chez Vue. Si on fait passer par cette porte quelque chose que le visiteur
  contrôle (un bout d'adresse web, l'adresse de la page précédente…), un pirate peut y glisser du code qui
  s'exécute dans le navigateur de la victime. Hades sait maintenant repérer ces portes dans le code du site.
- **Hades ne crie au loup que quand c'est vraiment suspect.** Le détecteur ne se déclenche *que* si la valeur
  affichée vient clairement d'une source contrôlable par un attaquant (un morceau de l'adresse, un paramètre de
  recherche, l'adresse précédente, etc.). Un affichage tout à fait normal — par exemple le texte d'un article —
  est ignoré. Et si le site nettoie déjà le contenu avant de l'afficher (avec un outil reconnu comme DOMPurify),
  Hades se tait : pas de fausse alerte.
- **Un cas spécial expliqué clairement pour Angular.** Angular *nettoie automatiquement* ce qui passe par
  `[innerHTML]`, donc ce n'est pas dangereux en soi. Le vrai danger, c'est quand le code du site utilise une
  commande spéciale (`bypassSecurityTrustHtml`) qui *désactive* ce nettoyage. Hades repère ce cas précis et le
  signale en toutes lettres dans son rapport, pour que le testeur sache où regarder en priorité.
- **Pas besoin d'ouvrir de navigateur, ni d'envoyer la moindre requête.** Ce détecteur lit juste le code déjà
  fourni par le site. C'est le « petit frère statique » du module navigateur CSTI d'hier : plus rapide, et il
  fonctionne même sur les pages qu'on n'a pas pu charger dans un vrai navigateur.
- **Le module CSTI d'hier (le « grand frère navigateur ») regarde maintenant trois sortes d'entrées, au lieu
  d'une seule.** Hier, il ne testait que les paramètres de recherche (le `?q=...` d'un lien). Mais un site peut
  aussi réafficher un *bout d'adresse* (par exemple `/boutique/RECHERCHE/42`) ou une *information envoyée en
  coulisses par le navigateur* (comme l'en-tête « Referer », qui dit d'où vient le visiteur). Si l'une de ces
  entrées atterrit dans une zone que le site recalcule, c'est le même piège. Hades les teste désormais toutes les
  trois, avec exactement les mêmes garde-fous (deux calculs indépendants + une mesure « à blanc » pour éviter les
  fausses alertes).
- **J'ai aussi renforcé les « filets de sécurité » (tests) de modules peu couverts.** Deux petits modules qui
  lisent les bases de failles publiques (CVE) n'avaient *aucun* test : ils en ont maintenant, à 100 %. Ces tests
  attrapent automatiquement toute erreur future si on modifie ces modules. C'est de l'assurance, pas une nouvelle
  fonctionnalité, mais c'est ce qui permet à Hades d'évoluer vite sans rien casser.
- **Beaucoup de nouveaux tests en tout aujourd'hui, tous au vert.** La suite complète passe de 2142 à 2190 tests.
  Rien d'existant n'a été cassé.

**Les mots nouveaux**

- **Gabarit (template)** : le modèle de page d'un site moderne, un peu comme un formulaire à trous que le site
  remplit avec les données du moment.
- **HTML brut** : afficher un texte en le traitant comme des instructions de mise en page (et donc,
  potentiellement, comme du code), au lieu de le traiter comme du simple texte inoffensif.
- **`[innerHTML]` / `v-html`** : les deux commandes qui demandent explicitement d'afficher du HTML brut, chez
  Angular et chez Vue respectivement.
- **Analyse statique** : examiner le code sans l'exécuter (par opposition à l'ouvrir dans un navigateur pour voir
  ce qui se passe). C'est plus rapide et sans aucun risque.
- **En-tête HTTP (« header »)** : des informations que le navigateur envoie discrètement avec chaque demande de
  page, en plus de l'adresse. Par exemple « Referer » indique la page d'où vient le visiteur. Certains sites les
  réaffichent, ce qui peut devenir une porte d'entrée.
- **Segment de chemin** : un morceau de l'adresse séparé par des `/` (dans `/boutique/chaussures/42`, les
  segments sont `boutique`, `chaussures` et `42`).

**Pourquoi ça compte**

L'affichage de HTML brut est une faille classique et répandue sur les sites modernes, que les scanners sérieux
savent repérer — Hades peut maintenant la pointer du doigt rapidement et sans navigateur. Et en élargissant le
module CSTI aux en-têtes et aux morceaux d'adresse, Hades couvre les trois endroits par lesquels le même piège
peut passer, au lieu d'un seul : moins de failles ratées, sans plus de fausses alertes.

**La suite**

Prochaine étape prévue : la « vérification d'assignation de masse » (mass assignment) — confirmer, uniquement en
mode actif et sur cible autorisée, qu'un champ sensible envoyé par le site (comme `role` ou `amount`) est bien
pris en compte par le serveur, sans jamais rien modifier.

## 2026-12-29 (Hades teste aussi les formulaires de connexion, et attrape un piège qui ne se déclenche que dans le navigateur)

Comme toujours : tout a été testé avec de fausses réponses de serveur sur la machine (et, pour le navigateur,
avec une mini-page de test locale). Rien n'a été lancé contre un vrai site. Hades reste un outil qui *détecte*.

**Ce que j'ai ajouté aujourd'hui**

- **Les modules XPath et LDAP testent maintenant les formulaires, pas seulement les liens.** Hier, ces deux
  modules ne vérifiaient que les adresses web avec des paramètres (le `?nom=bob` à la fin d'un lien). Or une
  page de connexion range son identifiant et son mot de passe dans un *formulaire* — et c'est justement là que
  vit le vrai danger (un login branché sur un fichier XML ou un annuaire d'entreprise). Hades remplit désormais
  ces formulaires avec ses tests, en rafraîchissant au passage les « jetons anti-triche » (CSRF) que beaucoup de
  sites exigent pour accepter un envoi.
- **Un garde-fou partagé pour que ça marche proprement sur les formulaires.** J'ai ajouté une petite brique
  commune qui retient la valeur « normale » de chaque champ, pour que les tests « vrai / faux » se construisent
  autour d'une valeur que le site traite habituellement — aussi bien dans un formulaire que dans un lien.
- **Un tout nouveau module : l'injection de template « côté navigateur » (CSTI).** Certains sites modernes
  (faits avec AngularJS ou Vue) complètent la page *dans le navigateur de chaque visiteur*. Si le site réaffiche
  bêtement ce que tape l'utilisateur, un pirate peut écrire une petite formule — par exemple `{{7*7}}` — que le
  site va *calculer* et transformer en `49` une fois la page chargée. Un scanner classique qui ne lit que la
  réponse du serveur ne voit jamais le `49` : il faut ouvrir un vrai navigateur pour l'attraper. C'est
  exactement ce que fait ce module : il ouvre un navigateur invisible, envoie une formule mathématique, et ne
  crie au loup que s'il voit le *résultat calculé* apparaître à l'écran (vérifié deux fois avec deux calculs
  différents, pour éliminer tout hasard).
- **Ce module reste prudent.** Il ne se déclenche qu'en mode actif (jamais en « safe mode »), uniquement si un
  navigateur est disponible, et il attrape toutes les erreurs du navigateur pour ne jamais faire planter le reste
  du scan. J'ai même fait un test grandeur nature avec un vrai navigateur et une mini-page piégée, pour prouver
  que la détection fonctionne vraiment.
- **Hades compte maintenant 77 modules** (contre 76), tous reliés proprement aux classements du métier (CWE,
  OWASP, MITRE). J'ai ajouté une vingtaine de tests ; la suite complète passe de 2125 à 2146 tests, tous au vert.

**Les mots nouveaux**

- **Formulaire (vs paramètre d'URL)** : un paramètre d'URL, c'est le `?nom=bob` visible dans un lien ; un
  formulaire, ce sont les cases à remplir (identifiant, mot de passe…) envoyées quand on clique sur « Se
  connecter ». Les deux peuvent être piégés, mais les formulaires de login sont la cible la plus classique.
- **Jeton CSRF** : un code secret glissé dans un formulaire pour prouver que l'envoi vient bien du vrai site.
  Hades le récupère avant chaque test pour que ses envois soient acceptés.
- **CSTI (Client-Side Template Injection)** : une injection où la formule piégée n'est pas calculée par le
  serveur, mais par le navigateur du visiteur. Cousine de la « SSTI » (côté serveur) que Hades savait déjà
  repérer.
- **AngularJS / Vue** : des technologies qui construisent une partie de la page directement dans le navigateur.

**Pourquoi ça compte**

Un pentester teste en priorité les pages de connexion — les couvrir sur XPath et LDAP comble un vrai manque.
Et la CSTI est un angle mort des scanners qui ne lisent que le serveur : en ouvrant un vrai navigateur, Hades
voit ce qu'un attaquant verrait réellement. Les deux rapprochent l'outil du niveau d'un scanner professionnel.

**La suite**

Compléter la CSTI avec une détection « statique » (lire directement le code du site, par ex. `v-html`), l'étendre
aux en-têtes et aux morceaux d'URL, ou poursuivre le renforcement des tests des modules plus anciens.

## 2026-12-28 (Hades apprend à repérer deux nouveaux types d'injection : XPath et LDAP)

Tout a été testé avec de fausses réponses de serveur sur la machine ; rien n'a été lancé contre un vrai
site. Hades reste un outil qui *détecte* — il ne vole aucune donnée.

**Ce que j'ai ajouté aujourd'hui**

- **Un nouveau module « injection XPath ».** Certains sites rangent leurs données (ou leurs comptes
  utilisateurs) dans un fichier XML et posent des questions à ce fichier avec un petit langage appelé
  XPath. Si le site colle directement ce que tape l'utilisateur dans sa question, un pirate peut la
  détourner — par exemple pour se connecter sans mot de passe, ou pour lire les données des autres.
  Hades sait maintenant repérer ça de deux façons : soit le serveur renvoie un message d'erreur
  caractéristique (preuve très fiable), soit il réagit différemment à une condition « toujours vraie »
  qu'à une condition « toujours fausse ».
- **Un nouveau module « injection LDAP ».** Même idée, mais pour les annuaires d'entreprise (LDAP, ce qui
  gère souvent les logins avec l'identifiant de la société). Hades repère les messages d'erreur des
  annuaires les plus courants (Java, PHP, OpenLDAP, Microsoft .NET). Il signale aussi, plus prudemment, un
  *indice* : quand on envoie une étoile `*` (qui en LDAP veut dire « tout le monde ») et que la page
  répond différemment, c'est souvent le signe que l'entrée n'est pas protégée.
- **J'ai fait très attention aux fausses alertes.** Les deux modules ne crient au loup que si l'erreur
  apparaît *à cause* du caractère piégé — pas si la page affichait déjà cette erreur, et pas si une
  valeur banale la déclenche aussi. Et pour la méthode « vrai/faux », Hades vérifie toujours deux fois
  avant de conclure, pour éviter de se faire piéger par une page qui change toute seule.
- **Hades compte maintenant 76 modules** (contre 74), et chaque nouveau module est relié proprement aux
  classements du métier (CWE, OWASP, MITRE) et aux outils complémentaires (nuclei).
- **J'ai écrit 29 petits tests** pour ces deux modules : ils sont couverts à 100 %, donc une modification
  future qui casserait quelque chose serait repérée tout de suite.

**Les mots nouveaux**

- **XPath** : un petit langage pour poser des questions à un fichier XML (« donne-moi l'utilisateur dont le
  nom est X »). L'« injection XPath » consiste à détourner cette question.
- **LDAP** : la technologie des annuaires d'entreprise, souvent utilisée pour les connexions avec un compte
  de société. L'« injection LDAP » détourne la recherche dans l'annuaire.
- **Indice (vs preuve)** : un « indice » est un signe probable mais pas certain ; une « preuve » est une
  confirmation solide. Hades distingue clairement les deux pour ne pas vous faire perdre du temps.

**Pourquoi ça compte**

Les injections XPath et LDAP sont deux grands classiques testés par tous les outils de pentest sérieux
(elles sont dans le guide de référence OWASP). Hades les couvrait pas du tout : il les couvre maintenant,
ce qui le rapproche d'un vrai scanner professionnel.

**La suite**

Soit étendre ces deux modules aux formulaires de connexion (et pas seulement aux liens), soit continuer à
renforcer les tests des modules plus anciens.

## 2026-12-27 (Hades repère deux nouvelles familles de pièges dans le JavaScript des sites)

Tout a été testé avec de faux morceaux de code sur la machine ; rien n'a été lancé contre un vrai site.
Hades ne fait que *lire* le code du site, il n'exécute rien et n'envoie rien.

**Ce que j'ai ajouté aujourd'hui**

- **Hades détecte maintenant les insertions de contenu HTML faites avec jQuery** (les commandes
  `append`, `prepend`, `before`, `after`, `replaceWith`). Beaucoup de sites utilisent la bibliothèque
  jQuery pour ajouter du contenu dans une page. Si ce contenu vient d'une valeur qu'un attaquant peut
  choisir (par exemple le texte après le `#` dans un lien), un pirate peut faire exécuter son propre code
  dans le navigateur de la victime. Hades signalait déjà `innerHTML` et `.html()` ; il couvre désormais
  aussi ces cinq commandes jQuery.
- **J'ai fait attention à ne pas crier au loup pour rien.** Les mêmes mots (`append`, etc.) existent aussi
  en JavaScript « natif », mais là ils ajoutent du simple texte, pas du HTML — donc ce n'est pas dangereux.
  Hades ne lève l'alerte que quand il reconnaît que c'est bien la version jQuery (`$(...)` ou `jQuery(...)`),
  pour éviter les fausses alertes.
- **Hades repère maintenant une faille plus grave encore : le code qui se transforme en programme.** Trois
  commandes (`eval`, `new Function`, et `setTimeout`/`setInterval` quand on leur passe du *texte*) prennent
  une chaîne de caractères et l'exécutent comme un vrai programme. Si cette chaîne vient d'une entrée non
  fiable, l'attaquant peut faire tourner n'importe quel code chez la victime — c'est encore plus puissant
  qu'une injection HTML classique. Hades en fait une alerte à part (famille « CWE-95 »).
- **Là aussi, zéro fausse alerte inutile.** Un `setTimeout` à qui on passe une vraie fonction (le cas
  normal et sûr) n'est jamais signalé : seul le cas où on lui passe du texte compte. Et seul un vrai
  contrôle (liste blanche d'adresses autorisées, ou le passage à `JSON.parse`) fait taire l'alerte — un
  simple nettoyage cosmétique de la chaîne ne suffit pas, car il ne protège pas vraiment contre `eval`.
- **Hades signale aussi quand un site « baisse sa garde » entre ses sous-domaines (`document.domain`).**
  Certains sites écrivent `document.domain = "exemple.com"` pour que `a.exemple.com` et `b.exemple.com`
  puissent se parler. Le problème : si un pirate contrôle un seul sous-domaine (ou prend le contrôle d'un
  service oublié dessus), il peut alors fouiller dans la page et prendre la main sur la session de la
  victime. Hades ne lève l'alerte que sur une vraie écriture, jamais sur une simple lecture ou comparaison.
- **Enfin, un gros travail de fiabilité (tests).** J'ai supprimé quelques lignes de code « mortes » (du code
  anti-doublons qui ne servait jamais) dans la partie qui rédige les alertes, puis j'ai ajouté les tests
  manquants sur trois modules qui écrivent les rapports (l'historique des scans, la reprise d'un scan
  interrompu, et le « chemin d'attaque »). Ces trois fichiers — plus celui des alertes côté navigateur — sont
  désormais testés à 100 %. En clair : des parties du code qui ne s'exécutaient qu'en cas d'erreur (disque
  plein, fichier abîmé…) sont maintenant vérifiées automatiquement, donc elles ne pourront plus casser en
  silence.

**Les mots nouveaux**

- **jQuery** : une bibliothèque JavaScript très répandue qui simplifie la manipulation des pages web.
- **CWE-79 (XSS côté navigateur)** : faire exécuter du code pirate en injectant du HTML dans la page.
- **CWE-95 (injection de code)** : faire exécuter du code pirate en lui faisant passer directement du texte
  interprété comme un programme (`eval`…) — plus direct et plus puissant que l'injection HTML.
- **`eval` / `new Function`** : des commandes JavaScript qui transforment du texte en programme exécutable.
- **`document.domain`** : un réglage qui relâche la « règle de même origine » du navigateur (la barrière qui
  empêche normalement deux sites de se mélanger).
- **Couverture de tests (100 %)** : la part du code qui est effectivement exécutée par au moins un test ;
  à 100 %, aucune ligne n'est livrée sans avoir été vérifiée.

**Pourquoi ça compte**

Un scanner crédible doit couvrir *toutes* les façons dont une entrée non fiable peut finir par exécuter du
code dans le navigateur. En ajoutant les insertions jQuery, les trois sinks d'exécution de code et l'alerte
`document.domain`, Hades comble des angles morts classiques (ce que vérifient Burp ou nuclei) tout en gardant
très peu de fausses alertes — ce qui est exactement ce qui rend un rapport utile à un pentester.

**La suite**

Continuer à renforcer la couverture de tests des modules les plus fins (les sondes « live » de GraphQL, les
cas limites de `js_endpoints`), et proposer de nouvelles détections côté client au prochain passage.

## 2026-12-26 (Hades repère deux nouvelles façons de détourner la navigation d'un site)

Tout a été testé avec de faux morceaux de code sur la machine ; rien n'a été lancé contre un vrai site.
Hades ne fait que *lire* le code du site, il n'exécute rien et n'envoie rien.

**Ce que j'ai ajouté aujourd'hui**

- **Je repose d'abord une vérité importante : la veille, tout le travail était déjà bien enregistré et
  envoyé.** En commençant, j'ai cru voir une journée de travail « perdue » (non envoyée au serveur) ;
  en vérifiant, c'était juste mon ordinateur de travail qui avait une vue périmée. Rien n'était perdu, le
  code de la veille était bien en ligne. J'ai quand même repassé tous les contrôles de qualité (tests,
  style, types) pour être certain que la base était saine avant de continuer.
- **Hades détecte maintenant le détournement de navigation via `history.pushState`/`replaceState`.** Ce
  sont des commandes que les sites modernes utilisent pour changer l'adresse affichée dans la barre du
  navigateur sans recharger la page. Si le site construit cette adresse à partir d'une valeur qu'un
  attaquant peut choisir (par exemple ce qui est écrit après le `#` dans le lien), c'est une porte vers une
  redirection piégée. Hades le signale désormais.
- **Il repère aussi les liens (`<a href>`) et boutons (`formAction`) dont l'adresse est fabriquée à partir
  d'une entrée non fiable.** Un lien dont la destination est bricolée à partir du lien d'arrivée peut
  envoyer la victime, au clic, vers un site d'hameçonnage.
- **Les garde-fous restent les mêmes, pour éviter les fausses alertes.** Hades ne crie au loup que si
  l'adresse vient vraiment d'une source contrôlable par l'attaquant *et* qu'aucune vérification visible
  (liste blanche, test de domaine, test « commence par / ») n'est présente. Et une vraie redirection de
  page (`location.href = …`) reste classée comme telle, jamais comptée deux fois comme un simple lien.
- **12 tests supplémentaires** couvrent ces nouveaux cas, y compris les cas piégés à ne PAS signaler
  (adresse fixe, adresse vérifiée). La suite passe de 1996 à 2008 tests, tous au vert.
- **J'ai ensuite renforcé les tests de deux modules existants** (le module GraphQL et le module qui lit le
  code JavaScript du site) pour qu'ils soient quasiment couverts à 100 %. Concrètement : je vérifie
  désormais aussi tous les cas « quand ça se passe mal » (le serveur répond n'importe quoi, la connexion
  coupe, la réponse n'est pas du JSON…). Ce n'est pas une nouvelle fonctionnalité, c'est un filet de
  sécurité : si un futur changement casse une de ces branches, un test le signalera tout de suite. La suite
  monte de 2008 à 2041 tests.
- **J'ai aussi sécurisé les générateurs de rapports** (les fichiers JSON, CSV, SARIF et Markdown que Hades
  produit à la fin d'un scan). En particulier, je vérifie maintenant que si l'écriture du fichier échoue (disque
  plein, dossier impossible à créer…), Hades renonce proprement et n'interrompt jamais le scan en cours. Trois
  de ces générateurs sont désormais couverts à 100 %. La suite monte à 2046 tests.

**Les mots nouveaux**

- **Open redirect (redirection ouverte)** : quand un site accepte de rediriger le visiteur vers n'importe
  quelle adresse fournie de l'extérieur — pratique pour piéger quelqu'un en lui faisant croire qu'il reste
  sur le site de confiance.
- **`history.pushState` / `replaceState`** : des commandes du navigateur qui changent l'adresse affichée
  sans recharger la page (très courant dans les applications web modernes).
- **`formAction`** : l'adresse vers laquelle un bouton de formulaire envoie les données ; si elle est
  manipulable, le formulaire peut partir chez l'attaquant.

**Pourquoi ça compte**

Les redirections ouvertes servent de tremplin à l'hameçonnage et au vol de jetons de connexion (OAuth).
Beaucoup de scanners ne regardent que les redirections côté serveur ; en lisant aussi ces pièges écrits
dans le code JavaScript du site, Hades couvre un angle que les outils classiques ratent — et il le fait
sans jamais naviguer ni exécuter quoi que ce soit.

**La suite**

Continuer à renforcer la couverture de tests sur les modules les plus fins (les aides de sonde GraphQL,
quelques branches de `js_endpoints`), puis attaquer la prochaine détection côté client du backlog.

## 2026-12-25 (Hades repère trois pièges côté navigateur qu'un scanner classique ne voit pas)

Tout a été testé hors ligne (faux serveurs, vrais morceaux de code) ; rien n'a été lancé contre un vrai site.
Travail de détection uniquement : Hades lit le code que le site envoie déjà au navigateur, il n'exécute rien.

**Ce que j'ai ajouté aujourd'hui**

- **La « redirection ouverte » (open redirect).** Certains sites prennent une adresse écrite dans l'URL (par
  exemple après le `#`) et y envoient directement le visiteur. Un attaquant peut alors fabriquer un lien qui
  passe par le vrai site mais renvoie la victime vers un faux site — très utilisé pour le hameçonnage et pour
  voler un jeton de connexion qui traîne dans l'adresse. Hades repère maintenant ce schéma dans le code (une
  adresse venue de l'URL remise à `location.assign`, `window.open`, etc. sans vérification) et le signale.
- **Les messages entre pages (postMessage) sans contrôle d'origine.** Les pages web peuvent s'envoyer des
  messages entre elles. Une page bien faite vérifie *qui* lui parle avant d'agir ; beaucoup oublient. Hades
  trouve désormais les gestionnaires de messages qui utilisent le contenu reçu sans vérifier d'où il vient —
  n'importe quelle autre page pourrait alors les piloter.
- **GraphQL : les opérations « cachées » que personne ne clique.** Quand un serveur GraphQL livre sa liste
  complète d'opérations (son « schéma »), Hades la compare maintenant à ce que le code du site utilise vraiment,
  et liste les opérations *jamais appelées* par l'interface — typiquement les actions d'administration (supprimer,
  promouvoir, rembourser). Ce sont les premières à tester, car leur contrôle d'accès est le moins éprouvé.
- **Le DOM-XSS repéré directement dans le code.** Le XSS, c'est quand du texte fourni par l'attaquant finit par
  être exécuté comme du code dans le navigateur de la victime. Hades savait déjà le confirmer en pilotant un vrai
  navigateur ; il sait désormais aussi le *repérer dans le code* : il suit une donnée venue de l'URL jusqu'à un
  endroit qui l'affiche comme du HTML (`innerHTML`, `document.write`, etc.) sans la nettoyer. Avantage : ça marche
  même sur du code que le navigateur n'a pas eu l'occasion d'ouvrir. Si une protection est déjà présente
  (par ex. DOMPurify), Hades ne signale rien.
- **Les jetons de connexion rangés dans le navigateur.** Beaucoup de sites stockent le jeton qui prouve qu'on est
  connecté dans un espace du navigateur (`localStorage`) lisible par n'importe quel script de la page : une
  seule faille XSS suffit alors à le voler, et il reste là même après la fermeture du navigateur. Hades repère
  maintenant le code qui y range un jeton, un JWT ou une clé d'API (il lit seulement le *nom*, jamais la valeur),
  et laisse tranquilles les réglages anodins comme le thème ou la langue.
- **Un nouveau fichier d'analyse réutilisable** (`scanner/js_sinks.py`) qui lit le code sans le lancer, avec une
  règle « peu de fausses alertes » : si une vérification est déjà visible dans le code, Hades se tait.
- **Beaucoup de tests** (58 nouveaux) pour garantir que ces détections marchent et ne se déclenchent pas à tort.

**Les mots nouveaux**

- **DOM-XSS** : une faille XSS qui se joue entièrement dans le navigateur (le serveur ne voit jamais le code
  injecté) ; un scanner qui n'examine que les réponses du serveur passe à côté.
- **Open redirect (redirection ouverte)** : une page qui renvoie le visiteur vers une adresse qu'on lui fournit,
  sans vérifier qu'elle est de confiance.
- **postMessage** : le mécanisme standard par lequel deux pages web s'envoient des messages ; `event.origin` dit
  de quel site vient le message, et c'est ce qu'il faut vérifier.
- **GraphQL** : une manière moderne d'interroger un serveur par une seule adresse, où c'est le contenu de la
  demande (pas l'adresse) qui précise ce qu'on veut. Une **mutation** est une opération qui modifie des données.
- **Schéma** : la liste complète de tout ce qu'un serveur GraphQL sait faire.
- **Source → sink** : le trajet d'une donnée dangereuse, de l'endroit où l'attaquant la fournit (« source ») à
  l'endroit où elle agit (« sink »). Hades cherche ce trajet dans le code.

**Pourquoi ça compte**

Ces trois failles vivent dans le navigateur, pas dans les réponses du serveur : un scanner qui n'examine que les
pages renvoyées passe à côté. En lisant le code JavaScript du site, Hades couvre une zone que beaucoup d'outils
ignorent, et il le fait avec peu de fausses alertes — ce qui rend chaque alerte crédible et exploitable par un
pentester.

**La suite**

Élargir la détection d'open-redirect aux changements d'adresse par `history.pushState`, et continuer à renforcer
la couverture de tests des modules les plus fins.

## 2026-12-24 (session 3 — Hades comprend le GraphQL et relie chaque écran à ses données)

Tout a été testé avec de faux serveurs et de vrais morceaux de code (esbuild, Babel) sur la machine ;
rien n'a été lancé contre un vrai site. Travail de détection uniquement : Hades lit le code, il n'envoie rien.

**Ce que j'ai ajouté aujourd'hui**

- **Hades lit maintenant les requêtes GraphQL écrites dans le code du site.** GraphQL est une façon moderne
  de parler à un serveur : au lieu de plein d'adresses différentes, tout passe par une seule (`/graphql`) et c'est
  le *contenu* de la demande qui compte. Hades repère désormais ces demandes (appelées « opérations »), retrouve
  leur type, leur nom, et les « variables » que le navigateur envoie — sans jamais les exécuter.
- **Il distingue les « mutations » et prévient que ce sont les plus risquées.** Une mutation est une opération qui
  *modifie* quelque chose (créer un compte, changer un rôle, payer). Les variables qu'on lui envoie sont l'endroit
  idéal pour tenter une triche : changer un rôle en « admin », un montant, un propriétaire. Hades les met en avant
  pour que le testeur les vérifie à la main.
- **Nouvelle alerte : « écrans reliés à leurs données ».** Une application web a des « écrans » (ex. `/admin/users/:id`)
  et, derrière, des appels qui chargent les données (ex. `/api/users/{id}`). Hades sait maintenant apparier les deux
  automatiquement. Quand un écran est caché ou réservé aux admins mais que l'appel derrière, lui, répond à tout le
  monde, c'est le signe que les données ne sont protégées que par une adresse « secrète » — ce qui ne protège rien.
- **La chasse aux « champs sensibles » couvre désormais aussi le GraphQL.** La vérification de la semaine dernière
  (rôle/montant/propriétaire envoyés par le navigateur) s'applique maintenant aux variables des mutations GraphQL,
  pas seulement aux formulaires classiques.
- **J'ai écrit 35 tests supplémentaires** pour tout ce travail, y compris des cas tordus (code coupé en plein milieu,
  commentaires, fragments, textes contenant des accolades), et j'ai amélioré la couverture de tests des trois modules
  touchés. La suite passe de 1904 à 1938 tests, tous au vert.

**Les mots nouveaux**

- **GraphQL** : une manière pour un site de demander exactement les données qu'il veut, via une seule adresse.
- **Opération / mutation** : une demande GraphQL ; une *mutation* est une demande qui modifie des données (et non
  qui se contente de les lire).
- **Variable** : une valeur que le navigateur glisse dans la demande (un identifiant, un rôle, un montant…).
- **Mass assignment (« affectation en masse »)** : quand un serveur accepte bêtement tous les champs que le
  navigateur lui envoie, un attaquant peut en ajouter un qu'il ne devrait pas pouvoir changer (ex. `role: admin`).
- **Contrôle d'accès au niveau de l'objet** : vérifier que *cet* utilisateur a le droit de voir *cette* donnée
  précise, pas seulement qu'il est connecté.

**Pourquoi ça compte**

GraphQL est partout dans les applications modernes, et c'est un angle d'attaque riche que beaucoup de scanners
ignorent. En lisant les opérations et leurs variables, et en reliant chaque écran à l'appel qui le nourrit, Hades
pointe précisément où un testeur doit vérifier les droits d'accès — le genre de faille (contrôle d'accès cassé) qui
est n°1 du Top 10 OWASP.

**La suite**

Croiser le schéma GraphQL récupéré en direct avec les opérations trouvées dans le code, pour lister les mutations
« privilégiées » que le site cache mais qu'un attaquant viserait en premier.

## 2026-12-24 (session 2 — Hades comprend ce que le site *envoie*, pas seulement ce qu'il *appelle*)

Tout a été testé avec de faux serveurs locaux et de vrais paquets de code générés sur la machine (esbuild,
Babel) ; rien n'a été lancé contre un vrai site.

**Ce que j'ai ajouté aujourd'hui**

- **Hades lit maintenant le contenu des formulaires envoyés par le code du site.** Avant, il savait qu'une page
  envoyait par exemple une commande à `/orders`, mais pas *quoi* : quels champs (le prix, le rôle, l'identifiant du
  client…). Désormais il retrouve la liste de ces champs, même quand ils sont assemblés de plusieurs façons
  (objet écrit directement, `JSON.stringify`, formulaire de fichier, chaîne « a=…&b=… », ou un objet préparé juste
  au-dessus de l'appel). Il n'envoie jamais ces requêtes : il ne fait que les lire.
- **Nouvelle alerte : « champs sensibles envoyés par le navigateur ».** Si le code du site envoie lui-même un
  champ qui décide d'un privilège (`isAdmin`, `role`), d'un montant (`price`, `total`) ou d'un propriétaire
  (`userId`, `owner_id`), Hades le signale. C'est l'endroit exact où un testeur doit vérifier à la main que le
  serveur ne fait pas confiance à ce que le navigateur lui dit — une faille classique et grave.
- **Le bilan de couverture dit ce qui n'a pas été testé.** Il indique combien de requêtes « qui modifient des
  données » ont été repérées dans le code mais jamais envoyées (par prudence). Le testeur sait ainsi ce qu'il lui
  reste à examiner lui-même.
- **Les résultats ne se mélangent plus entre les pages.** Un paramètre nommé `id` existe souvent sur plusieurs
  pages (`/produit?id=`, `/facture?id=`) qui tournent avec du code différent. Avant, Hades le testait sur une seule
  page et les résultats portaient le même nom, donc ils se confondaient. Maintenant il teste chaque entrée sur
  chaque page concernée et nomme la trouvaille avec la page : « id dans /produit ». Les jetons anti-CSRF, eux, ne
  sont testés qu'une fois (le code les relit partout, c'est normal).
- **Durcissement des tests.** J'ai couvert les cas où le navigateur piloté par Hades plante en plein test : Hades
  doit continuer son scan sans jamais s'arrêter. C'est de l'assurance contre les régressions.

**Les mots nouveaux**

- **Mass assignment (affectation en masse)** : quand un site accepte tels quels tous les champs que le navigateur
  lui envoie. Un attaquant ajoute alors un champ comme `isAdmin=true` et obtient des droits qu'il ne devrait pas
  avoir. La bonne pratique est que le serveur décide lui-même du rôle et du prix, sans croire le navigateur.
- **Endpoint** : une adresse du site à laquelle un programme envoie une demande, par exemple `/api/orders`.

**Pourquoi ça compte**

Un scanner sérieux ne regarde pas seulement les adresses appelées, mais aussi les données envoyées : c'est là que
se cachent les failles de droits (prix changé, compte d'un autre, passage administrateur). Hades pointe maintenant
ces endroits précis, tout en restant prudent (il lit, il n'envoie pas).

**La suite**

Repérer les opérations GraphQL écrites dans le code du site et relier chaque écran caché à l'API qu'il interroge.

## 2026-12-24

Tout a été testé avec de faux serveurs locaux ; rien n'a été lancé contre un vrai site.

**Ce que j'ai ajouté aujourd'hui**

- **Hades comprend les requêtes écrites dans le code d'un site.** Beaucoup de sites modernes n'ont presque aucun
  lien : tout passe par du JavaScript. Hades lit maintenant ce code et en ressort la liste des adresses appelées,
  avec leurs paramètres. Un pentester voit donc des adresses qu'aucune page n'affiche.
- **Ces paramètres sont maintenant testés.** Les modules qui cherchent des injections ne regardaient que les liens
  visibles. Ils testent aussi les simples lectures trouvées dans le code, en laissant de côté celles dont le nom
  évoque une action (supprimer, se déconnecter…).
- **La comparaison entre deux scans ne se trompe plus.** Si un titre contenait un nombre (« 112 adresses trouvées »
  puis « 113 »), Hades annonçait un problème corrigé et un nouveau. Il reconnaît maintenant que c'est le même.
- **Moins de fausses alertes sur les protections.** Un site peut écrire certaines consignes de sécurité dans la page
  au lieu de les envoyer à part. Hades les ignorait et les disait absentes ; il les lit désormais.
- **Nouvelle alerte sur les scripts venus d'ailleurs.** Même avec une bonne liste de sites autorisés, un script
  externe peut être modifié si son hébergeur est piraté. Hades signale les scripts autorisés mais non vérifiés.
- **La protection est vérifiée page par page.** Un site protège souvent bien son accueil et oublie d'autres pages.
  Hades compare maintenant leurs règles sur les scripts (le CSP) et liste les pages oubliées.
- **Rapport HTML plus utile.** Les preuves s'affichent aussi pour les simples informations. Des tests vérifient
  qu'un site piégé ne peut pas glisser du code dans le rapport.

**Les mots nouveaux**

- **Endpoint** : une adresse du site à laquelle un programme envoie une demande, par exemple `/api/commandes`.
- **SRI (integrity)** : une empreinte du fichier attendu ; si le fichier a changé, le navigateur refuse de le lancer.
- **Referrer-Policy** : la consigne qui dit au navigateur s'il peut révéler à un autre site la page d'où l'on vient.
- **Balise `<meta>`** : une ligne invisible de la page qui donne des consignes au navigateur.

**Pourquoi ça compte**

Sur un site moderne, Hades voyait surtout une page vide. Il voit maintenant une bonne partie de ce que le site sait
faire, et ses comparaisons d'un scan à l'autre sont plus fiables.

**La suite**

Lister aussi les champs que le code du site envoie dans ses requêtes, pour repérer plus d'entrées à vérifier.

## 2026-12-23 (session — ce que voit vraiment Hades dans le code d'un site)

Aujourd'hui, j'ai corrigé un angle mort important et ajouté une nouvelle vérification. Tout est testé « à
blanc » avec de faux serveurs locaux ; rien n'a été lancé contre un vrai site.

**Ce que j'ai ajouté aujourd'hui**

- **Hades lit enfin les vrais fichiers de code du site.** Un site moderne met son code dans des fichiers
  séparés (les « bundles » `.js`), pas dans la page elle-même. Or plusieurs modules de Hades ne regardaient que
  la page HTML : ils passaient donc à côté des secrets cachés dans ces fichiers, là où ils se trouvent le plus
  souvent (clés d'API, mots de passe de base de données, noms de buckets cloud, adresses de serveurs WebSocket).
  Désormais Hades télécharge une seule fois les fichiers de code du site et les fait lire par tous ces modules.
- **Nouvelle détection : les « source maps » oubliées en ligne.** Quand on publie un site, l'outil de
  construction génère un fichier compagnon (`app.js.map`) qui permet de reconstituer le code d'origine, avec les
  commentaires et les chemins internes des développeurs. Il ne devrait pas rester en ligne. Hades le repère
  maintenant comme un vrai navigateur le ferait, et prévient quand il contient le code du site (et pas seulement
  celui d'une bibliothèque publique sans intérêt).
- **Hades juge les protections CSP comme un vrai navigateur.** Le CSP est une liste de règles qui dit quels
  scripts un site autorise. Hades l'analysait de façon trop simple et signalait comme « faible » la politique
  stricte recommandée par Google. Je l'ai réécrit en vérifiant chaque cas dans Chromium (le navigateur) : plus
  de fausses alertes, et au contraire il repère une liste blanche réellement contournable.
- **Clickjacking : Hades ne se fait plus avoir par deux protections qui se contredisent.** Si un site dit
  « interdit d'encadrer ma page » d'un côté mais « tout le monde peut » de l'autre, c'est le second qui gagne
  dans les navigateurs — et donc la page est vulnérable. Hades le détecte maintenant correctement.
- **Détection des sous-domaines « fantômes » prêts à être volés.** Un sous-domaine qui pointe vers un service
  cloud supprimé (un site Azure effacé, un domaine expiré) peut être récupéré par un attaquant, qui contrôlerait
  alors ce qui s'affiche sur l'adresse de la victime. Hades signale désormais ces cas.
- **Un garde-fou sur la documentation.** La doc annonçait « 57 modules » alors qu'il y en a 74. Un test vérifie
  maintenant que le catalogue et le compte restent exacts.

**Les mots nouveaux**

- **Bundle / fichier `.js`** : le code d'un site, regroupé dans des fichiers téléchargés par le navigateur,
  séparés de la page web.
- **Source map** : un fichier compagnon qui permet de « remonter » du code compressé d'un site vers le code
  d'origine lisible. Pratique pour les développeurs, dangereux s'il reste accessible au public.
- **CSP (Content-Security-Policy)** : une consigne de sécurité qu'un site envoie au navigateur pour limiter les
  scripts qu'il accepte d'exécuter. Bien réglée, elle bloque beaucoup d'attaques.
- **Clickjacking** : piéger un internaute en superposant, de façon invisible, la vraie page d'un site sous un
  leurre, pour lui faire cliquer sans le savoir.
- **Prise de contrôle de sous-domaine (subdomain takeover)** : récupérer une adresse (ex. `blog.exemple.com`)
  qui pointe encore vers un service que l'entreprise n'utilise plus, pour y publier ce qu'on veut.

**Pourquoi ça compte**

Un scanner n'a de valeur que s'il regarde là où sont réellement les problèmes. Les secrets d'aujourd'hui ne sont
presque jamais dans la page web visible : ils sont dans les fichiers de code. En les lisant enfin, Hades trouve
ce que les autres outils manquent. Et en calquant son jugement sur le comportement réel des navigateurs (CSP,
clickjacking), il arrête à la fois de crier au loup pour rien et de laisser passer de vraies failles.

**La suite**

Faire profiter la recherche d'adresses d'API cachées du code reconstitué par les source maps : Hades télécharge
déjà ce code, autant y chercher aussi les points d'entrée oubliés.

## 2026-12-22 (session — corrections de l'essai local + fiabilité)

Aujourd'hui, j'ai corrigé les trois défauts que l'essai en local avait révélés la veille, puis renforcé la
qualité de plusieurs modules. Rien n'a été lancé sur un vrai site ; tout est testé « à blanc » avec de faux
serveurs.

**Ce que j'ai ajouté aujourd'hui**

- **Un seul mauvais lien ne coupe plus tout un module.** Pendant l'essai, deux modules (`crlf_detect` et
  `lfi_detect`) s'arrêtaient net sur une adresse web mal formée. En fait, Hades « attrapait » la plupart des
  erreurs réseau mais pas celle-ci (une catégorie d'erreur à part). Maintenant il l'attrape aussi : il saute
  juste le lien fautif et continue le reste du scan.
- **Plus de faux WordPress.** `cms_detect` annonçait « WordPress détecté » sur un site qui répond « page
  trouvée » à **n'importe quelle** adresse. Il suffisait que `/wp-login.php` « existe ». Désormais Hades ne se
  contente plus de l'existence de la page : il vérifie que la page contient vraiment un morceau propre à
  WordPress (le formulaire de connexion). Même correction pour Joomla et Magento.
- **Hades voit plus d'injections SQL.** Une page volontairement vulnérable n'était pas détectée parce que
  Hades ne connaissait pas le message d'erreur de sa base de données. J'ai ajouté les messages d'erreur
  typiques de PostgreSQL, SQL Server, SQLite, du PHP moderne et de Java. Les garde-fous anti-fausse-alerte
  restent en place.
- **Trois modules passés au peigne fin (tests).** `favicon_hash`, `waf_detect` et `blacklist_check` sont
  maintenant couverts par des tests à 96–100 %. Ce sont des « filets de sécurité » : si un futur changement
  casse l'un de ces modules, un test rouge le signale tout de suite.
- **Deux nouvelles idées notées pour plus tard.** Détecter les fichiers « source map » oubliés en ligne (qui
  révèlent le code d'origine) et repérer une protection CSP contournable. Ce sont des pistes écrites dans la
  feuille de route, pas encore du code.

**Les mots nouveaux**

- **Injection SQL** : quand un site colle ce que tape l'utilisateur directement dans sa requête à la base de
  données ; un attaquant peut alors lire ou modifier la base. Hades le repère notamment via les messages
  d'erreur que la base renvoie.
- **CMS** : un logiciel tout prêt pour faire un site (WordPress, Joomla…). Savoir lequel tourne aide le
  pentester à chercher les failles connues de ce logiciel.
- **Catch-all (ou soft-404)** : un serveur qui répond « OK, page trouvée » à toutes les adresses, même
  inexistantes. Ça piège les outils qui croient qu'une page existe juste parce qu'elle répond.
- **Couverture de tests** : la part du code vérifiée automatiquement. Plus elle est haute, moins un changement
  risque de casser quelque chose sans qu'on le voie.

**Pourquoi ça compte**

Un scanner n'a de valeur que si on peut lui faire confiance : qu'il n'abandonne pas en cours de route, qu'il
n'annonce pas des failles qui n'existent pas (fausses alertes) et qu'il ne rate pas celles qui existent. Les
trois corrections d'aujourd'hui visent exactement ces trois travers.

**La suite**

Implémenter la première idée notée : détecter les fichiers « source map » laissés accessibles en production.

## 2026-12-22 (session du matin)

**Ce que j'ai ajouté aujourd'hui**

- **Le navigateur de Hades ne sort plus du périmètre.** Hades ouvre certaines pages dans un vrai navigateur. Un
  site pouvait encore lui faire contacter une adresse non autorisée, avec une fenêtre popup ou des connexions en
  arrière-plan. Je l'ai reproduit en local, puis bloqué avec un petit filtre placé entre le navigateur et le réseau.
- **Un module bloqué ne bloque plus le scan.** Avec peu de threads, les modules suivants attendaient celui qui
  était figé. Sa place est maintenant donnée au suivant, et Hades se ferme sans l'attendre.
- **Un contrôle automatique de plus sur le code.** L'outil mypy signalait 109 incohérences ; il n'en reste aucune,
  et GitHub signale désormais toute nouvelle erreur comme un échec.
- **Un essai complet sur deux faux sites, en local.** L'un a des failles, l'autre non. Hades a trouvé plusieurs
  failles, mais l'essai a aussi montré des défauts **pas encore corrigés** : deux modules (`crlf_detect` et
  `lfi_detect`) s'arrêtent sur une erreur, une injection SQL n'est pas vue, et WordPress est annoncé à tort.

**Les mots nouveaux**

- **WebSocket** : une connexion qui reste ouverte entre le navigateur et un serveur, pour un chat par exemple.
- **Worker** : un script qui tourne en arrière-plan dans le navigateur, sans fenêtre visible.
- **Thread** : une file de travail ; plusieurs threads permettent de lancer plusieurs modules en même temps.
- **mypy** : un outil qui relit le code pour repérer les incohérences sans l'exécuter.

**Pourquoi ça compte**

Un pentester doit pouvoir garantir qu'il est resté dans la zone autorisée, et compter sur un scan qui se termine.

**La suite**

Corriger les défauts trouvés pendant l'essai local, en commençant par les deux modules qui s'arrêtent.

## 2026-12-22

Aujourd'hui, peu de nouveautés visibles : en relisant le cœur de Hades, j'ai trouvé des bugs sérieux, et je
les ai corrigés avant d'ajouter quoi que ce soit. Tout a été testé en local, jamais sur un vrai site.

**Ce que j'ai ajouté aujourd'hui**

- **Hades reste vraiment dans le périmètre autorisé.** Avec `--scope` / `--deny`, une simple redirection
  suffisait à le faire sortir de la zone permise, et une interdiction se contournait avec un port ou une
  adresse écrite autrement. C'est corrigé partout. Si le fichier de périmètre est illisible, Hades s'arrête.
- **Ta session ne fuit plus.** Le cookie ou le jeton de connexion que tu donnes à Hades partait aussi vers des
  sites tiers. Il ne va plus qu'à la cible. Il est aussi conservé après une redirection interne : avant, le scan
  se retrouvait déconnecté sans prévenir.
- **Hades fonctionne avec Burp.** `--proxy` échouait sur tous les sites HTTPS.
- **Plus de sites d'inconnus scannés par erreur.** Pour `www.exemple.co.uk`, Hades cherchait les sous-domaines de
  `co.uk`, donc ceux de tout le Royaume-Uni. Il se limite maintenant au domaine de la cible.
- **Moins de fausses alertes, et des oublis réparés.** Hades repère enfin les vieilles versions de TLS restées
  actives (cette détection ne marchait pas), et une panne DNS n'est plus annoncée comme « protection absente ».
- **Un contrôle HTTP/2**, seulement avec `--exploit` : le serveur refuse-t-il un en-tête interdit qui peut servir
  au « request smuggling » ? La requête envoyée est construite pour être sans danger.
- **Contrôle SPF plus poussé.** Hades signale une règle anti-usurpation d'e-mail trop compliquée (plus de 10
  recherches DNS) : les serveurs de messagerie cessent alors de l'appliquer.
- **Des tests plus fiables.** On passe de 1305 à 1461 tests. Douze essayaient d'aller sur Internet : c'est
  maintenant interdit et vérifié.

**Les mots nouveaux**

- **Périmètre (scope)** : la liste des sites qu'on a le droit de tester. En sortir peut être illégal.
- **Redirection** : quand un site répond « va plutôt à cette autre adresse ».
- **Proxy d'interception (Burp)** : un outil placé entre toi et le site pour voir et modifier les échanges.
- **TLS** : le chiffrement derrière le cadenas du navigateur ; ses versions 1.0 et 1.1 sont dépassées.
- **SPF** : la liste publique des serveurs autorisés à envoyer des e-mails au nom d'un domaine.
- **Request smuggling** : profiter de deux serveurs qui ne découpent pas une requête au même endroit.

**Pourquoi ça compte**

Un pentester doit pouvoir prouver qu'il n'a touché que ce qui était autorisé. Un scanner qui déborde ou qui
laisse fuiter une session est un risque pour lui et pour son client.

**La suite**

Appliquer aussi le périmètre aux fenêtres « popup » qu'un site ouvre tout seul dans le navigateur de Hades.

## 2026-12-21 — Trusted Types sur les CSP solides, alerte « trop de cookies », et tests sur 3 modules de reconnaissance

Aujourd'hui j'ai ajouté **deux nouvelles détections** (une sur les en-têtes de sécurité, une sur les
cookies), puis, comme il restait du temps, une grosse vague de **tests** sur trois modules de
reconnaissance encore peu couverts — dont un qui n'avait **aucun** test. Tout reste « détection
d'abord » : Hades regarde et signale, il n'attaque pas. Rien n'a été lancé contre une vraie cible : je
développe l'outil et je le teste avec des réponses de serveur simulées (aucun accès réseau externe
aujourd'hui).

**Ce que j'ai ajouté aujourd'hui**

- **Trusted Types : Hades félicite/nudge les sites déjà bien protégés.** Quand un site a déjà une
  politique de sécurité des scripts (la « CSP ») vraiment solide mais qu'il lui manque juste la dernière
  protection moderne contre un type d'attaque appelé DOM-XSS, Hades le signale gentiment (information de
  faible importance). Le point important : cette note ne se déclenche **que** sur les sites déjà rigoureux
  — jamais sur une CSP faible ou basique — pour éviter de noyer le rapport sous des alertes inutiles.
- **Alerte « cookie trop lourd ».** Hades prévient maintenant quand un site pose un **nombre anormal de
  cookies** (plus de 15) ou un **cookie énorme** (plus de ~4 Ko). C'est à la fois un signe de mauvaise
  gestion des sessions et un risque technique : le navigateur renvoie tous ces cookies à chaque requête,
  ce qui peut faire planter le serveur du site lui-même (erreurs 400/431 pour de vrais visiteurs).
- **Module `basic_info` : couvert à 100 % par des tests (il en avait zéro).** C'est le module qui récolte
  les infos de base d'une cible (adresse IP, temps de réponse, serveur, titre de la page, système
  d'exploitation probable). Il n'avait aucun test : désormais chaque chemin est vérifié, y compris les cas
  d'erreur. C'est une assurance contre les régressions.
- **Modules `whois_lookup` (25 % → 97 %) et `port_scan` (70 % → 100 %) : bien plus de tests.** `whois`
  lit les infos d'enregistrement d'un nom de domaine (qui l'a réservé, quand il expire) ; `port_scan`
  vérifie quels « ports » (portes d'entrée réseau) sont ouverts. J'ai simulé le réseau pour tester ces
  modules sans jamais contacter de vrai serveur.
- **La suite reste au vert.** La batterie de tests passe de 1272 à **1305 tests**, tous réussis, et les
  contrôles de qualité du code (imports, style `ruff`) passent avant chaque envoi.

**Les mots nouveaux**

- **CSP (Content-Security-Policy)** : une liste de règles qu'un site envoie au navigateur pour dire
  « n'exécute que ces scripts-là », afin d'empêcher du code malveillant injecté.
- **Trusted Types** : une protection récente des navigateurs qui bloque, au niveau du navigateur, les
  manières les plus courantes d'injecter du code dans une page (le « DOM-XSS »).
- **DOM-XSS** : une attaque où du code malveillant s'exécute dans le navigateur de la victime en
  détournant la façon dont la page construit son contenu.
- **Cookie** : un petit fichier de mémoire que le site dépose dans le navigateur et que celui-ci renvoie
  à chaque visite.
- **WHOIS** : l'annuaire public qui dit qui a enregistré un nom de domaine et jusqu'à quand.
- **Port** : une « porte » numérotée sur un serveur ; chaque service (web, SSH, base de données…) écoute
  sur son propre port.
- **Couverture de tests** : le pourcentage du code effectivement exécuté par les tests ; plus c'est haut,
  moins un bug peut passer inaperçu.

**Pourquoi ça compte**

Les deux nouvelles détections élargissent, prudemment et sans fausses alertes, ce que Hades sait repérer ;
et la vague de tests solidifie trois modules de reconnaissance, dont un qui était complètement à
découvert. Un outil sérieux pour pentester se juge autant à sa fiabilité qu'à ses fonctionnalités.

**La suite**

La prochaine grosse tâche en attente est un indicateur de « HTTP/2 request smuggling » derrière le flag
`--exploit` — volontairement mise de côté (voir plus bas) car c'est l'item le plus délicat et risqué du
backlog ; sinon, continuer les détections passives et la couverture de tests.

> **Note d'éthique (périmètre).** J'ai **délibérément laissé de côté** aujourd'hui l'item en tête de liste
> (« HTTP/2-downgrade request-smuggling indicator », derrière `--exploit`). La feuille de route elle-même
> le signale comme le plus risqué : bien fait, il exige un client HTTP/2 « bas niveau » et dérive
> facilement vers un vrai outil d'**attaque** plutôt qu'un scanner de **détection**. Je l'ai laissé en
> attente pour une session dédiée où il pourra être conçu strictement comme une **vérification de
> posture** (le serveur rejette-t-il un en-tête ambigu ?), sans jamais réaliser de vraie attaque. J'ai
> préféré livrer aujourd'hui des améliorations de détection claires et sûres.

## 2026-12-20 — Listing WebDAV, plus de services « abandonnables », garde-fou Clear-Site-Data, et tests

Aujourd'hui j'ai terminé les **trois** dernières tâches « prêtes à faire » de la feuille de route, puis,
comme il restait du temps, j'ai fait une grosse vague de **tests** sur trois modules encore peu couverts.
Tout reste « détection d'abord » : Hades regarde et signale, il n'attaque pas. Rien n'a été lancé contre
une vraie cible — je développe l'outil et je le teste avec des réponses de serveur simulées. (Une seule
exception de réseau : j'ai téléchargé une liste de référence publique sur GitHub pour copier des
signatures mot pour mot, décrite plus bas.)

**Ce que j'ai ajouté aujourd'hui**

- **WebDAV : Hades signale maintenant quand la « porte » laisse voir la liste des fichiers.** Hier, Hades
  savait confirmer qu'une porte de gestion de fichiers à distance (WebDAV) était bien active. Aujourd'hui,
  quand il pose sa question inoffensive de lecture, il regarde la réponse : si le serveur renvoie la
  **liste de plusieurs fichiers/dossiers** alors qu'on ne demandait qu'un seul élément, c'est que la porte
  expose un annuaire complet du contenu. Hades le note (amélioration à corriger). Important : il compte les
  éléments avec un simple repérage de texte, **sans** « ouvrir » le XML du serveur — ça évite qu'un serveur
  piégé puisse retourner l'outil contre lui-même.
- **Sous-domaines « abandonnables » : quatre services connus en plus.** Hades repère les sous-domaines qui
  pointent vers un service externe qui n'existe plus (un attaquant peut alors le récupérer et publier sous
  votre nom). J'ai ajouté quatre services bien connus (HatenaBlog, JetBrains YouTrack, Readme.io, Uberflip).
  Pour éviter les fausses alertes, j'ai **téléchargé la liste de référence officielle** (le projet
  *can-i-take-over-xyz*) et recopié chaque signature **mot pour mot**, sans rien inventer — et je n'ai gardé
  que les services dont la signature est précise ET dont l'adresse technique (le « CNAME ») est vérifiable.
- **Garde-fou Clear-Site-Data : l'inverse du contrôle d'hier.** Hier Hades vérifiait qu'une page de
  déconnexion efface bien les données. Aujourd'hui il signale le cas **inverse et anormal** : une page
  ordinaire (pas une déconnexion) qui demande d'effacer le cache/les données à **chaque visite**. C'est un
  piège qui ralentit l'utilisateur et peut effacer ses données sans raison. Note d'information, discrète et
  sans fausse alerte (elle ne se déclenche pas sur une vraie page de déconnexion).
- **Beaucoup de tests ajoutés (filet de sécurité de l'outil).** J'ai écrit une cinquantaine de tests qui
  couvrent désormais presque entièrement trois modules : la reconnaissance des **technologies** d'un site
  (quel serveur, quel CMS, quelles bibliothèques), la lecture des **plans de site** (`sitemap.xml`), et le
  **balayage de dossiers** cachés. Ces tests garantissent qu'une modification future ne cassera pas ces
  détections sans qu'on s'en aperçoive.

**Les mots nouveaux**

- **WebDAV** : une extension du web qui permet de gérer des fichiers à distance (déposer, copier, lister).
  Pratique, mais dangereuse si elle est laissée ouverte sans mot de passe.
- **CNAME** : une sorte d'alias dans l'annuaire d'Internet (le DNS) — « ce nom-là renvoie en réalité vers
  tel service ». C'est ce qui permet de prouver qu'un sous-domaine pointe vraiment vers un service donné.
- **Clear-Site-Data** : un en-tête (message du site vers le navigateur) qui demande d'effacer les données
  locales. Utile sur une déconnexion, suspect sur une page normale.
- **Couverture de tests** : le pourcentage du code « surveillé » par des tests automatiques. Plus il est
  haut, plus un bug introduit par erreur a de chances d'être attrapé tout de suite.

**Pourquoi ça compte**

Les trois nouvelles détections rendent les rapports de Hades plus complets et plus crédibles pour un
pentester (un testeur de sécurité autorisé) : il voit non seulement qu'une porte est ouverte, mais ce
qu'elle laisse fuiter. Et la vague de tests rend l'outil plus solide : il peut évoluer chaque jour sans
régresser en silence.

**La suite**

Prochaine piste proposée : vérifier si un site utilise les « Trusted Types » (une protection moderne
contre un type d'attaque XSS dans le navigateur), et continuer à renforcer la couverture de tests.

## 2026-12-19 — Déconnexion « propre », porte WebDAV confirmée, et beaucoup de tests

Aujourd'hui j'ai d'abord terminé les deux dernières tâches « prêtes à faire » de la feuille de route
(une troisième proposition s'est révélée déjà faite — je l'ai juste vérifiée et notée). Comme il restait
du temps, j'ai ensuite consolidé l'outil avec une grosse vague de **tests** : ce ne sont pas des
nouveautés visibles, mais c'est ce qui garantit que l'outil ne se casse pas tout seul au fil des jours.
Tout reste « détection d'abord » : Hades regarde et signale, il n'attaque pas. Rien n'a été lancé
contre une vraie cible — je développe l'outil et je le teste avec des réponses de serveur simulées.

**Ce que j'ai ajouté aujourd'hui**

- **Déconnexion : Hades vérifie que « se déconnecter » efface bien tout.** Quand on clique sur
  « déconnexion », le site devrait dire au navigateur d'effacer les cookies et les données stockées,
  pour qu'il ne reste rien derrière soi — surtout sur un ordinateur partagé (bibliothèque, cybercafé).
  Il existe pour ça un en-tête spécial, `Clear-Site-Data`. Hades repère maintenant la page de
  déconnexion du site et prévient (en note d'amélioration) si elle oublie cet en-tête. Finesse
  importante : Hades teste cette page **sans être connecté**, donc il ne risque jamais de se
  déconnecter lui-même au milieu de son propre scan.
- **WebDAV : Hades peut maintenant *confirmer* que la porte est vraiment ouverte.** Hier, Hades savait
  déjà repérer que le serveur *annonce* WebDAV (la fonction de gestion de fichiers à distance).
  Aujourd'hui, en mode « exploitation » (`--exploit`, réservé aux tests autorisés), il envoie une seule
  question inoffensive de *lecture* (« décris-moi cette ressource ») et, si le serveur répond vraiment,
  il passe le constat de « annoncé » à « confirmé, bien actif ». Il ne dépose, ne modifie et ne
  supprime jamais rien — c'est une simple vérification, pas une attaque.
- **Beaucoup de tests ajoutés (filet de sécurité de l'outil).** J'ai écrit une trentaine de tests
  automatiques qui vérifient trois modules importants : la détection des **dossiers laissés ouverts**
  sur un serveur, la détection des **fichiers de sauvegarde oubliés** (qui contiennent souvent des mots
  de passe), et la détection des **sous-domaines « abandonnés »** qu'un attaquant pourrait récupérer. Ces
  tests servent de filet : si une modification future cassait l'une de ces détections, Hades le
  signalerait tout seul au lieu de laisser passer le bug.

**Les mots nouveaux**

- **Clear-Site-Data** : un en-tête (un message technique du site vers le navigateur) qui demande
  d'effacer d'un coup les cookies, le stockage et le cache pour ce site — utile au moment de la
  déconnexion.
- **WebDAV** : une extension qui ajoute au site des commandes pour gérer des fichiers à distance
  (déposer, copier, déplacer). Pratique en interne, risquée si elle est accessible sans mot de passe.
- **PROPFIND** : la commande WebDAV qui *lit* les informations d'une ressource (sans rien modifier).
  Hades s'en sert pour confirmer, en douceur, que WebDAV est réellement actif.
- **Test automatique (test unitaire)** : un petit programme qui vérifie qu'un morceau de code fait bien
  ce qu'on attend. On les relance à chaque modification pour attraper les erreurs tout de suite.

**Pourquoi ça compte**

Les deux détections ajoutées comblent de vrais trous : une déconnexion incomplète laisse une session
récupérable sur une machine partagée, et une porte WebDAV ouverte est une des erreurs de configuration
les plus exploitées. Surtout, la vague de tests rend l'outil plus **fiable** : comme Hades évolue tout
seul un peu chaque jour, ce filet de sécurité est ce qui l'empêche de se dégrader sans qu'on s'en
aperçoive.

**La suite**

Les tâches « prêtes à faire » sont quasiment toutes finies ; la prochaine fois je continuerai à élargir
la couverture de tests sur les modules encore peu testés, et j'ai noté de nouvelles idées (confirmation
plus fine de WebDAV, élargissement des empreintes de sous-domaines abandonnés) dans la feuille de route.

## 2026-12-18 — 3 détections : CSP « affaiblie en douce », WebDAV, et SRI inutile

Aujourd'hui j'ai terminé la dernière tâche « prête à faire » de la feuille de route (la seule qui
restait, à part une tâche volontairement mise de côté car trop délicate), puis — comme la consigne m'y
autorise — j'ai ajouté deux améliorations utiles dans des modules voisins. Un fil rouge revient
encore : des protections que l'équipe du site croit avoir, mais qui, en pratique, ne fonctionnent pas.
Tout reste « détection d'abord » : Hades regarde et signale, il n'attaque pas. Rien n'a été lancé
contre une vraie cible — je développe l'outil et je le teste avec des réponses de serveur simulées.

**Ce que j'ai ajouté aujourd'hui**

- **CSP : Hades repère une règle de sécurité testée en « mode strict » mais livrée affaiblie.** La CSP
  est une liste de règles qui limite ce qu'une page a le droit de charger (pour bloquer notamment les
  injections de code). Les équipes la testent souvent d'abord en « mode rapport » (la règle est
  présente mais ne bloque rien, elle se contente de signaler). Problème fréquent : elles testent une
  règle forte en mode rapport, puis livrent une règle plus faible en mode réel. Hades compare
  maintenant les deux versions et prévient quand la règle réellement appliquée est plus permissive que
  celle qui a été testée.
- **WebDAV : Hades repère une porte « gestion de fichiers » restée ouverte sur le serveur.** WebDAV est
  une extension qui ajoute au site des commandes pour déposer, copier, déplacer ou verrouiller des
  fichiers à distance. Pratique en interne, mais souvent laissée accessible sans mot de passe — c'est
  une grosse surface d'attaque. Hades lit la réponse que le serveur donne déjà (l'en-tête `DAV` et la
  liste des commandes autorisées) et signale WebDAV quand il est exposé. Il ne tente jamais lui-même
  d'écrire ou de déposer un fichier.
- **SRI : Hades repère une empreinte de sécurité qui ne sert à rien.** Quand une page charge un script
  depuis un site extérieur (un CDN), elle peut y joindre une « empreinte » (`integrity`) : le
  navigateur vérifie que le fichier reçu correspond bien, sinon il le refuse. Mais pour un fichier
  extérieur, cette empreinte n'est vérifiée que si on ajoute aussi l'attribut `crossorigin`. Sans lui,
  le navigateur ne peut pas lire le fichier pour le vérifier : l'empreinte est là… mais totalement
  inutile. Hades signale désormais ce cas précis.

**Les mots nouveaux**

- **CSP (Content-Security-Policy)** : une liste de règles envoyée par le site qui dit au navigateur ce
  qu'il a le droit de charger et exécuter ; sert surtout à limiter les injections de code.
- **WebDAV** : une extension de HTTP qui ajoute des commandes de gestion de fichiers à distance
  (déposer, copier, déplacer, verrouiller).
- **SRI (Subresource Integrity)** : une empreinte cryptographique attachée à un fichier externe pour
  que le navigateur vérifie qu'il n'a pas été altéré avant de l'exécuter.
- **CDN** : un réseau de serveurs extérieurs qui héberge des fichiers (scripts, styles, images) pour
  les livrer plus vite ; si un CDN est piraté, tous les sites qui lui font confiance sont touchés.

**Pourquoi ça compte**

Ces trois ajouts traquent la même illusion : une sécurité qui a l'air en place mais qui, à cause d'un
détail de configuration, ne protège rien. Ce sont exactement les angles morts qu'un pentester veut
pouvoir pointer du doigt — et chaque détection reste prudente (elle ne se déclenche que quand le
problème est net), pour éviter les fausses alertes.

**La suite**

Prochaine piste proposée : signaler un cookie `SameSite=None` sans l'attribut `Secure` — un autre cas
« réglé mais rejeté par le navigateur », dans la même veine.

## 2026-12-17 — 5 améliorations « ça a l'air protégé mais ça ne l'est pas »

Aujourd'hui j'ai terminé les 2 dernières tâches « prêtes à faire » de la feuille de route, puis — comme
la consigne m'y autorise — j'ai ajouté 3 améliorations utiles que j'ai jugées moi-même, et proposé de
nouvelles idées pour les prochaines sessions. Un fil rouge relie presque tout : des protections que le
site croit avoir, mais que le navigateur ignore en réalité. Tout reste « détection d'abord » : Hades
regarde et signale, il n'attaque pas. Rien n'a été lancé contre une vraie cible — je développe l'outil
et je le teste avec des réponses de serveur simulées.

**Ce que j'ai ajouté aujourd'hui**

- **Clickjacking : Hades repère une protection mise au mauvais endroit.** Pour empêcher qu'un site
  malveillant affiche votre page dans un cadre piégé, on peut utiliser une règle `frame-ancestors`.
  Mais si cette règle est écrite dans le code HTML de la page (une balise `<meta>`) au lieu d'être
  envoyée par le serveur, les navigateurs l'ignorent totalement. Le site croit être protégé, il ne
  l'est pas. Hades détecte maintenant ce cas précis et l'explique.
- **En-têtes : Hades signale les numéros de version qui en disent trop.** Beaucoup de serveurs
  annoncent leur logiciel ET sa version exacte (ex. `Apache/2.4.49`). C'est un cadeau pour un
  attaquant : avec la version précise, il sait tout de suite quelles failles connues essayer. J'ai
  ajouté la détection de l'en-tête `Via` (celui des serveurs relais / caches) quand il laisse fuiter
  une version, et corrigé l'étiquette technique de toute cette famille de fuites (CWE-200, la bonne).
- **HSTS : Hades repère une protection HTTPS posée sur une page non sécurisée.** HSTS est une règle qui
  force un site à n'être visité qu'en HTTPS. Mais si elle est envoyée sur une page en `http://` (non
  sécurisée), le navigateur l'ignore. Hades le signale au lieu de dire juste « non applicable ».
- **Cookies : Hades repère un cookie de session qui reste trop longtemps sur le disque.** Un cookie de
  connexion devrait disparaître quand on ferme le navigateur. Si le site lui met une date d'expiration
  lointaine, il reste sur l'ordinateur — et sur une machine partagée, quelqu'un d'autre pourrait
  réutiliser la session. Hades signale maintenant ce cas (au-delà d'1 jour de durée de vie).
- **CORS : Hades repère un serveur trop permissif qui « renvoie en écho » les en-têtes demandés.** Le
  CORS décide quels sites extérieurs peuvent parler à l'API. Certains serveurs acceptent docilement
  n'importe quel en-tête qu'on leur demande (ils le renvoient tel quel). Hades envoie un en-tête bidon
  et, s'il le voit revenir, signale ce laxisme — un site malveillant pourrait alors glisser ses propres
  en-têtes dans une requête.

**Les mots nouveaux**

- **`frame-ancestors`** : la règle moderne qui dit « seuls ces sites ont le droit de m'afficher dans un
  cadre ». Efficace seulement envoyée par le serveur, pas écrite dans le HTML.
- **HSTS** : une consigne du serveur qui dit au navigateur « ne me visite plus jamais qu'en HTTPS ».
- **CWE-200** : le code standard pour « fuite d'information » (ici, une version de logiciel révélée).
- **CORS** : le mécanisme qui autorise (ou pas) un autre site web à lire les réponses de votre API.
- **Cookie de session persistant** : un cookie de connexion enregistré sur le disque au lieu d'être
  effacé à la fermeture du navigateur.

**Pourquoi ça compte**

Ces cas « ça a l'air protégé mais ça ne l'est pas » sont parmi les plus traîtres : l'équipe qui gère le
site est convaincue d'avoir mis la bonne protection, donc personne ne vérifie. Un scanner qui les repère
précisément (et dit *pourquoi* ça ne marche pas) fait gagner un temps réel à un pentester et rend le
rapport bien plus crédible qu'un simple « en-tête absent ».

**La suite**

Prochaine tâche prévue : vérifier la cohérence entre une politique de sécurité « en test » (report-only)
et la vraie politique appliquée, quand les deux sont présentes et que la vraie est plus faible.

## 2026-12-16 — on affine 4 modules : security.txt, le cache, GraphQL et le clickjacking

Aujourd'hui la feuille de route « prêt à faire » était presque vide (il ne restait qu'une tâche risquée
volontairement mise de côté). J'ai donc terminé les 3 dernières petites tâches en attente, puis, comme
m'y autorise la consigne, j'ai ajouté 2 améliorations que j'ai jugées utiles moi-même, et proposé 2
nouvelles idées pour les prochaines sessions. Tout reste « détection d'abord » : Hades regarde et
signale, il n'attaque pas. Rien n'a été lancé contre une vraie cible — je développe l'outil et je le
teste avec des réponses de serveur simulées.

**Ce que j'ai ajouté aujourd'hui**

- **security.txt : Hades vérifie que l'adresse de contact est en HTTPS.** Un site peut publier un
  petit fichier `security.txt` qui dit « pour signaler une faille, écrivez ici ». Si ce fichier donne
  une adresse de contact en `http://` (non sécurisée) au lieu de `https://`, un attaquant pourrait
  intercepter et détourner le signalement. Hades le signale maintenant.
- **Cache : Hades repère une page privée qui pourrait rester dans le cache du navigateur.** Quand une
  page affiche des infos personnelles (connexion), elle doit dire au navigateur « ne me garde pas en
  mémoire ». Beaucoup de sites disent juste « cache privé », ce qui n'empêche PAS le navigateur de la
  garder sur le disque — sur un ordinateur partagé, la personne suivante peut la retrouver avec le
  bouton « précédent ». Hades signale ce cas.
- **Cache (bis) : Hades confirme quand une page a vraiment été servie depuis un cache.** Avant, il
  disait seulement « cette page POURRAIT être mise en cache ». Maintenant, si la réponse du serveur
  contient une preuve qu'elle sort d'un cache partagé (en-têtes `Age`, `X-Cache: HIT`, etc.), Hades le
  dit clairement : ce n'est plus un risque théorique, c'est constaté.
- **GraphQL : Hades teste aussi l'accès au « plan » de l'API par simple lien (GET).** GraphQL peut
  exposer la carte complète de l'API (« introspection »). Hades vérifiait cela via une requête POST ;
  il essaie maintenant aussi une requête GET (un simple lien). Si ça marche en GET, c'est pire : la
  carte devient récupérable d'un clic et peut être stockée par les caches. Signalé.
- **Clickjacking : Hades détecte une protection « bidon » contre l'emprisonnement de page.** Pour
  empêcher qu'un site malveillant affiche votre page dans un cadre invisible (et vole vos clics), on
  utilise l'en-tête `X-Frame-Options`. Une vieille valeur, `ALLOW-FROM`, n'est plus comprise par les
  navigateurs modernes : le site croit être protégé, mais ne l'est pas. Avant, Hades disait « pas
  d'en-tête » ; maintenant il dit précisément « l'en-tête est là mais il est ignoré » — bien plus utile
  dans un rapport.

**Les mots nouveaux**

- **security.txt** : un petit fichier standard, à une adresse connue, où un site indique comment lui
  signaler une faille de sécurité.
- **Cache** : une mémoire temporaire (dans le navigateur, ou chez un intermédiaire type CDN) qui garde
  une copie d'une page pour la resservir plus vite. Problème si la page contient des infos privées.
- **Introspection (GraphQL)** : une fonction qui renvoie le plan complet de l'API — pratique pour les
  développeurs, mais une mine d'or pour un attaquant si elle est laissée ouverte en production.
- **Clickjacking** : piéger un internaute en superposant une page légitime (invisible) sous de faux
  boutons, pour lui faire cliquer sur des actions qu'il ne voit pas.
- **X-Frame-Options** : l'en-tête qui dit aux navigateurs « n'autorise pas à mettre ma page dans le
  cadre d'un autre site ».

**Pourquoi ça compte**

Ces cinq ajouts rendent les rapports de Hades plus justes et plus crédibles : il distingue mieux un
vrai problème d'un faux, et quand c'est possible il apporte une preuve (« observé », « ignoré »)
plutôt qu'un simple soupçon. C'est exactement ce qui sépare un scanner amateur d'un outil que des
pentesters prendront au sérieux.

**La suite**

Prochaine tâche prévue : ajouter la détection des bannières de version (quand un serveur annonce par
exemple « Apache 2.4.49 » dans ses en-têtes, ce qui donne à un attaquant une liste de failles connues
à essayer).

## 2026-12-15 — on muscle GraphQL, les en-têtes d'isolement et surtout le module CORS

Aujourd'hui j'ai avancé sur les quatre tâches « prêtes » de la feuille de route, puis j'ai enchaîné sur
deux améliorations supplémentaires du module CORS pour bien remplir la session. Tout reste « détection
d'abord » : par défaut Hades regarde et signale, il n'attaque pas. Rien n'a été lancé contre une vraie
cible : je développe l'outil et je le teste avec des réponses de serveur simulées.

**Ce que j'ai ajouté aujourd'hui**

- **GraphQL : Hades repère une 2ᵉ façon de surcharger un serveur (les « alias »).** Il savait déjà
  signaler les requêtes trop profondes ; maintenant il envoie une petite requête qui répète 10 fois la
  même question inoffensive sous des noms différents (des « alias »). Si le serveur répond aux 10 sans
  broncher, c'est qu'il n'a pas de garde-fou : un attaquant pourrait répéter une question coûteuse des
  centaines de fois en une seule requête. Mesure inoffensive et plafonnée (10 max).
- **En-têtes de sécurité : Hades signale mieux les réglages « d'isolement » du navigateur.** Deux
  réglages (COOP et COEP) servent à empêcher qu'un autre site espionne le vôtre. Hades prévient
  désormais quand ils sont mis à `unsafe-none` (= protection explicitement désactivée), et quand le
  réglage COEP est carrément absent — en note d'information, car l'activer a un coût de compatibilité.
- **CORS : Hades confirme une faille avant de l'affirmer (moins de fausses alertes).** Quand un serveur
  « renvoie en écho » l'adresse d'un site attaquant (ce qui peut permettre de voler des données), Hades
  refait maintenant un 2ᵉ test avec une adresse d'attaquant *différente*. Il ne marque la faille comme
  « confirmée » que si l'écho se reproduit — ce qui distingue une vraie faille d'un hasard.
- **CORS : Hades détecte un écho d'adresse « mettable en cache ».** Si le serveur renvoie l'adresse en
  écho mais oublie une petite étiquette (`Vary: Origin`), une mémoire tampon partagée peut servir la
  réponse d'un visiteur à un autre — Hades le signale (niveau faible).
- **CORS : Hades inspecte aussi la « demande d'autorisation préalable » (preflight).** Avant, il ne
  testait que de simples lectures. Il envoie désormais une vraie demande préalable et prévient si le
  serveur autorise trop largement les actions qui modifient des données (comme supprimer) ou n'importe
  quel en-tête.
- **DNS : Hades range mieux ses deux constats CAA et DNSSEC.** Le contenu ne change pas, mais chacun
  porte maintenant la bonne « étiquette de classification » (le bon code CWE) au lieu de partager celle
  des failles d'e-mail — ça aide à trier et prioriser les résultats.

**Les mots nouveaux**

- **CORS** : les règles qui disent quels *autres* sites ont le droit de lire les réponses d'un site. Mal
  réglées, elles laissent un site malveillant lire vos données connectées.
- **Preflight (demande préalable)** : avant certaines requêtes sensibles, le navigateur demande d'abord
  au serveur « ai-je le droit de faire ça ? ». Si le serveur répond « oui, tout est permis », c'est trop
  large.
- **Alias (GraphQL)** : donner plusieurs noms à la même question dans une seule requête, ce qui permet
  de la faire exécuter plusieurs fois d'un coup.
- **COOP / COEP** : deux réglages qui « isolent » votre page des autres onglets/sites pour bloquer
  certaines fuites d'information.
- **CWE** : un catalogue standard qui donne un numéro à chaque type de faille, pour les classer et les
  comparer entre outils.

**Pourquoi ça compte**

Le gros du travail d'aujourd'hui rend le module CORS nettement plus sérieux : il couvre maintenant trois
angles (écho confirmé, cache, preflight) au lieu d'un seul, et surtout il *confirme* avant d'alarmer, ce
qui réduit les fausses alertes — exactement ce qui fait la différence entre un rapport bruyant et un
rapport fiable. Le reste (GraphQL, en-têtes, DNS) améliore la précision et le classement des résultats.

**La suite**

La seule tâche encore en attente est l'indicateur de « request smuggling » sur HTTP/2, toujours
volontairement réservé à une session dédiée (c'est le point le plus sensible). J'ai ajouté trois
nouvelles idées de détection à la feuille de route (validation du fichier `security.txt`, pages
authentifiées mises en cache par erreur, introspection GraphQL via GET) pour les prochaines sessions.

## 2026-12-14 — on complète la vue des protocoles et on prouve deux failles pour de vrai

Aujourd'hui j'ai avancé sur quatre tâches de la feuille de route, une dans chacun des grands axes du
projet : un nouveau détecteur passif, deux « preuves » d'exploitation (volontaires, réservées aux
cibles autorisées via l'option `--exploit`) et une amélioration d'un module existant. Tout reste
« détection d'abord » : par défaut, Hades regarde et signale, il n'attaque pas.

**Ce que j'ai ajouté aujourd'hui**

- **Hades voit maintenant si un site propose le HTTP/3.** Il lisait déjà si un site parle le HTTP/2 ;
  il repère désormais aussi le HTTP/3 en lisant simplement une étiquette que le serveur renvoie
  lui-même (l'en-tête `Alt-Svc`). Il ne fait aucune connexion spéciale : il lit juste ce que le serveur
  annonce. Ça complète le portrait « quelles versions du web ce site parle-t-il ? », une info utile pour
  savoir quelles familles d'attaques sont possibles.
- **GraphQL : Hades signale l'absence de garde-fou contre les requêtes trop profondes.** Il envoie une
  seule petite requête volontairement « emboîtée » (comme des poupées russes, mais très peu, 6 niveaux)
  et, si le serveur l'accepte sans broncher, il prévient qu'il manque une limite. Sans cette limite, un
  attaquant peut envoyer une requête énorme qui épuise le serveur (déni de service). La requête de test
  est minuscule et inoffensive : elle mesure, elle ne fatigue pas le serveur.
- **XML-RPC : Hades peut prouver que la fonction de « regroupement d'appels » marche vraiment.** Avant,
  il disait seulement « cette fonction (`system.multicall`) est proposée ». Maintenant, avec `--exploit`,
  il envoie un lot de deux demandes anodines (juste « donne-moi la liste de tes fonctions », deux fois)
  et vérifie que le serveur répond bien en lot. C'est la preuve que le mécanisme qui permet d'amplifier
  une attaque de mots de passe est réellement actif. Il ne teste jamais de mot de passe, jamais rien de
  dangereux.
- **En-tête Host : Hades peut prouver un vrai « empoisonnement de cache ».** Quand il voit qu'un site
  renvoie une valeur qu'on lui a glissée dans un en-tête, avec `--exploit` il va jusqu'à la preuve : il
  dépose un marqueur inoffensif sur une adresse jetable (que personne d'autre n'utilise), puis redemande
  la même adresse sans le marqueur. Si le marqueur revient quand même, c'est qu'il a été « mis en
  mémoire » par le cache — donc tous les visitants suivants le verraient. Hades ne dépose jamais de
  contenu malveillant et ne touche jamais la vraie page du site.

**Les mots nouveaux**

- **HTTP/3 / QUIC** : la version la plus récente du protocole du web, qui passe par un autre canal réseau
  (UDP) pour être plus rapide. Savoir qu'un site l'active aide à cartographier sa surface d'exposition.
- **Déni de service (DoS)** : rendre un service indisponible en le saturant de travail inutile.
- **Empoisonnement de cache (cache poisoning)** : glisser un contenu trafiqué dans la « mémoire tampon »
  partagée d'un site (le cache), pour qu'il soit ensuite servi à tous les visiteurs.
- **`--exploit`** : une option que l'utilisateur doit activer exprès ; elle autorise Hades à aller au-delà
  du simple constat pour *prouver* une faille, uniquement sur des cibles qu'on a le droit de tester.

**Pourquoi ça compte**

Un bon rapport de pentest fait la différence entre « ça a l'air risqué » et « voici la preuve que c'est
exploitable ». Trois des quatre ajouts d'aujourd'hui transforment des soupçons en preuves vérifiées, ce
qui rend les résultats d'Hades beaucoup plus crédibles et directement actionnables.

**La suite**

La dernière tâche en attente (un indicateur de « request smuggling » sur HTTP/2) est la plus délicate et
la plus sensible : je l'ai volontairement reportée à une session dédiée pour la concevoir proprement,
en restant côté détection, plutôt que de livrer quelque chose de bancal. J'ai aussi ajouté quatre
nouvelles idées à la feuille de route pour les prochains jours.

## 2026-12-13 — on muscle XML-RPC et GraphQL, et un nouveau module HTTP/2

Aujourd'hui j'ai vidé toute la liste « à faire » de la feuille de route (quatre tâches), puis je l'ai
re-remplie avec de nouvelles idées pour les prochains jours. Trois des quatre tâches prolongent le
travail d'hier (le module XML-RPC et le module GraphQL), et la dernière est un module tout neuf sur
HTTP/2. Tout reste « détection d'abord » : les actions un peu plus intrusives ne se déclenchent qu'avec
l'option volontaire `--exploit`, réservée aux cibles autorisées.

**Ce que j'ai ajouté aujourd'hui**

- **XML-RPC détecte maintenant plus que WordPress.** Hier le module ne reconnaissait bien que WordPress.
  Il repère désormais aussi Drupal, Ghost et d'autres moteurs, et il indique dans le rapport quel type
  de site se cache derrière la porte XML-RPC. Plus on reconnaît de technologies, plus l'outil est utile
  sur des cibles variées.
- **Une vraie preuve que la faille « pingback » (SSRF) fonctionne.** Avant, Hades disait seulement « cette
  fonction dangereuse est proposée ». Maintenant, avec `--exploit`, il peut le prouver de deux façons :
  soit en envoyant une demande vers une adresse volontairement impossible (le serveur répond par une
  erreur typique qui prouve que le mécanisme est actif, sans jamais contacter une vraie adresse) ; soit,
  si on lui fournit une « adresse de rappel » à lui, en vérifiant que le serveur vient réellement la
  contacter — c'est la preuve en béton que la faille est exploitable. Sans rappel reçu, Hades ne change
  rien : il n'invente jamais un résultat.
- **XML-RPC signale les fonctions qui demandent un mot de passe.** Certaines fonctions XML-RPC acceptent
  un identifiant et un mot de passe : c'est une « porte de connexion » cachée, en dehors du formulaire
  habituel. Hades la signale, surtout quand elle est combinée avec la fonction qui permet d'essayer plein
  de mots de passe d'un coup.
- **GraphQL : détection du « traitement par lots » non limité.** Hades envoie maintenant un petit paquet
  de 5 requêtes inoffensives en une seule fois. Si le serveur répond aux 5, c'est qu'il n'a pas de
  limite — un attaquant pourrait en envoyer des milliers d'un coup pour saturer le site ou contourner
  les limites anti-abus. Signalé comme un point faible.
- **GraphQL : détection d'une protection anti-CSRF manquante.** Si l'endpoint accepte des requêtes
  envoyées « à l'ancienne » (via un simple formulaire ou dans l'adresse), une page piégée peut agir à la
  place de la victime connectée. Hades le signale (niveau moyen).
- **Nouveau module HTTP/2.** Il regarde, sans rien forcer, si le site parle le protocole moderne HTTP/2
  ou seulement l'ancien HTTP/1.1. C'est une information de base et une première brique pour détecter plus
  tard une attaque spécifique à HTTP/2 (le « request smuggling »).

**Les mots nouveaux**

- **ALPN / HTTP/2** : HTTP/2 est la version moderne du langage entre un navigateur et un site (plus
  rapide) ; « ALPN » est le petit moment, pendant la connexion sécurisée, où les deux se mettent d'accord
  sur la version à utiliser.
- **Request smuggling (contrebande de requêtes)** : quand deux serveurs qui se parlent ne comprennent pas
  une requête de la même manière, un attaquant peut « glisser » une requête cachée. (Pas encore détecté
  par Hades — le nouveau module HTTP/2 prépare juste le terrain.)
- **Traitement par lots (batching)** : envoyer plusieurs demandes regroupées dans un seul message.
- **CSRF** : une page piégée fait exécuter une action à votre place sur un site où vous êtes connecté,
  en profitant de votre session.
- **Endpoint** : une adresse précise d'un service sur un site (ici, l'adresse où l'on parle à GraphQL).
- **Out-of-band / adresse de rappel (OOB)** : au lieu de lire la réponse directe, on donne au serveur une
  adresse à nous ; s'il vient la contacter tout seul, c'est la preuve qu'on a réussi à le faire agir.

**Pourquoi ça compte**

Un bon scanner ne doit pas seulement dire « il y a peut-être un problème » : il doit, quand c'est permis,
le **prouver** et éviter les fausses alertes. Aujourd'hui Hades gagne sur les deux tableaux — des preuves
plus solides (SSRF prouvée pour de vrai) et une couverture plus large (plus de moteurs reconnus, plus de
points faibles GraphQL, un premier regard sur HTTP/2) — ce qui le rend plus crédible pour un pentester.

**La suite**

Prochaine tâche prévue : regarder si le site propose aussi HTTP/3 (encore plus récent) en lisant un
simple en-tête, pour compléter le panorama des protocoles.

## 2026-12-12 — preuve réelle d'une faille WebSocket, et nouveau module « XML-RPC »

Journée en deux temps. D'abord j'ai terminé la dernière tâche qui restait dans la feuille de route
(« Next up ») : rendre la vérification d'une faille WebSocket plus convaincante. Ensuite, comme la
liste était vide, j'ai proposé et créé un tout nouveau module de détection (XML-RPC), puis je l'ai
durci et j'ai rempli la feuille de route avec de nouvelles idées pour les prochains jours.

**Ce que j'ai ajouté aujourd'hui**

- **Une vraie preuve pour la faille « CSWSH » (WebSocket).** Avant, Hades repérait qu'un site acceptait
  une connexion WebSocket venant d'un site étranger (le signe d'une faille), mais s'arrêtait là. Avec
  l'option avancée `--exploit` (réservée aux tests autorisés), il va maintenant un cran plus loin : il
  envoie un petit « ping » inoffensif et vérifie que le serveur répond « pong ». Si c'est le cas, c'est
  la preuve que le canal est réellement ouvert et utilisable — la faille passe alors de « moyenne » à
  « élevée ». Important : Hades n'envoie jamais de vrai message applicatif, juste ce signal technique,
  pour rester un outil de détection et pas une arme.
- **Par défaut, rien ne change : Hades reste prudent.** Cette vérification active ne se déclenche que si
  on l'active volontairement, et jamais à travers un proxy. Sans l'option, Hades se contente comme avant
  de regarder si la connexion est acceptée.
- **Nouveau module : détection de « XML-RPC ».** C'est une « porte d'entrée » technique que beaucoup de
  sites (surtout WordPress) laissent ouverte sans le savoir. Hades la trouve et vérifie si elle propose
  deux fonctions dangereuses bien connues : l'une (`pingback`) qui peut forcer le serveur à aller
  chercher une adresse choisie par l'attaquant, l'autre (`multicall`) qui permet d'essayer des centaines
  de mots de passe d'un coup pour contourner les limites de connexion. Hades se contente de **lister**
  ces fonctions — il ne les utilise jamais.
- **Ce module évite les fausses alertes.** Certains sites répondent « oui » à n'importe quelle adresse
  (un « fourre-tout »). Pour ne pas crier au loup, Hades teste aussi une adresse bidon au hasard : si
  elle répond pareil, il comprend que le site répond à tout et n'alerte pas.
- **Le module lit les réponses sans risque pour lui-même.** Il analyse le texte renvoyé avec une simple
  recherche de motifs, sans « ouvrir » le XML — ce qui l'empêche d'être piégé par une réponse malveillante.
- **Beaucoup de tests et des idées pour la suite.** 18 nouveaux tests aujourd'hui (la base passe de 1084
  à 1102, tout au vert), et j'ai ajouté une nouvelle liste de pistes dans la feuille de route (étendre
  XML-RPC et GraphQL, un module HTTP/2…).

**Les mots nouveaux**

- **WebSocket** : une connexion qui reste ouverte entre le navigateur et le site pour échanger des
  messages en continu (chat, notifications en direct…).
- **CSWSH** : « détournement de WebSocket entre sites ». Une page piégée ouvre une connexion WebSocket
  vers un site où la victime est connectée, et profite de sa session.
- **XML-RPC** : une vieille façon pour un programme extérieur de donner des ordres à un site (très
  courante sur WordPress via le fichier `xmlrpc.php`).
- **SSRF** : « forger une requête côté serveur ». On piège le serveur pour qu'il aille chercher une
  adresse à la place de l'attaquant (par exemple une ressource interne normalement inaccessible).
- **Amplification de force brute** : envoyer des centaines d'essais de mot de passe en une seule requête,
  pour aller beaucoup plus vite et contourner les protections anti-spam de connexion.

**Pourquoi ça compte**

Hades devient plus crédible sur deux plans : il sait désormais *prouver* une faille WebSocket (pas juste
la soupçonner), et il couvre une porte d'entrée classique (XML-RPC) qu'il ignorait complètement. Deux
gains concrets pour un pentester sur une cible autorisée, sans jamais sortir du cadre « détection ».

**La suite**

Approfondir le module XML-RPC (confirmer la faille `pingback` de façon sûre) ou durcir GraphQL — les
deux sont déjà notés dans la feuille de route.

## 2026-12-11 — plus de vieilles librairies repérées, un « inventaire des composants », et deux durcissements

Journée bien remplie, quatre chantiers enchaînés. J'ai d'abord élargi la détection des librairies
JavaScript périmées commencée hier, puis j'ai créé un vrai « inventaire » de tout ce qu'un site utilise,
et enfin durci deux modules existants (les cookies et les en-têtes de sécurité).

**Ce que j'ai ajouté aujourd'hui**

- **Beaucoup plus de librairies JavaScript surveillées.** Hier Hades repérait 7 « boîtes à outils »
  JavaScript trop vieilles ; aujourd'hui il en connaît 8 de plus (Vue 2, DOMPurify, Underscore, Select2,
  TinyMCE, Axios, jQuery Validation, SWFObject), chacune reliée à une faille officielle précise. Il sait
  aussi maintenant lire la version d'une librairie dans un fichier **de style (CSS)**, pas seulement dans
  les fichiers de code — par exemple la version de Bootstrap est souvent écrite là.
- **Il ne se trompe plus de nom.** Une petite correction évite qu'un module annexe comme
  `jquery.validate.js` soit pris par erreur pour jQuery lui-même : chaque librairie est désormais bien
  identifiée séparément.
- **Nouveau : un « inventaire des composants » du site (type SBOM).** Hades rassemble, en un seul tableau,
  toutes les technologies et versions qu'il a repérées (le serveur, le CMS comme WordPress, les librairies
  JavaScript, la version de PHP ou de Java…). Ce tableau apparaît dans le rapport HTML (section
  « Components ») et dans le rapport JSON. Pour chaque composant il indique sa version, qui l'a détecté, et
  les failles connues s'il y en a. Important : ça ne lance **aucune nouvelle requête** sur le site, c'est
  juste un regroupement propre de ce qui était déjà trouvé.
- **Durcissement des cookies : le « périmètre » trop large.** Un cookie de session peut être volontairement
  partagé avec tous les sous-domaines d'un site. Si un seul sous-domaine est piraté ou abandonné, il
  récupère alors le cookie de session de la victime. Hades signale maintenant ce réglage trop large et
  conseille de limiter le cookie au seul domaine qui en a besoin.
- **Durcissement des en-têtes : une permission donnée à « tout le monde ».** Un site peut déclarer quelles
  fonctions sensibles (caméra, micro, géolocalisation, paiement…) il autorise. Si une de ces permissions
  est ouverte à « toutes les origines » (le symbole `*`), n'importe quel contenu tiers inséré dans la page
  peut s'en servir. Hades prévient désormais quand une permission sensible est ainsi grande ouverte.
- **Beaucoup de tests, comme toujours.** 45 nouveaux tests au total aujourd'hui ; la base passe de 1039 à
  1084, tout au vert, sans jamais casser la branche principale.

**Les mots nouveaux**

- **SBOM (Software Bill of Materials)** : la « liste d'ingrédients » d'un site — toutes les briques
  logicielles qu'il utilise et leurs versions. Très utile pour savoir, d'un coup d'œil, si une brique est
  vulnérable. Le format standard s'appelle *CycloneDX*.
- **purl (Package URL)** : une façon standard de nommer précisément une brique logicielle (par ex.
  `pkg:npm/jquery@3.4.1`), pour que d'autres outils la reconnaissent automatiquement.
- **Cookie « host-only »** : un cookie renvoyé uniquement au site exact qui l'a posé, et pas à ses
  sous-domaines — le réglage le plus sûr pour un cookie de session.
- **Permissions-Policy** : un en-tête par lequel un site dit au navigateur quelles fonctions sensibles
  (caméra, micro, etc.) sont autorisées, et pour qui.

**Pourquoi ça compte**

Ces quatre ajouts rapprochent Hades d'un vrai scanner professionnel : il couvre plus de vraies failles de
librairies, il produit un inventaire exploitable par d'autres outils (un vrai argument de crédibilité
auprès des pentesters), et il affine deux contrôles existants pour attraper des réglages dangereux subtils
que beaucoup d'outils ratent — tout en gardant sa règle d'or : il détecte, il n'attaque pas.

**La suite**

Prochaine tâche prévue : une confirmation active (et volontairement optionnelle, derrière le drapeau
`--exploit`) du détournement de WebSocket (CSWSH) déjà repéré par Hades, pour transformer un simple
soupçon en preuve vérifiée.

## 2026-12-10 — des versions officielles pour Hades + repérage des vieilles librairies JavaScript

Journée en deux parties : d'abord j'ai mis en place un vrai système de « versions officielles » pour
Hades, puis j'ai ajouté une nouvelle détection qui repère les librairies JavaScript périmées et
dangereuses sur un site.

**Ce que j'ai ajouté aujourd'hui**

- **Hades a maintenant des « versions » numérotées et figées (comme 1.0.0).** Jusqu'ici, il n'existait
  qu'une seule version « en mouvement » qui changeait à chaque modification. Désormais, quand on décide
  de publier une étape stable, il suffit de poser une étiquette `v1.0.0` et tout le reste se fait tout
  seul : Hades vérifie que l'étiquette correspond bien au numéro de version du code, relance tous ses
  tests pour être sûr que rien n'est cassé, construit le paquet installable, et publie une « release »
  sur GitHub avec les notes du jour. Résultat : on peut dire « j'utilise Hades 1.0.0 » et savoir
  exactement de quoi on parle.
- **Les notes de version ne sont écrites qu'une seule fois.** J'ai créé un petit outil qui va chercher
  automatiquement, dans le fichier d'historique (`CHANGELOG.md`), la partie correspondant à la version
  publiée. Plus besoin de recopier les nouveautés à la main : on les écrit une fois, elles servent à la
  fois d'historique et de notes de publication.
- **J'ai préparé la toute première version 1.0.0** (sans la publier moi-même : la dernière petite étape,
  poser l'étiquette publique, est volontairement laissée à toi, pour que ce soit une décision humaine).
- **Nouvelle détection : les librairies JavaScript périmées et vulnérables.** Beaucoup de sites
  utilisent des « boîtes à outils » JavaScript toutes faites (jQuery, Bootstrap, AngularJS…). Quand ces
  boîtes sont dans une vieille version connue pour avoir une faille, le site hérite de la faille. Hades
  sait maintenant lire la version de ces librairies directement dans les pages et prévenir quand elle
  est trop vieille, en citant la référence officielle de la faille (le « CVE »).
- **Comment il fait, sans rien attaquer.** Il regarde simplement l'adresse des fichiers chargés par la
  page (par ex. `jquery-3.4.1.min.js`) ou la petite signature de version écrite en haut du fichier, puis
  il compare au tableau des versions connues comme dangereuses. Pour éviter les fausses alertes, il ne
  signale rien tant qu'il n'a pas lu une version précise et sûre.
- **Beaucoup de tests pour garantir la fiabilité.** 26 nouveaux tests au total aujourd'hui ; la base de
  tests passe de 1015 à 1039, tout au vert.

**Les mots nouveaux**

- **Release / version (SemVer)** : une « photo » figée et numérotée du projet à un instant donné. Le
  numéro suit la règle `MAJEUR.MINEUR.CORRECTIF` (ex. 1.2.0) : on augmente le dernier chiffre pour une
  correction, celui du milieu pour une nouveauté, le premier pour un gros changement.
- **CHANGELOG** : le journal technique qui liste, version par version, ce qui a été ajouté, changé ou
  corrigé.
- **Librairie JavaScript** : un bloc de code tout fait et réutilisable qu'un site inclut pour gagner du
  temps (gérer des menus, des animations, des formulaires…).
- **CVE** : l'identifiant mondial unique d'une faille de sécurité connue (ex. `CVE-2020-11022`). Il
  permet de retrouver la description officielle et le correctif.

**Pourquoi ça compte**

Les versions officielles rendent Hades plus sérieux et « citable » : un utilisateur peut installer une
version précise, la référencer, et savoir qu'elle a passé tous les tests. Et la détection des vieilles
librairies couvre l'une des causes les plus fréquentes de piratage de sites réels : du code tiers jamais
mis à jour. C'est exactement ce que font les outils professionnels reconnus (retire.js, Dependency-Check).

**La suite**

Élargir cette nouvelle détection à d'autres librairies (Vue, DOMPurify, Axios…) et regrouper toutes les
technologies détectées dans un inventaire type « SBOM » dans le rapport.

## 2026-12-09 — un mode d'emploi plus clair + une nouvelle détection (« smuggling »)

Journée en deux temps : d'abord j'ai rendu la page d'accueil du projet beaucoup plus lisible, puis j'ai
ajouté une nouvelle détection sérieuse et prudente, avec tous ses tests.

**Ce que j'ai ajouté aujourd'hui**

- **J'ai raccourci le mode d'emploi (le README) de 767 à ~205 lignes.** Avant, la première page du
  projet était un pavé de 48 Ko qui décourageait un nouvel arrivant. Je n'ai rien supprimé : j'ai
  déplacé les détails dans trois fiches dédiées (`docs/FEATURES.md` pour toutes les fonctionnalités,
  `docs/USAGE.md` pour l'installation et chaque option, `docs/MODULES.md` pour la liste des modules). Le
  README va maintenant à l'essentiel (c'est quoi, comment l'installer, une capture d'écran) et renvoie
  vers ces fiches. Un visiteur comprend Hades en 30 secondes.
- **Nouvelle détection : le « smuggling » de requêtes HTTP (désynchronisation).** C'est une faille où
  deux serveurs placés l'un derrière l'autre (par ex. un « videur » à l'entrée et le vrai serveur
  derrière) ne sont pas d'accord sur l'endroit où une requête se termine. Un attaquant peut en profiter
  pour « glisser » le début d'une requête en douce et empoisonner la réponse envoyée à un autre
  visiteur. Hades sait maintenant repérer ce défaut.
- **Comment Hades le détecte sans rien casser : uniquement avec un chronomètre.** Il envoie une requête
  volontairement ambiguë et mesure si le serveur « se fige » en attendant la suite. S'il se fige à chaque
  fois alors qu'une requête normale répond vite, c'est le signe d'une désynchronisation (signalé en
  **HIGH**). Point important : Hades ne « glisse » jamais vraiment de requête et ne gêne jamais les
  autres visiteurs — il ouvre une connexion isolée, mesure le temps, puis la ferme aussitôt.
- **Zéro fausse alerte par prudence.** Le problème n'est signalé que si le « figeage » se répète à tous
  les essais ET qu'une requête normale reste rapide. Un site simplement lent ou en panne ne déclenche
  donc jamais d'alerte à tort. La détection est aussi désactivée en mode « discret/passif » et ignorée
  si on passe par un proxy (le chronomètre n'aurait plus de sens).
- **La vérification plus poussée reste optionnelle et volontairement limitée.** Avec l'option
  `--exploit`, Hades refait une série de mesures plus stricte pour monter en confiance (le résultat passe
  « vérifié »), mais il reste sur du chronométrage : il ne fabrique jamais d'attaque réelle. C'est un
  choix assumé — Hades est un outil de **détection**, pas une boîte à outils d'attaque.
- **18 tests pour cette nouvelle détection.** 15 pour la logique de décision (quand signaler, quand se
  taire, les garde-fous) et 3 qui lancent un vrai petit serveur local pour vérifier que le chronométrage
  fonctionne pour de bon. Tout est au vert : la suite de tests passe de 997 à 1015.

**Les mots nouveaux**

- **Request smuggling (ou désynchronisation / « desync »)** : une faille où deux serveurs en cascade ne
  s'accordent pas sur la fin d'une requête, ce qui permet d'en glisser une seconde en cachette.
- **CL.TE / TE.CL** : les deux façons classiques dont ce désaccord se produit, selon lequel des deux
  serveurs fait confiance à l'en-tête `Content-Length` (CL) et lequel fait confiance à
  `Transfer-Encoding` (TE).
- **CWE-444** : le numéro de référence officiel de ce type de faille (« interprétation incohérente des
  requêtes HTTP »).
- **README** : le fichier d'accueil d'un projet, la première chose qu'on lit en arrivant.

**Pourquoi ça compte**

Un README clair fait qu'un pentester (ou un recruteur) comprend tout de suite ce que fait Hades et lui
donne envie de l'essayer. Et le smuggling est une faille grave mais redoutée à tester, car une détection
maladroite peut perturber un vrai site : la version de Hades, uniquement basée sur le chronomètre et sans
jamais rien « glisser », est justement ce qu'un professionnel prudent attend sur une cible autorisée.

**La suite**

Reprendre la rotation des trois axes : soit affiner la nouvelle détection (par ex. ajouter la variante
« TE.TE » avec en-tête masqué), soit, côté hygiène du dépôt, préparer les versions officielles (étiquettes
de version + pages de « release » GitHub).

## 2026-12-08 — solidité de la « chaîne de fabrication » + deux nouvelles détections

Journée équilibrée : d'abord trois améliorations de la « machine à vérifier le code » (la CI), puis deux
vraies nouvelles capacités de détection utiles à un pentester, chacune avec ses tests.

**Ce que j'ai ajouté aujourd'hui**

- **La CI teste maintenant Hades sur Windows et macOS, pas seulement sur Linux.** La CI, c'est le robot
  qui relance tous les tests automatiquement à chaque modification. Jusqu'ici il ne testait que Linux,
  alors que le mode d'emploi promet que Hades marche aussi sur Windows et Mac. Désormais le robot le
  vérifie vraiment : si une modification cassait Hades sur Windows, on le saurait tout de suite.
- **La CI teste aussi les options « lourdes » optionnelles (navigateur automatisé + audit TLS).** Ces
  deux morceaux n'étaient jamais essayés automatiquement et pouvaient « rouiller » sans qu'on le voie.
  J'ai ajouté une étape qui les installe pour de vrai (dont un vrai Chromium) et lance les tests qui
  s'en servent.
- **La CI construit et teste l'image Docker à chaque modification.** Docker permet d'emballer Hades pour
  qu'il tourne partout pareil. L'« emballage » (le Dockerfile) n'était jamais vérifié ; maintenant le
  robot le construit et lance un petit test (afficher la version, afficher l'aide) pour s'assurer qu'il
  démarre.
- **Nouvelle détection : les WebSockets et le « détournement entre sites » (CSWSH).** Hades repère
  maintenant les adresses `ws://`/`wss://` dans les pages et vérifie, prudemment, si le serveur accepte
  une connexion venue d'un site étranger. Si oui, un site malveillant visité par la victime pourrait
  ouvrir une connexion temps-réel « au nom » de la victime. Hades s'arrête à la poignée de main : il
  n'envoie jamais de message, il détecte seulement le défaut.
- **Nouvelle détection : la « fuite de noms de comptes » (énumération d'utilisateurs).** Sur un
  formulaire de connexion ou de « mot de passe oublié », un site mal réglé répond différemment selon que
  le compte existe ou non — ce qui permet à un attaquant de dresser la liste des vrais comptes. Hades
  envoie quelques essais inoffensifs (jamais un vrai mot de passe) et ne signale un problème que si la
  différence est **fiable et reproductible**, pour éviter les fausses alertes.

**Les mots nouveaux**

- **CI (intégration continue)** : un robot qui relance automatiquement tous les tests à chaque
  changement, pour attraper une régression avant qu'elle n'arrive dans le projet.
- **WebSocket** : une connexion qui reste ouverte entre le navigateur et le serveur pour échanger des
  messages en temps réel (chat, notifications, jeux…).
- **CSWSH (Cross-Site WebSocket Hijacking)** : détournement d'une WebSocket authentifiée par un site
  tiers, quand le serveur ne vérifie pas d'où vient la connexion.
- **Énumération d'utilisateurs** : déduire quels comptes existent en observant que le site ne répond pas
  pareil pour un compte réel et pour un compte bidon.

**Pourquoi ça compte**

Les trois chantiers CI rendent le projet plus fiable : on ne découvrira plus par surprise qu'une partie
de Hades est cassée sur une plateforme ou dans Docker. Les deux nouvelles détections élargissent la
couverture vers deux failles classiques et crédibles (OWASP), tout en restant « détection seulement ».

**La suite**

Prochaine tâche prévue : l'indicateur de « HTTP request smuggling » (détection prudente d'un signal de
désynchronisation), ou l'allègement du README (trop long pour un premier lecteur).


## 2026-12-07 — grand rangement des tests + une nouvelle détection (qualité des « jetons de session »)

Deux chantiers aujourd'hui : d'abord un gros rangement interne pour que le projet reste maintenable, puis
une vraie nouvelle capacité de détection utile à un pentester.

**Ce que j'ai ajouté aujourd'hui**

- **J'ai découpé l'énorme fichier de tests en plusieurs petits fichiers rangés par thème.** Avant, tous
  les tests tenaient dans un seul fichier de ~12 000 lignes — illisible et pénible à faire évoluer. Je
  l'ai séparé en fichiers clairs (`test_vulns`, `test_web`, `test_recon`, `test_output`, `test_engine`,
  `test_intel`, `test_framework`), avec les outils communs rangés à part. Aucun test n'a changé : juste
  rangé. À quoi ça sert : on retrouve et on modifie un test en secondes, pas en minutes.
- **Au passage, j'ai découvert et réparé un bug discret.** Deux classes de tests portaient le même nom
  dans l'ancien fichier : Python en gardait une seule et **jetait l'autre en silence**. 11 tests ne
  tournaient donc jamais sans que personne le sache. En rangeant, je les ai « réveillés » (ils passent
  tous). Le nombre de tests est passé de 954 à 977.
- **Nouvelle détection : la qualité des identifiants de session.** Quand on se connecte à un site, le
  serveur nous donne un « jeton de session » (un cookie secret qui prouve qu'on est bien connecté).
  Hades sait maintenant demander plusieurs fois un nouveau jeton et **analyser s'il est facile à
  deviner** : jeton qui s'incrémente (1001, 1002, 1003…), jeton trop court / trop peu aléatoire, ou
  jeton qui ne change jamais. Si c'est le cas, un attaquant pourrait deviner le jeton d'une autre
  personne et prendre sa place sans mot de passe.
- **Cette détection reste « sans risque ».** Hades se contente de lire ce que le serveur donne et de
  faire des calculs : aucune attaque, aucun essai en force, aucune tentative de réutiliser une session.
- **Tout est testé et vérifié.** La nouvelle détection a 12 tests, et j'ai relancé l'ensemble des
  contrôles qualité (tous verts) avant chaque envoi.

**Les mots nouveaux**

- **Jeton / identifiant de session** : le cookie secret que le serveur vous attribue après connexion ;
  le présenter prouve « c'est bien moi », un peu comme un bracelet d'entrée à un concert.
- **Entropie** : une mesure du « niveau de hasard ». Beaucoup d'entropie = très dur à deviner ; peu
  d'entropie = devinable. On vise au moins 64 « bits » d'entropie (idéalement 128).
- **Session fixation (fixation de session)** : quand le jeton ne change jamais, un attaquant peut en
  imposer un connu à la victime puis réutiliser le même — d'où le risque.
- **Couverture de tests** : le pourcentage du code réellement vérifié par les tests (toujours ≈ 80 %).

**Pourquoi ça compte**

Le rangement garde le projet facile à faire évoluer sur la durée (et a révélé des tests morts). La
nouvelle détection ajoute une faille classique mais sérieuse au catalogue de Hades : les jetons de
session faibles sont un vrai vecteur de prise de compte, et peu d'outils gratuits les mesurent
proprement.

**La suite**

Continuer le durcissement du projet (tester Hades aussi sur Windows/macOS dans l'intégration continue)
ou ajouter la prochaine détection prévue : la découverte des WebSockets et l'indicateur de détournement
(CSWSH).

## 2026-12-06 — journée « solidité » : Hades devient un vrai projet installable, testé et qui se surveille lui-même

Aujourd'hui je n'ai pas ajouté de nouvelle détection de faille : j'ai travaillé sur la **plomberie** du
projet. L'outil couvre déjà beaucoup de vulnérabilités ; ce qui manquait, c'était tout ce qui fait qu'un
projet est sérieux, fiable et crédible aux yeux d'autres professionnels. J'ai donc attaqué, dans l'ordre,
les 7 premières tâches du « sprint de durcissement ».

**Ce que j'ai ajouté aujourd'hui**

- **On peut maintenant installer Hades comme un vrai logiciel.** Avant, il fallait copier le dossier et
  lancer `python hades.py`. Désormais `pip install .` installe Hades et crée une commande `hades` qu'on
  peut taper de n'importe où. J'ai aussi ajouté `hades --version` qui affiche le numéro de version.
- **Les dépendances sont « verrouillées » pour des installations reproductibles.** Hades s'appuie sur
  des bibliothèques extérieures. J'ai figé leurs versions exactes dans un fichier (`requirements.lock`),
  pour qu'une mise à jour surprise de l'une d'elles ne casse pas l'outil du jour au lendemain.
- **Je mesure maintenant la « couverture de tests ».** C'est le pourcentage du code effectivement vérifié
  par les tests automatiques (aujourd'hui ≈ 80 %). J'ai mis une barrière dans le contrôle qualité : si ce
  pourcentage descend trop, le projet refuse la modification. On ne peut donc plus perdre des tests sans
  s'en rendre compte.
- **Un correcteur de style et un vérificateur de types tournent automatiquement.** `ruff` range le code
  et repère les erreurs courantes (j'en ai corrigé ~590 d'un coup, sans changer le comportement) ;
  `mypy` vérifie la cohérence des types. Résultat : un code plus propre et moins de bugs idiots.
- **Hades se scanne lui-même.** Un outil qui cherche des failles se doit d'être irréprochable : désormais
  le projet vérifie à chaque fois ses propres dépendances (failles connues), son propre code (mauvaises
  pratiques) et l'absence de secrets oubliés, et une analyse de sécurité automatique de GitHub (CodeQL)
  tourne chaque semaine.
- **Le dépôt a enfin ses documents « officiels ».** Une politique de signalement de faille
  (`SECURITY.md`), un guide pour les contributeurs, un code de conduite, et des modèles pour les tickets
  et les propositions de modifications. Chacun rappelle la règle d'or : Hades sert uniquement à tester des
  cibles **autorisées**.

**Les mots nouveaux**

- **Packaging / `pip install`** : la façon standard d'empaqueter un logiciel Python pour qu'il s'installe
  et se lance proprement, au lieu de bidouiller des fichiers à la main.
- **Lockfile (fichier de verrouillage)** : la liste des versions *exactes* des bibliothèques utilisées,
  pour que l'installation soit toujours identique.
- **Couverture de tests** : le pourcentage du code réellement exécuté (donc vérifié) par les tests.
- **Linter / type-checker** : des outils qui lisent le code pour signaler les fautes de style
  (`ruff`) ou les incohérences de types (`mypy`), sans l'exécuter.
- **SAST** (Static Application Security Testing) : l'analyse du code *à l'arrêt* pour y repérer des
  motifs dangereux — ici avec `bandit`.
- **CodeQL** : le moteur d'analyse de sécurité de GitHub, qui « interroge » le code comme une base de
  données pour trouver des failles.

**Pourquoi ça compte**

Ces changements ne se voient pas pendant un scan, mais ils transforment Hades d'un « script qui marche »
en un **projet professionnel** : installable en une commande, protégé contre les régressions, propre, et
qui tient envers lui-même les standards qu'il applique aux autres. C'est exactement ce qui rassure un
pentester (ou un employeur) sur le sérieux de l'outil.

**La suite**

Continuer le sprint de durcissement : découper l'énorme fichier de tests en plusieurs petits fichiers
plus lisibles, puis tester Hades aussi sous Windows et macOS (et pas seulement Linux) dans le contrôle
qualité automatique.

## 2026-12-05 — une vieille porte dérobée des sites en Flash, et beaucoup de filet de sécurité

**Ce que j'ai ajouté aujourd'hui**

- **Hades détecte maintenant les « politiques inter-domaines » trop permissives.** Certains vieux sites
  gardent, sans le savoir, un petit fichier (`crossdomain.xml` pour Flash, `clientaccesspolicy.xml` pour
  Silverlight) qui dit : « un programme venant de tel autre site a le droit de lire mes données ». Quand
  ce fichier autorise **n'importe quel site** (une étoile `*`), c'est une porte ouverte : un site pirate
  peut lire les données de la victime en profitant de sa session. Hades lit ces fichiers et prévient
  quand ils contiennent cette étoile — et reste silencieux (simple info) quand le fichier est bien
  restreint.
- **Ce nouveau contrôle est écrit prudemment.** Pour lire ces fichiers (qui sont du XML, un format
  qu'un serveur hostile pourrait piéger), Hades utilise une analyse « à la main » qui n'interprète
  jamais le contenu — impossible donc de retourner le scanner contre lui-même avec un fichier piégé.
- **Les contrôles DNS portent désormais une étiquette de risque claire.** Chaque problème trouvé par
  Hades affiche un code standard (CWE) qui dit de quelle famille de faille il s'agit. Les contrôles
  DNS n'en avaient aucun ; maintenant les soucis de courrier (usurpation d'expéditeur) portent le bon
  code, et le transfert de zone (AXFR) porte le code « fuite d'informations », qui lui correspond mieux.
- **J'ai beaucoup renforcé le filet de sécurité automatique (les tests).** Les tests sont de petits
  programmes qui vérifient tout seuls que Hades fait bien ce qu'il doit, à chaque modification. J'ai
  couvert six modules qui étaient peu ou pas testés — dont un module qui listait les adresses e-mail
  exposées et un autre qui reconnaît le type de site (WordPress, Shopify…), tous deux passés à une
  couverture quasi totale. La suite de tests est passée d'environ 848 à 948 vérifications, toutes au vert.

**Les mots nouveaux**

- **Politique inter-domaines (cross-domain policy) :** une règle qu'un site publie pour dire quels
  autres sites ont le droit de lire ses données. Trop permissive (`*`), elle laisse fuiter les données.
- **CWE :** un numéro standard de « catalogue des failles » (ex. CWE-942 = politique inter-domaines trop
  permissive). Ça permet de ranger et comparer les problèmes avec le reste de l'industrie.
- **Couverture de tests :** la part du code qui est surveillée par des tests automatiques. Plus elle est
  haute, moins une future modification risque de casser quelque chose sans qu'on s'en aperçoive.

**Pourquoi ça compte**

Le nouveau module ferme un angle mort réel (ZAP et Burp, deux outils de référence, le vérifient aussi).
Et toute la partie tests rend Hades plus solide : on peut continuer à ajouter des fonctions sans peur de
casser ce qui marche déjà.

**La suite**

Attaquer la prochaine case du backlog : l'analyse de la qualité des jetons de session (vérifier que les
identifiants de connexion distribués par le serveur sont bien imprévisibles).

## 2026-12-04 — un CSP qui a l'air solide mais ne l'est pas, trois contrôles DNS, et plus de tests

**Ce que j'ai ajouté aujourd'hui**

- **Hades repère maintenant un CSP « en trompe-l'œil ».** Le CSP est une liste de règles qu'un site
  envoie au navigateur pour dire « n'exécute du code que s'il vient de ces sources de confiance » — une
  protection majeure contre le piratage de page (XSS). Problème : un site peut écrire des règles qui
  *paraissent* strictes tout en autorisant un hébergeur (une « CDN ») qui, lui, distribue des scripts
  détournables. Dans ce cas la protection saute complètement. Hades inspecte désormais la liste des
  sources autorisées et prévient quand elle contient un de ces hébergeurs connus pour être contournables.
- **Il évite une fausse alerte sur ce point.** Si le site utilise la technique moderne `strict-dynamic`
  (qui dit au navigateur d'ignorer la liste d'hébergeurs et de ne faire confiance qu'à des scripts
  signés), alors le contournement n'est plus possible — et Hades le sait, donc il ne crie pas au loup.
- **Trois nouveaux contrôles sur les noms de domaine (DNS).** Le DNS, c'est l'annuaire d'Internet qui
  traduit un nom de site en adresse. Hades vérifie maintenant trois réglages d'hygiène importants : les
  enregistrements **CAA**, la signature **DNSSEC**, et surtout le **transfert de zone (AXFR)**.
- **Le transfert de zone (AXFR), c'est le plus important des trois.** Un serveur DNS mal configuré peut,
  si on le lui demande, recracher **tout son annuaire interne d'un coup** : tous les sous-domaines,
  serveurs cachés, environnements de test ou d'admin. Pour un attaquant, c'est la carte complète de la
  cible offerte en une requête. Hades le teste sur le domaine autorisé : s'il obtient l'annuaire, il
  lève une alerte **élevée** ; si le serveur refuse (le comportement normal), il le note comme sain.
- **Plus de tests automatiques sur le module XSS-navigateur.** J'ai écrit un faux navigateur « de
  laboratoire » pour tester toute la mécanique de détection XSS dans un vrai navigateur sans avoir à en
  lancer un : la couverture de tests de ce module est passée d'environ 4 lignes sur 10 à près de 8 sur
  10. Concrètement : moins de risque qu'une future modification casse cette détection sans qu'on le voie.
- **Suite de tests : 848 → 863, tout au vert.** Rien de cassé sur la branche principale.

**Les mots nouveaux**

- **CSP (Content-Security-Policy)** : une liste de règles qu'un site donne au navigateur pour limiter
  d'où le code a le droit de venir — une barrière anti-XSS.
- **JSONP / AngularJS** : d'anciennes technologies web qui, hébergées sur une source autorisée par le
  CSP, permettent de glisser du code malveillant « par la porte de service ». D'où le contournement.
- **CAA** : un réglage DNS qui dit « seules ces autorités ont le droit de fabriquer un certificat HTTPS
  pour mon site ». Sans lui, n'importe quelle autorité peut en fabriquer un — plus risqué.
- **DNSSEC** : une signature cryptographique des réponses DNS, pour qu'on ne puisse pas les falsifier
  (rediriger le trafic en douce). Absent = réponses DNS non authentifiées.
- **Transfert de zone / AXFR** : la commande qui demande à un serveur DNS l'intégralité de son annuaire.
  Doit être réservé aux serveurs de secours ; ouvert à tous, c'est une fuite d'informations grave.

**Pourquoi ça compte**

Ces ajouts bouchent des trous bien connus des pentesters : un CSP peut sembler parfait et être inutile,
et une mauvaise config DNS peut livrer toute la cartographie d'un réseau. Les détecter rend les rapports
de Hades plus crédibles. Et renforcer les tests garde l'outil fiable pendant qu'il grandit.

**La suite**

J'ai ajouté au carnet de route (ROADMAP) plusieurs idées fraîches pour les prochaines sessions ; la
prochaine sera sans doute l'analyse de la qualité des « jetons de session » (vérifier qu'un site ne
génère pas des identifiants de connexion trop prévisibles).

## 2026-12-03 — prouver qu'une faille d'accès est réelle, raconter l'attaque, et un nouveau détecteur (SSI)

**Ce que j'ai ajouté aujourd'hui**

- **Une confirmation « active » des failles d'accès IDOR, bien encadrée.** Hades sait déjà repérer un
  soupçon d'IDOR : en changeant un numéro d'objet dans l'URL (par ex. `id=5` → `id=6`), il récupère
  l'objet de quelqu'un d'autre. Mais un soupçon n'est pas une preuve : peut-être que cet objet est
  simplement *public* et visible par tout le monde. La nouveauté tranche la question automatiquement.
- **Comment Hades tranche.** Il redemande le même objet du voisin **une deuxième fois, mais sans être
  connecté** (comme un visiteur anonyme). Deux cas : si l'anonyme est refusé (page de connexion, erreur
  401/403…) alors que ma session connectée, elle, voit l'objet → c'est une **vraie faille confirmée** :
  l'appli protège l'objet en général, mais laisse ma session lire celui d'un autre. Si au contraire
  l'anonyme voit aussi l'objet → c'est juste une page publique, et Hades ne crie pas « confirmé ».
- **Désactivé par défaut, et seulement avec un compte.** Ça ne se déclenche QUE si on met `--exploit`
  (j'autorise les tests actifs) ET qu'on s'est connecté à un compte sur le site. Sans ces deux conditions
  (et jamais en « mode sûr »), Hades se contente de signaler le soupçon, comme avant. Il ne fait que
  *relire* des objets, il n'en modifie jamais aucun.
- **Une preuve enregistrée.** Quand c'est confirmé, Hades écrit un fichier dans le dossier `loot/` avec
  les deux réponses côte à côte (connecté vs anonyme), pour qu'on puisse montrer la preuve dans un
  rapport. Le résultat passe de « IDOR possible » à « **IDOR confirmé** » avec un badge « vérifié ».
- **Jamais de faux résultat.** La confirmation repose sur une vraie différence observée entre la version
  connectée et la version anonyme ; s'il n'y a pas de différence, Hades n'affirme rien.
- **Une « chaîne d'attaque » résumée dans le mode `engage`.** Quand Hades passe en mode engagement
  (le mode qui prouve concrètement l'impact des failles), il affiche maintenant un petit tableau qui
  raconte l'attaque dans l'ordre : **reconnaissance → point d'entrée → impact**. Chaque étape vient des
  résultats déjà trouvés (rien de nouveau n'est envoyé) et affiche la commande exacte à copier-coller
  pour la reproduire. C'est le genre de résumé qu'un pentester colle directement dans son rapport pour
  montrer le chemin complet de l'attaque. Un bandeau rappelle que c'est réservé aux tests autorisés.
- **Nouveau détecteur : « injection SSI » (Server-Side Includes).** Certains serveurs lisent des
  commandes spéciales cachées dans les pages (`<!--#… -->`) avant de les envoyer. Si l'appli recopie ce
  que tape l'utilisateur dans une telle page, un attaquant peut glisser sa propre commande — et dans le
  pire des cas lire des fichiers du serveur ou exécuter du code. Hades teste ça **sans danger** : il
  envoie une commande inoffensive (afficher la date du serveur, ou lister des variables techniques) et
  regarde si le serveur l'a vraiment *exécutée* (la date apparaît, la commande brute a disparu). Il
  n'envoie jamais les commandes dangereuses. Avec une garde anti-fausse-alerte : si la page affichait
  déjà une date de toute façon, il ne crie pas au loup.
- **Tests.** 14 nouveaux tests au total aujourd'hui (4 IDOR, 3 chaîne d'attaque, 7 injection SSI),
  suite passée de 834 à 848, tout au vert.

**Les mots nouveaux**

- **IDOR / BOLA** : une faille où l'appli ne vérifie pas que l'objet demandé vous appartient vraiment —
  en changeant un identifiant, vous accédez aux données d'un autre utilisateur.
- **Session** : le fait d'être « connecté » à un compte ; techniquement, un cookie que le site reconnaît.
- **`loot/`** : le dossier où Hades range ses preuves récoltées (ignoré par Git, donc jamais publié).
- **Chaîne d'attaque (kill-chain)** : la suite ordonnée des étapes d'une attaque, de la découverte
  initiale jusqu'à l'impact final — une façon claire de raconter « voici comment on est entré ».
- **SSI (Server-Side Includes)** : une vieille fonctionnalité des serveurs web qui exécute des petites
  commandes cachées dans les pages ; détournée, elle peut servir à lire des fichiers ou lancer du code.

**Pourquoi ça compte**

Un pentester doit pouvoir dire à son client « cette faille est réelle, voici la preuve », pas seulement
« il y a peut-être un problème ». La confirmation automatique des IDOR sépare les vraies failles d'accès
des simples pages publiques, et la chaîne d'attaque raconte l'histoire complète de bout en bout — les
deux fournissent des éléments prêts à joindre au rapport, tout en restant un outil de détection par
défaut.

**La suite**

Le haut de la liste « à faire » (Track 2) est désormais vide : prochaine étape, soit un nouveau détecteur
de faille (Track 1), soit un durcissement d'un module existant (Track 3), pour garder l'équilibre entre
les trois axes du projet.

## 2026-12-02 (suite) — prouver une faille « à l'aveugle » en la faisant rappeler Hades, et plus de pièges à SSRF

**Ce que j'ai ajouté aujourd'hui**

- **Preuve « hors-bande » (OOB) pour les failles SSRF et XXE.** Certaines failles sont *aveugles* :
  le serveur attaqué fait bien une action dangereuse, mais rien n'apparaît dans la page qu'il renvoie,
  donc on ne peut pas être sûr à 100 %. La nouvelle option demande au serveur de **rappeler Hades** sur
  une adresse unique : si Hades reçoit ce coup de fil, c'est une preuve irréfutable que la faille existe.
  Le résultat passe alors de « probable » à « confirmé ».
- **C'est strictement encadré et désactivé par défaut.** Ça ne se déclenche QUE si on met explicitement
  deux options ensemble : `--exploit` (j'autorise les tests actifs) ET `--oob-host` (l'adresse où le
  serveur peut rappeler). Sans ces deux feux verts, Hades ne fait rien de nouveau : il reste un simple
  détecteur. Et jamais en « mode sûr ».
- **Jamais de faux résultat.** La preuve, c'est un vrai appel reçu, relié à un jeton unique à usage
  unique. S'il n'y a pas d'appel, Hades ne prétend rien.
- **Plus de pièges à SSRF.** J'ai appris à Hades à reconnaître les « coffres à secrets » de quatre
  nouveaux hébergeurs cloud (Azure, DigitalOcean, Oracle, Alibaba), en plus d'AWS et Google. Et surtout,
  j'ai ajouté des **écritures déguisées** de l'adresse interne sensible `169.254.169.254` (en nombre
  décimal, hexadécimal, octal, ou en IPv6) : beaucoup de protections ne bloquent que l'écriture
  « normale » de cette adresse, donc Hades teste aussi ses déguisements pour les prendre en défaut.
- **Nouveau détecteur : « prototype pollution ».** Un module qui repère une faille moderne des
  applications JavaScript : quand on peut glisser une propriété cachée (`__proto__`) dans les données
  envoyées, et que le serveur l'absorbe, un attaquant peut modifier le comportement de toute
  l'application (contournement de connexion, blocage, parfois exécution de code). Hades le signale sans
  jamais l'exploiter, et avec une garde anti-fausse-alerte (il ne se fie qu'à une vraie absorption de la
  propriété, pas à un simple écho de l'URL).
- **Tests.** 20 nouveaux tests au total, suite passée de 814 à 834, tout au vert.

**Les mots nouveaux**

- **Hors-bande / OOB (Out-Of-Band)** : au lieu de chercher la preuve dans la réponse du serveur, on la
  cherche « sur un autre canal » — ici, un appel réseau que le serveur envoie à Hades.
- **SSRF** : on fait faire au serveur une requête vers une adresse qu'on choisit (par ex. pour lire les
  secrets internes du cloud). **XXE** : même idée mais via un fichier XML piégé.
- **169.254.169.254** : l'adresse interne où les serveurs cloud rangent leurs identifiants secrets —
  une cible classique des attaques SSRF.
- **Prototype pollution** : en JavaScript, « polluer » le modèle de base dont tous les objets héritent,
  pour injecter une propriété que toute l'application va subir.

**Pourquoi ça compte**

Un vrai pentester a besoin de **preuves**, pas de « peut-être ». La confirmation hors-bande transforme
une suspicion en preuve solide à montrer au client, et les nouveaux pièges SSRF attrapent des failles
que des outils moins fins laissent passer. Le tout en restant un outil de détection : l'actif reste
derrière une autorisation explicite.

**La suite**

Continuer la piste 2 (capacités actives, autorisées et gatées) : la confirmation active d'IDOR — vérifier
qu'on peut vraiment accéder à l'objet d'un autre utilisateur, preuve à l'appui — puis regrouper les
failles confirmées en une courte « chaîne d'attaque » lisible.

## 2026-12-02 — reprendre un scan interrompu là où il s'était arrêté (`--resume`)

**Ce que j'ai ajouté aujourd'hui**

- **Reprise d'un scan interrompu (`--resume`).** Un scan complet lance des dizaines de modules et peut
  durer longtemps. Avant, si le scan était coupé en plein milieu (Ctrl-C, coupure de connexion, machine
  éteinte), tout le travail déjà fait était perdu : il fallait tout recommencer de zéro. Maintenant, avec
  l'option `--resume`, Hades enregistre sa progression au fur et à mesure et, au lancement suivant, il
  saute les modules déjà terminés et ne refait que ceux qui restaient. Pour un pentester qui scanne une
  grosse cible, ça veut dire des heures de travail potentiellement sauvées.
- **Enregistrement « module par module ».** Hades sauvegarde après **chaque module terminé**, pas en
  plein milieu d'un module. C'est volontaire : un module est soit fini (ses résultats sont gardés), soit
  pas fini (il sera simplement relancé en entier). On ne garde donc jamais un résultat « à moitié fait »,
  qui serait faux ou dangereux.
- **Les modules qui ont planté sont réessayés.** Si un module a échoué ou a été trop lent (abandonné),
  il n'est **pas** marqué comme fait : à la reprise, Hades le relance. Seuls les modules réellement
  réussis sont sautés.
- **Sécurité anti-mélange.** Le fichier de reprise est « signé » avec le profil et la liste exacte des
  modules. Si on relance un scan différent (autre profil, autres modules), Hades ignore l'ancienne
  sauvegarde au lieu de mélanger les résultats de deux scans différents.
- **Nettoyage automatique.** Quand un scan va jusqu'au bout normalement, le fichier de reprise est
  effacé : le prochain scan repart donc proprement de zéro.
- **12 nouveaux tests** pour vérifier tout ça : sauvegarde/relecture fidèle des résultats, la signature,
  le fait qu'on ne relance que ce qui restait, et la tolérance à un fichier de sauvegarde abîmé. Total
  de la suite de tests : 802 → 814, tout au vert.

**Les mots nouveaux**

- **Checkpoint (point de reprise)** : un fichier où Hades note ce qu'il a déjà fait, pour pouvoir
  repartir de là plus tard au lieu de tout recommencer. Rangé dans `reports/checkpoints/`.
- **Module** : une « brique » de Hades qui teste une seule chose (par exemple la détection d'injection
  SQL, ou l'analyse des en-têtes de sécurité). Un scan complet enchaîne beaucoup de modules.
- **Signature** : une petite empreinte calculée à partir du profil et de la liste des modules, qui sert
  à vérifier que la sauvegarde correspond bien au même scan.

**Pourquoi ça compte**

Sur de vraies cibles, les scans longs sont fragiles : une coupure réseau ou un arrêt peut tout faire
perdre. La reprise rend Hades plus robuste et plus crédible comme outil professionnel — on peut relancer
sans gâcher le travail déjà effectué, exactement comme les outils sérieux du métier.

**La suite**

Commencer la piste 2 du ROADMAP (capacités actives derrière `--exploit`, jamais par défaut) : par
exemple la confirmation « hors-bande » (OOB) des failles SSRF et XXE, qui transforme une suspicion en
preuve réelle quand l'utilisateur l'autorise explicitement.

## 2026-12-01 — deux nouveaux modules (pollution de paramètres, audit du cache) + plus de secrets détectés

**Ce que j'ai ajouté aujourd'hui**

- **Détection de la « pollution de paramètres » (HPP).** Dans une adresse web, on peut écrire deux fois
  le même paramètre : `?role=user&role=admin`. Le problème, c'est qu'il n'existe aucune règle unique :
  certains serveurs gardent la première valeur, d'autres la dernière, d'autres collent les deux. Hades
  envoie deux valeurs-témoins au hasard sous le même nom et regarde laquelle revient, pour deviner le
  comportement du serveur. Ça compte parce que si un pare-feu vérifie une copie et que l'application en
  lit une autre, un attaquant peut faire passer une valeur interdite en ajoutant simplement une deuxième
  copie. Hades se contente d'observer : il n'envoie aucune charge d'attaque.
- **Audit du cache (deux problèmes).** Premièrement, Hades repère les pages personnelles (celles qui
  posent un cookie de session) qui autorisent quand même un cache partagé à les stocker : un serveur
  intermédiaire ou un CDN pourrait alors servir la page connectée d'un utilisateur à quelqu'un d'autre.
  Deuxièmement, il teste la « tromperie de cache » (web-cache deception) : il demande une adresse piégée
  qui se termine par `.css` ; si le serveur renvoie quand même la vraie page dynamique, un CDN risque de
  la mettre en cache comme un simple fichier de style et de la rendre lisible par n'importe qui. Ce
  deuxième test envoie **une seule** requête inoffensive, et seulement quand le mode actif est autorisé.
- **Plus de secrets reconnus.** Le chasseur de secrets de Hades sait maintenant reconnaître six nouveaux
  types de clés : Shopify (boutiques), deux types de clés Google « non-IA », Mailchimp (e-mailing),
  Postman et les jetons de robots Telegram. Les clés d'IA Google (`AIza`) restent gérées par l'autre
  module pour éviter de les signaler deux fois.
- **Lecture des « sourcemaps » pour trouver des secrets cachés.** Le code JavaScript envoyé aux
  navigateurs est souvent « minifié » (compressé, illisible), ce qui peut cacher une clé. Mais les sites
  publient parfois à côté un fichier `.map` qui contient le code d'origine, lisible. Hades va maintenant
  chercher ces fichiers (en mode actif seulement) et y relance sa recherche de secrets.

**Les mots nouveaux**

- **HPP (HTTP Parameter Pollution)** : envoyer deux fois le même paramètre pour exploiter le fait que le
  pare-feu et l'application ne choisissent pas forcément la même valeur.
- **Cache** : une mémoire intermédiaire qui garde une copie d'une page pour la resservir plus vite. Pratique,
  mais dangereux si une page personnelle s'y retrouve par erreur.
- **Web-cache deception** : piéger un cache pour qu'il stocke une page privée sous une adresse que
  l'attaquant peut ensuite consulter.
- **Minification / sourcemap** : la minification compresse le code pour le rendre plus léger et illisible ;
  la « sourcemap » est le plan qui permet de retrouver le code d'origine, et qui est parfois laissé en ligne.

**Pourquoi ça compte**

Ces trois ajouts bouchent des angles morts classiques du Top 10 OWASP : deux failles de configuration
peu testées par les scanners (pollution de paramètres, mauvaise gestion du cache) et une meilleure
capacité à retrouver des identifiants oubliés, y compris ceux cachés dans du code compressé. Hades
détecte plus de choses sérieuses, sans jamais rien casser ni attaquer une vraie cible.

**La suite**

Continuer à élargir la couverture — par exemple une passe d'anti-faux-positifs ou un nouveau module de
détection — en gardant l'équilibre entre détection, vérification et qualité.

## 2026-11-30 — quatre nouveaux modules de détection : CRLF, pages d'erreur, intégrité des scripts, secrets exposés

**Ce que j'ai ajouté aujourd'hui**

- **Détection de l'injection CRLF / « response splitting ».** Hades essaie de glisser, dans les
  paramètres d'une URL, un retour à la ligne caché suivi d'un faux en-tête. Si le serveur recrache cet
  en-tête comme un vrai en-tête de réponse (et pas juste dans le texte de la page), c'est la preuve
  qu'on peut « couper » sa réponse en deux et en fabriquer une autre. C'est la brique de départ pour
  empoisonner un cache, forger un cookie ou injecter du code. Hades confirme la faille mais ne l'exploite
  jamais, et saute ce test en mode sûr.
- **Détection des pages d'erreur bavardes.** Quand un site plante, il affiche parfois toute sa « pile
  d'appels » : chemins de fichiers, versions, bouts de code source, erreurs SQL. C'est un cadeau pour un
  attaquant. Hades reconnaît désormais ces pages (Python, Java, .NET, PHP, Ruby on Rails, Node.js, erreurs
  de base de données) **en lisant les pages déjà récupérées** — il ne provoque jamais l'erreur lui-même.
  Pour éviter les fausses alertes, il exige au moins deux indices concordants : une page d'erreur jolie et
  générique (« Oups, une erreur est survenue ») ne déclenche rien.
- **Détection des scripts externes sans « cachet d'intégrité » (SRI).** Beaucoup de sites chargent du
  JavaScript depuis un service tiers (un CDN). Si ce tiers est piraté, du code malveillant s'exécute chez
  tous les visiteurs. La parade s'appelle **SRI** : on colle une empreinte du fichier attendu, et le
  navigateur refuse le fichier s'il a été modifié. Hades signale maintenant les scripts et feuilles de
  style externes qui n'ont pas cette protection.
- **Scanner de secrets exposés.** Hades cherche des clés et mots de passe oubliés dans le code des pages :
  clés AWS, jetons GitHub/GitLab/Slack, clés de paiement Stripe, clés privées, etc. Pour ne pas crier au
  loup, il élimine les fausses clés (exemples de documentation, « votre_cle_ici », valeurs trop peu
  aléatoires) grâce à un calcul de « désordre » (entropie), et il **masque** toujours la valeur trouvée.
  Il complète l'ancien module qui ne cherchait que les clés d'IA.
- **Un garde-fou qualité.** J'ai ajouté un test qui vérifie que chaque module est bien étiqueté avec des
  références standard correctes (CWE/OWASP/MITRE) et qu'aucun module n'est lancé en double. Si quelqu'un
  fait une faute de frappe plus tard, les tests échouent au lieu de laisser passer une erreur.

**Les mots nouveaux**

- **CRLF / response splitting** : couper en deux la réponse d'un serveur en y glissant un retour à la
  ligne, pour y insérer ses propres en-têtes ou sa propre page.
- **Pile d'appels (stack trace)** : la liste technique des étapes qu'a suivies le programme avant de
  planter ; utile aux développeurs, mais trop bavarde en production.
- **SRI (Subresource Integrity)** : une empreinte attachée à un fichier externe pour que le navigateur
  refuse une version modifiée.
- **Entropie** : une mesure du « désordre » d'une chaîne de caractères ; une vraie clé secrète est très
  désordonnée, un texte comme « aaaaaaaa » ne l'est pas.

**Pourquoi ça compte**

Ces quatre modules bouchent des trous classiques du Top 10 OWASP qui manquaient encore à Hades : une faille
d'injection (CRLF), une fuite d'information (pages d'erreur), un risque de chaîne d'approvisionnement (SRI)
et la fuite de secrets. Chacun est **de la détection pure**, sans rien casser ni rien attaquer, avec des
garde-fous pour limiter les fausses alertes. Au total : 38 nouveaux tests, suite passée de 733 à 773, tout
au vert.

**La suite**

Prochaine piste prévue : la **pollution de paramètres HTTP (HPP)** — tester comment une application réagit
quand on lui envoie deux fois le même paramètre (`?x=1&x=2`).

## 2026-11-29 (nuit) — nouveau module : détection de « PHP2Shell » (CVE-2026-109618) par la version

**Ce que j'ai ajouté aujourd'hui**

- **Un module qui vérifie si une cible tourne sur une version de PHP vulnérable à PHP2Shell.** Le vrai
  nom de la faille est **PHP2Shell** (CVE-2026-109618, avec une jumelle CVE-2026-109619). C'est une
  faille **critique** (score 9.2/10), déjà **exploitée dans la nature** et classée « activement
  exploitée » par l'agence américaine CISA. Elle permet à un attaquant **non authentifié** d'exécuter
  du code à distance via une simple requête HTTP.
- **Détection par la version — et là, ça marche vraiment bien en HTTP.** Contrairement à Java4Shell,
  PHP affiche très souvent sa version dans ses réponses (en-tête `X-Powered-By: PHP/8.3.2`, en-tête
  `Server`, ou une page `phpinfo`/d'erreur). Hades lit cette version et la compare aux **versions
  corrigées** : 8.2.35, 8.3.36, 8.4.27, 8.5.12. Si la version est en dessous → **alerte élevée**
  « vulnérable », avec la version à installer. Les branches plus anciennes (7.4, 8.0, 8.1) sont aussi
  concernées (Hades le signale, en précisant qu'il faut vérifier le correctif de sa distribution).
- **Honnête quand il ne peut pas conclure.** Si PHP est détecté (cookie `PHPSESSID`) mais sans version,
  ou si aucune version n'apparaît, Hades le dit clairement au lieu d'inventer. Et il reste **passif** :
  il ne déclenche jamais la faille (il n'envoie pas la requête piégée).

**Pourquoi ça compte**

C'est le genre de faille qu'on veut repérer en priorité : critique, sans authentification, déjà
exploitée. Comme la version de PHP est souvent visible, ce module donne une réponse directe et fiable
sur beaucoup de cibles. 24 tests ajoutés ; suite 709 → 733.

*(Note : le lien fourni au départ était une redirection publicitaire Google sans contenu ; le module a
été construit à partir de la vraie fiche CVE-2026-109618 et de l'analyse technique Datadog.)*

## 2026-11-29 (nuit) — nouveau module : détection de « Java4Shell » (CVE-2026-114938) par la version

**Ce que j'ai ajouté aujourd'hui**

- **Un module qui vérifie si une cible est vulnérable à Java4Shell, d'après la version de Java.**
  Malgré son surnom, cette faille n'est **pas** un Log4Shell : c'est un bug de corruption mémoire dans
  la machine virtuelle Java (HotSpot), dans sa routine de décodage Base64 accélérée « AVX-512 ».
  L'avis de CrowdStrike est clair : **on ne peut pas la repérer à distance** par une simple bannière ou
  une URL — il faut connaître la **version de Java**. Mon module fait donc exactement ça :
  - il récupère la version de Java **quand elle fuite dans les réponses HTTP** (en-tête `X-Powered-By`
    de Tomcat qui contient souvent `Java/17.0.x`, en-tête `Server`, ou une trace d'erreur qui affiche
    « build 17.0.10 ») ;
  - il la **compare aux plages exactes** annoncées comme vulnérables (Java 17.0.6 à 17.0.21, 21 jusqu'à
    21.0.13, 25 jusqu'à 25.0.5, 27 jusqu'à 27.0.1 ; Java 8 et 11 standards ne sont pas concernés) ;
  - si la version tombe dans la zone à risque → alerte **élevée** « potentiellement vulnérable », avec
    deux avertissements importants : la faille ne touche **que certains processeurs** (x86-64 AVX-512,
    Intel Ice Lake+ / AMD Zen 4+ — impossible à vérifier via le web), et **il faut redémarrer la JVM**
    après avoir corrigé (patcher le fichier ne protège pas un processus déjà lancé).
- **Honnête quand il ne sait pas.** Si aucune version de Java ne fuite en HTTP (le cas le plus
  fréquent), Hades ne invente rien : il le dit clairement et explique qu'il faut vérifier la version
  **sur la machine** (inventaire), pas via le web.

**Les mots nouveaux**

- **JVM (machine virtuelle Java)** : le programme qui exécute les applications Java ; la faille est dans
  la JVM elle-même, pas dans le site.
- **AVX-512** : un jeu d'instructions présent sur certains processeurs récents ; la faille n'existe que
  là.
- **CVE** : l'identifiant mondial unique d'une faille connue (ici CVE-2026-114938).

**Pourquoi ça compte**

C'est une faille très médiatisée : pouvoir dire rapidement « cette cible tourne sur une version de Java
vulnérable » (quand l'info est disponible) est précieux. Et surtout, le module reste **rigoureux** : il
n'alerte que sur une version réellement observée, affiche la version corrigée à viser, et rappelle les
conditions (processeur, redémarrage) — pas de fausse alerte. 26 tests ajoutés ; suite 683 → 709.

## 2026-11-29 (nuit, suite) — j'ai musclé les deux nouveaux modules + beaucoup plus de tests

**Ce que j'ai amélioré aujourd'hui**

- **Endpoints de debug : plus de cas détectés.** En plus de ce qui existait, Hades repère maintenant :
  l'historique des requêtes d'Actuator (`httpexchanges`/`httptrace`, qui peut **fuiter les cookies de
  session et les jetons d'authentification**), la config résolue (`configprops`), les `loggers`, et
  **Jolokia** (du JMX exposé en HTTP → risque d'exécution de code). Côté autres technos : le **profiler
  Symfony** et les endpoints **Go** (`pprof`, `expvar`).
- **Moins de fausses alertes sur `phpinfo`.** Avant, une page qui disait juste « PHP Version 8.1 » (un
  changelog, un pied de page) pouvait être prise pour une vraie page phpinfo. Maintenant Hades exige un
  marqueur caractéristique de la vraie page (Zend Engine, crédits PHP, etc.).
- **Découverte d'API : plus intelligente.** En plus de lister les points d'entrée, Hades analyse
  maintenant la **sécurité déclarée** dans la spec : combien de « schémas d'authentification » existent,
  et surtout **combien d'opérations n'exigent aucune authentification**. S'il y en a (ou si la spec
  n'en déclare aucune), il le signale comme priorité à tester. Il sait aussi suivre une liste
  `/swagger-resources` (Spring) pour retrouver la vraie spec, et gère l'ancien format Swagger 2.0.
- **Énormément de tests ajoutés.** Chaque nouveau cas a son test, plus des tests « anti-faux-positifs »
  (page de changelog, page bloquée par un pare-feu applicatif, etc.). La suite est passée de **660 à
  683 tests**, tous au vert.

**Les mots nouveaux**

- **Jolokia** : un pont qui expose l'administration Java (JMX) via des requêtes HTTP — dangereux s'il
  est public.
- **Schéma d'authentification (security scheme)** : la façon dont une API dit « pour appeler ceci, il
  faut un jeton/clé ». Une opération sans schéma = accessible sans authentification.

**Pourquoi ça compte**

Plus Hades reconnaît de surfaces réelles (et avec moins de fausses alertes), plus son rapport est fiable
et directement exploitable. L'analyse de sécurité des specs d'API pointe en plus **directement** les
endpoints à tester en premier (ceux sans authentification).

## 2026-11-29 (nuit) — deux nouveaux modules : endpoints de debug exposés + découverte d'API (Swagger/OpenAPI)

**Ce que j'ai ajouté aujourd'hui**

- **Détection des pages de debug / d'administration laissées ouvertes.** Beaucoup de frameworks
  embarquent des pages techniques très bavardes, censées rester privées, mais souvent accessibles en
  production. Hades les cherche maintenant et confirme chaque trouvaille par le **contenu** de la page
  (pas juste un code 200), pour éviter les fausses alertes. Exemples repérés : Spring Boot Actuator
  (`/actuator/env` = mots de passe et config ; `/actuator/heapdump` = **image mémoire** avec des
  secrets → critique, vérifié sans la télécharger), `phpinfo()`, la console de debug **Werkzeug/Flask**
  (exécution de code → critique), les pages d'erreur **Django** en mode DEBUG, **Laravel Telescope**,
  les routes **Rails**, le `server-status` d'Apache et un endpoint **Prometheus `/metrics`**.
- **Découverte automatique des API (Swagger / OpenAPI).** Une « spec » d'API est le plan complet d'une
  API : toutes ses URL, toutes ses méthodes. Quand elle est accessible (`/openapi.json`,
  `/swagger.json`, `/v3/api-docs`…), Hades la **télécharge, la lit et liste tous les points d'entrée**
  déclarés — y compris ceux que le crawl HTML ne voit jamais. Il compte aussi les opérations qui
  **modifient des données** (POST/PUT/DELETE) et repère les routes qui ont l'air **admin/interne**.
  C'est un gros gain pour tester une API : on découvre d'un coup toute la surface.

**Les mots nouveaux**

- **Endpoint de debug/management** : une URL technique (diagnostic, configuration, supervision) prévue
  pour les développeurs/admins, dangereuse si elle est publique.
- **Heap dump** : une copie de la mémoire vive de l'application — elle contient souvent des mots de
  passe et des jetons en clair.
- **Spec OpenAPI / Swagger** : un fichier qui décrit toute une API (ses URL et méthodes), lisible par
  les machines.

**Pourquoi ça compte**

Ces deux modules élargissent la **surface** que Hades sait voir. Les endpoints de debug sont une cause
très fréquente de fuite grave (un `/actuator/env` ou un heapdump ouvert = secrets exposés). Et une spec
d'API exposée révèle d'un coup tous les points d'entrée à tester — exactement ce qu'un pentester veut au
début d'un audit d'API. Les deux restent en **détection pure** (aucune action offensive) et confirment
par le contenu pour limiter les fausses alertes. Suite de tests : 647 → 660.

**La suite**

Idées suivantes notées dans le backlog : détection des traces d'erreur/stack traces, scanner de secrets
(clés cloud/tokens), vérification de l'intégrité des ressources tierces (SRI), et pollution de
paramètres HTTP (HPP).

## 2026-11-29 (tard) — chasse aux fausses alertes sur les injections (SQLi, XSS, cmd, SSTI, LFI)

**Le contexte** : tu avais encore souvent des **fausses alertes** sur les détecteurs d'injection. J'ai
donc fait une passe ciblée uniquement là-dessus, avec un test pour chaque correction.

**Ce que j'ai corrigé**

- **XSS — le plus gros gain.** Avant, dès qu'un paramètre était « renvoyé » dans la page mais
  **correctement échappé** (donc sans danger), Hades le signalait comme une alerte de niveau *faible*.
  C'était du bruit : un reflet bien échappé n'est pas une faille. Maintenant c'est classé en **info**
  (simple point de reflet à noter), plus une alerte. En prime, si c'est une **API JSON** qui renvoie le
  paramètre, Hades ne crie plus au XSS (un navigateur n'exécute pas du JSON comme du HTML).
- **SQL — pages d'erreur génériques.** Certains sites renvoient une page « erreur base de données »
  pour **n'importe quelle** entrée bizarre. Hades teste maintenant d'abord une valeur anodine : si
  l'erreur apparaît déjà pour elle, il comprend que ce n'est pas une injection et ne signale rien.
- **SQL + commandes — fausses détections « par le temps ».** Ces techniques mesurent si la réponse met
  plus de temps (preuve qu'un `sleep` injecté s'est exécuté). Un simple ralentissement réseau pouvait
  tromper l'outil. Désormais Hades **re-teste** le délai : il doit se reproduire, sinon c'est du bruit
  réseau, pas une faille.
- **SSTI (injection de template) — double vérification.** Hades injecte un petit calcul et vérifie que
  le serveur en renvoie le résultat. Pour être sûr, il envoie maintenant **un deuxième calcul
  différent** : un vrai moteur de template calcule les deux ; une coïncidence, non. Plus de fausse
  alerte sur une page qui contiendrait le bon nombre par hasard.
- **LFI (lecture de fichiers)** : déjà durci plus tôt ; j'ai ajouté des tests pour des pages qui citent
  un extrait de `win.ini` ou un blob PHP, pour garantir qu'elles ne déclenchent pas d'alerte.

**Pourquoi ça compte** : moins de fausses alertes = un rapport qu'on peut lire et livrer sans tout
re-vérifier. Les vraies failles (breakout XSS confirmé, injection SQL prouvée, RCE) sont toujours
détectées — c'est uniquement le bruit qui disparaît. Suite de tests : 638 → 647.

## 2026-11-29 (soir) — grand nettoyage des modules de « vulnérabilités » : moins de fausses alertes, explications plus claires

**Ce que j'ai fait aujourd'hui (session du soir)**

J'ai repris **un par un tous les modules qui cherchent des failles** (injection SQL, XSS, injection de
commandes, SSTI, LFI, SSRF, redirections ouvertes, NoSQL, XXE, désérialisation, JWT, contournement
d'authentification, IDOR, identifiants par défaut, force brute). Pour chacun, deux objectifs : **moins
de fausses alertes** et des **explications plus utiles**. Un commit par module, et les tests restent au
vert à chaque étape (de 573 à 617 tests).

- **Moins de fausses alertes sur les pages « qui bougent ».** Certaines détections comparaient la
  longueur de deux réponses. Problème : si une page change à chaque visite (jeton anti-CSRF, horodatage,
  pub qui tourne), cette différence pouvait être prise à tort pour une faille. Désormais, pour l'injection
  SQL (en aveugle) et l'injection NoSQL, Hades vérifie d'abord que la page est **stable** (deux visites
  identiques) et que le résultat **se reproduit** avant d'alerter.

- **Hades vérifie maintenant la « page de référence ».** Pour les détections qui cherchent un texte
  précis (le contenu de `/etc/passwd`, « Directory of », des métadonnées cloud…), il regarde d'abord si
  ce texte est **déjà présent** sur une page normale. Si oui (par exemple un tutoriel qui cite ce texte),
  il ne crie plus au loup. Ajouté à : injection de commandes, LFI, SSRF, et XXE.

- **Des règles plus strictes, moins de bruit.** Exemples concrets :
  - La détection de « désérialisation » (format Python *pickle*) exige maintenant un marqueur de fin
    précis, pour ne plus confondre un jeton aléatoire avec une vraie donnée sérialisée.
  - Le « contournement d'authentification » ne signale plus une page de **connexion** ou une page
    d'erreur comme si l'accès avait été forcé (vous deviez encore vous connecter → ce n'est pas une
    faille).
  - La détection d'**identifiants par défaut** ne se déclenche plus parce qu'un site *mentionne* un
    produit (ex. « nous aimons Grafana ») ou parce qu'une adresse inexistante renvoie la page d'accueil.
  - La **force brute** (optionnelle) ne valide un identifiant que si la page de « réussite » est vraiment
    différente de la page d'échec.
  - L'analyse des **JWT** ignore les jetons d'exemple connus (ceux qu'on trouve dans la doc) et indique
    **où** chaque jeton a été trouvé (vrai cookie de session vs simple code de page).

- **Explications beaucoup plus claires et actionnables.** Chaque alerte explique mieux *le risque
  concret* et *comment corriger*. Par exemple, pour le XSS la recommandation est maintenant adaptée au
  contexte exact (encoder pour du HTML, pour un attribut, ou pour du JavaScript — ce n'est pas la même
  solution). Et les alertes d'**IDOR** (accès aux données d'un autre utilisateur), qui n'avaient
  *aucune* recommandation, en ont enfin une.

**Les mots nouveaux**

- **Faux positif** : une alerte signalée alors qu'il n'y a pas vraiment de faille. En réduire le nombre
  rend l'outil plus fiable et fait gagner du temps.
- **Page de référence (baseline)** : une réponse « normale » que Hades compare aux réponses piégées pour
  juger si quelque chose d'anormal s'est produit.

**Pourquoi ça compte**

Un scanner qui crie au loup trop souvent, on finit par ne plus l'écouter. En réduisant les fausses
alertes et en expliquant mieux chaque résultat, Hades devient un outil qu'un pentester peut prendre au
sérieux et dont il peut livrer les rapports à un client sans tout re-vérifier à la main.

**La suite**

Deuxième passe possible : encore plus de tests sur ces modules, et élargir la variété des charges
(payloads) testées sans augmenter le bruit.

## 2026-11-29 (anti-CSRF manquant + contenu mixte HTTPS + moins de fausses alertes sur les méthodes HTTP)

**Ce que j'ai ajouté aujourd'hui**

- **Un nouveau module de détection : la protection CSRF manquante sur les formulaires.** Beaucoup de
  sites ont des formulaires qui *changent quelque chose* quand on les envoie (changer son mot de passe,
  faire un virement, publier un message…). Pour éviter qu'un attaquant piège la victime et envoie ce
  formulaire à sa place, le site doit y glisser un **jeton anti-CSRF** (une sorte de mot de passe à
  usage unique caché dans le formulaire). Hades regarde maintenant **tous les formulaires qu'il a
  trouvés** pendant son exploration, et prévient quand un formulaire « qui change quelque chose » n'a
  **aucun de ces jetons de protection**.
- **Il reconnaît les jetons de tous les grands frameworks.** Chaque technologie web nomme ce jeton
  différemment (Django, Rails, Laravel, ASP.NET, WordPress, Magento, Drupal…). Hades connaît tous ces
  noms, donc il ne crie pas au loup quand la protection est bien là sous un nom qu'il ne connaîtrait
  pas.
- **Il reste prudent pour éviter les fausses alertes.** Les navigateurs modernes bloquent déjà en
  partie ce type d'attaque (grâce à un réglage de cookie appelé « SameSite »). Du coup, par défaut
  Hades classe le problème en **faible** (une faiblesse, mais pas forcément exploitable tout de suite).
  Il ne le monte en **moyen** que si le cookie de session du site est réglé pour autoriser justement
  ce genre de requête venue d'un autre site (le cas vraiment dangereux).
- **Il signale les formulaires de connexion.** Si c'est un formulaire de login sans protection, Hades
  précise que c'est un cas particulier appelé *login CSRF* (l'attaquant peut connecter discrètement la
  victime sur un compte qu'il contrôle).
- **Il ne touche à rien.** Comme toujours, c'est de la **détection pure** : Hades regarde, mais
  n'envoie jamais le formulaire et ne fait aucune action à la place de l'utilisateur.
- **Un deuxième nouveau module : l'audit du « contenu mixte ».** Un site sérieux est en HTTPS (le
  petit cadenas = la connexion est chiffrée). Mais il arrive qu'une page en HTTPS aille quand même
  chercher des morceaux (un script, une image, une feuille de style, ou carrément l'envoi d'un
  formulaire) en **HTTP non sécurisé**. C'est un trou dans le cadenas : un attaquant sur le réseau peut
  modifier ces morceaux au passage. Hades lit maintenant le code des pages déjà récupérées et **repère
  ces chargements en clair**. Il les classe par gravité : un **formulaire** envoyé en clair (le pire,
  car il peut contenir un mot de passe) → élevé ; un **script/iframe** en clair → moyen ; une **image**
  en clair → faible. Les liens « relatifs » ou « //site » (qui suivent automatiquement le HTTPS de la
  page) sont considérés comme sûrs, donc pas de fausse alerte.

**Les mots nouveaux**

- **CSRF (Cross-Site Request Forgery, « falsification de requête »)** : une attaque où un site piégé
  fait exécuter une action à votre place sur un autre site où vous êtes connecté, sans votre accord.
- **Jeton anti-CSRF (jeton synchroniseur)** : un code secret caché dans un formulaire ; le serveur le
  vérifie à l'envoi, ce qu'un attaquant extérieur ne peut pas deviner.
- **SameSite** : un réglage de cookie qui dit au navigateur de ne pas envoyer le cookie quand la
  requête vient d'un autre site — c'est ce qui bloque une bonne partie des attaques CSRF aujourd'hui.
- **Contenu mixte (mixed content)** : quand une page sécurisée (HTTPS) charge quand même des éléments
  en non-sécurisé (HTTP). Ça affaiblit la sécurité de toute la page.

**Pourquoi ça compte**

Le CSRF fait partie des grands classiques de la sécurité web (catégorie « contrôle d'accès cassé » de
l'OWASP Top 10). C'était un vrai trou dans Hades : il détectait déjà presque tout le Top 10, mais pas
ça. Le contenu mixte, lui, est un défaut de configuration très courant et facile à rater à l'œil nu —
Hades le signale maintenant automatiquement. Un pentester voit d'un coup d'œil quels formulaires
sensibles sont mal protégés et quelles pages HTTPS laissent passer du trafic en clair.

- **Moins de fausses alertes sur les méthodes HTTP (DELETE / PATCH).** Un serveur web annonce parfois
  dans un en-tête la liste des « méthodes » autorisées (GET, POST, DELETE, PATCH…). Mais cette liste
  est juste *déclarative* : il arrive que DELETE soit annoncé alors qu'en vrai le serveur le refuse.
  Avant, Hades le signalait quand même comme un risque → fausse alerte. Maintenant il fait un petit
  test **inoffensif** : il tente la méthode sur une adresse **qui n'existe pas** (donc il ne peut rien
  casser ni supprimer). Si le serveur répond « méthode non autorisée », Hades comprend que c'était du
  vent et **baisse l'alerte**. Résultat : des rapports plus fiables, avec moins de bruit à trier pour
  le pentester.

**La suite**

Ajouter la détection du « CRLF / découpage de réponse HTTP » (une autre faille d'injection classique),
et continuer à élargir la couverture des failles web tout en réduisant les fausses alertes.

## 2026-11-28 (depuis quand une faille traîne, un « contrat » pour le rapport, confusion d'algo JWT, et un fichier de config)

**Ce que j'ai ajouté aujourd'hui**

- **Savoir depuis combien de temps une faille existe** : quand on relance un scan sur la même cible
  (option `--retest`), Hades mémorisait déjà ce qui est *nouveau*, *toujours là* ou *corrigé*. Il
  retient maintenant **la date où chaque faille a été vue pour la première fois**. Du coup, le rapport
  affiche les **problèmes les plus anciens encore ouverts** — par exemple « ouvert depuis 12 jours
  (depuis le 16/11) ». C'est très parlant pour un client : ça montre en un coup d'œil ce qui traîne et
  n'a toujours pas été réparé.
- **Un « contrat » officiel pour le rapport JSON (`--schema`)** : Hades produit déjà un rapport au
  format JSON (lisible par d'autres programmes). J'ai ajouté une commande `hades --schema` qui décrit
  **la structure exacte** de ce rapport (quels champs, quels types). Les outils qui lisent les rapports
  de Hades (tableaux de bord, scripts de tri) ont ainsi une référence stable. Et un test vérifie qu'un
  vrai rapport respecte bien ce contrat — donc les deux ne pourront jamais se désynchroniser en douce.
- **Détection de la « confusion d'algorithme » sur les jetons JWT** : un JWT est un petit jeton de
  connexion signé. Certains sites le signent avec une **clé publique** (méthode RS256). Si cette clé
  publique est téléchargeable publiquement, et que le site vérifie mal le jeton, un attaquant peut
  **re-signer un faux jeton** en détournant la clé publique — et se faire passer pour n'importe qui.
  Hades repère maintenant ce risque (il voit que le jeton est de ce type ET que la clé publique est
  accessible). Par défaut il se contente de **prévenir** (détection). Uniquement avec l'option
  `--exploit` (réservée aux tests autorisés), il fabrique un exemple de faux jeton **en local**, à
  recopier pour vérifier manuellement — il ne l'envoie jamais tout seul contre la cible.
- **Un fichier de configuration `hades.toml`** : si on scanne souvent la même cible, on en avait assez
  de retaper les mêmes options à chaque fois. On peut désormais poser un petit fichier `hades.toml`
  dans son dossier avec ses réglages par défaut (profil, périmètre, nombre de threads…). Une option
  tapée dans la commande reste prioritaire sur le fichier. C'est le même confort que des outils connus
  comme `nuclei`.

**Les mots nouveaux**

- **JWT (JSON Web Token)** : un jeton signé que les sites utilisent pour garder un utilisateur
  connecté. Signé, mais pas chiffré — donc lisible par celui qui le détient.
- **Clé publique / clé privée** : une paire de clés. La privée sert à signer (secrète), la publique à
  vérifier la signature (partageable). La « confusion d'algorithme » abuse d'un site qui mélange les
  deux usages.
- **JWKS** : le fichier standard où un site publie ses clés publiques pour vérifier les JWT.
- **Schéma JSON** : une description formelle de la forme attendue d'un fichier JSON (quels champs,
  quels types) — un « contrat » que les programmes peuvent contrôler automatiquement.
- **TOML** : un format de fichier de configuration simple et lisible (comme `hades.toml`).

**Pourquoi ça compte**

- La date de première apparition transforme le rapport de retest en vrai **suivi de remédiation** : on
  voit ce qui dure. Le schéma JSON rend Hades **intégrable** proprement dans la chaîne d'outils d'une
  équipe. La détection JWT ajoute une faille d'authentification sérieuse et crédible, en restant un
  outil de détection. Et le fichier de config rend l'usage quotidien plus rapide et moins pénible.

**La suite**

- Les prochaines idées du backlog : la **reprise d'un scan interrompu** (`--resume`) — soigneusement
  mise de côté car elle touche au cœur du moteur et ne doit pas être livrée à moitié — ou la
  **confirmation hors-bande (OOB)** des failles SSRF/XXE derrière `--exploit`.

## 2026-11-27 (bloquer un pipeline, export tableur, et la famille `.well-known`)

**Ce que j'ai ajouté aujourd'hui**

- **Option `--fail-on <gravité>` (le « feu rouge » pour l'intégration continue)** : on peut maintenant
  dire à Hades « si tu trouves quelque chose d'au moins aussi grave que *high*, échoue ». Concrètement,
  Hades renvoie un **code d'erreur** (3) au lieu de 0. C'est ce qui permet de **bloquer automatiquement
  une mise en production** : si le scan trouve une faille sérieuse, la chaîne d'automatisation s'arrête
  toute seule. C'est exactement ce que font des outils reconnus comme `nuclei`. Hades respecte aussi la
  liste des fausses alertes (`.hadesignore`), et si on écrit une gravité qui n'existe pas, il ne bloque
  rien (pour ne jamais casser un pipeline à cause d'une faute de frappe).
- **Export CSV (fichier tableur)** : à chaque scan, Hades écrit aussi un fichier `.csv` — une ligne par
  faille, avec les colonnes utiles pour trier (gravité, module, titre, CWE, OWASP, « vérifié ? », URL…).
  On l'ouvre direct dans Excel ou Google Sheets, ou on l'importe dans un outil de suivi de tickets, pour
  faire le tri des findings à plusieurs.
- **Nouveau module `wellknown` (la famille des fichiers `.well-known`)** : en plus de `security.txt`,
  Hades inspecte maintenant trois autres fichiers standard qu'un site peut publier :
  - **change-password** : un raccourci standard vers la page « changer mon mot de passe » (bon signe de
    maturité s'il existe) ;
  - **mta-sts.txt** : la règle de sécurité des e-mails entrants. Si elle est en mode « enforce », les
    e-mails sont forcés en chiffré (bien). Si elle est en mode « testing » ou absente de règle, Hades
    prévient que le chiffrement n'est **pas réellement imposé** ;
  - **openid-configuration** : la « carte » du système de connexion (OpenID Connect). Hades la liste
    comme information de reconnaissance, et surtout il **alerte en MEDIUM** si ce système accepte des
    jetons **non signés** (l'algorithme `none`) — c'est une vraie faiblesse qui permettrait à un
    attaquant de se faire passer pour un autre utilisateur.
  Ce module ne dit rien quand ces fichiers n'existent pas, pour ne pas polluer le rapport.

**Les mots nouveaux**

- **Pipeline / intégration continue (CI)** : la chaîne automatique qui teste et déploie le code à chaque
  modification. Un « code d'erreur » non nul l'arrête.
- **Code de sortie (exit code)** : le nombre qu'un programme renvoie en terminant — 0 = tout va bien,
  autre chose = problème. C'est le signal que la CI lit pour décider de continuer ou non.
- **CSV** : un format de tableau tout simple (valeurs séparées par des virgules) que tous les tableurs
  savent ouvrir.
- **MTA-STS (RFC 8461)** : une règle publiée par un domaine pour forcer le chiffrement (TLS) des e-mails
  qu'on lui envoie, afin d'empêcher qu'ils soient lus ou détournés en route.
- **OpenID Connect / `alg:none`** : un standard de connexion par jeton. « alg:none » veut dire « jeton
  sans signature » : si le serveur l'accepte, n'importe qui peut fabriquer un faux jeton.

**Pourquoi ça compte**

Hades devient utilisable **dans une chaîne automatique** (il peut bloquer un déploiement risqué) et ses
résultats sortent maintenant dans les formats où les équipes travaillent vraiment (tableur, ticket). Le
nouveau module élargit la reconnaissance vers l'e-mail et l'authentification, avec une vraie alerte de
sécurité sur les jetons non signés. Trois ajouts indépendants, testés, sans jamais casser `main`.

**La suite**

Les prochaines grandes cases sont les capacités « actives » derrière `--exploit` (confirmation hors-bande
des SSRF/XXE, confirmation d'IDOR) ; j'ai sciemment laissé de côté la reprise de scan (`--resume`) car
elle touche au cœur du moteur et le projet préfère ne pas risquer un état incomplet sur `main`.

## 2026-11-26 (un nouveau module + trois outils de confort)

**Ce que j'ai ajouté aujourd'hui**

- **Contrôle du fichier `security.txt`** (nouveau module `security_txt`) : beaucoup de sites publient
  un petit fichier standard (`/.well-known/security.txt`) qui dit « voici comment nous signaler une
  faille ». Hades vérifie maintenant s'il existe, s'il est bien à la bonne adresse, s'il contient une
  adresse de contact, et surtout s'il n'est pas **périmé**. Un site sérieux a ce fichier à jour ; son
  absence ou son expiration est une remarque classique dans un rapport. C'est de la **détection
  seulement** : Hades lit un fichier public, il ne touche à rien.
- **Rapport au format Markdown** : à chaque scan, Hades écrit désormais aussi un fichier `.md` en plus
  du HTML et du JSON. Le Markdown se colle directement dans un ticket, une « issue » GitHub ou un
  e-mail client — avec le score, un tableau du nombre de failles par gravité, et une fiche par faille
  (preuve, commande `curl` pour reproduire, correction). Plus besoin de recopier à la main.
- **Liste d'exceptions `.hadesignore`** (option `--ignore-file`) : quand on a vérifié qu'une alerte est
  une **fausse alerte**, on l'écrit une fois dans un fichier `.hadesignore` (par module, par identifiant,
  par empreinte, ou par titre). Aux scans suivants, Hades l'enlève **avant** de calculer la note et
  d'écrire les rapports — donc les fausses alertes ne polluent plus le résultat ni le score. C'est
  l'équivalent d'un `.gitignore`, mais pour les findings.
- **Option `--diff-only`** : utilisée avec `--retest` (le re-scan qui compare à la fois précédente),
  elle n'affiche que les failles **nouvelles** depuis le dernier scan. Pratique pour un re-test : on voit
  tout de suite ce qui a changé, sans relire toute la liste. La note, elle, continue de refléter l'état
  complet du site.

**Les mots nouveaux**

- **security.txt (RFC 9116)** : un fichier texte standard où une entreprise explique comment lui
  signaler une faille de sécurité (adresse de contact, politique, clé de chiffrement).
- **Markdown** : un format texte simple (celui des README GitHub) qui s'affiche joliment avec des
  titres, des tableaux et des blocs de code une fois collé.
- **Fausse alerte (faux positif)** : une faille signalée par l'outil mais qui n'en est pas une après
  vérification humaine.
- **Empreinte (fingerprint)** : un petit code unique qui identifie une faille d'un scan à l'autre, même
  si le reste du rapport change.
- **Re-test / diff** : refaire le même scan plus tard et comparer pour voir ce qui a été corrigé, ce qui
  reste, et ce qui est nouveau.

**Pourquoi ça compte**

Un vrai pentester ne livre pas juste une liste brute : il doit la **partager** (Markdown), **écarter le
bruit** (`.hadesignore`) et **suivre les corrections dans le temps** (`--diff-only`). Ces trois ajouts
rendent le résultat de Hades plus pro et plus utilisable au quotidien, pendant que le module
`security.txt` élargit encore la couverture avec un contrôle que des outils reconnus (Mozilla Observatory,
nuclei) font aussi.

**La suite**

Ajouter une option `--fail-on <gravité>` : faire échouer volontairement un scan (code de sortie ≠ 0)
quand une faille grave est présente, pour bloquer automatiquement une chaîne d'intégration continue (CI).

## 2026-11-25 (soir — deux nouveaux modules de détection)

**Ce que j'ai ajouté aujourd'hui**

- **Injection d'en-tête Host** (`host_header`) : beaucoup de sites fabriquent leurs liens (lien de
  réinitialisation de mot de passe, redirections, balise canonique) à partir de l'en-tête « Host » de
  la requête. Si on peut y mettre n'importe quel domaine et qu'il revient dans la réponse, c'est un
  problème. Hades envoie un faux domaine unique (un « témoin ») dans l'en-tête Host, puis dans les
  en-têtes `X-Forwarded-Host` et consorts, et regarde s'il réapparaît : dans une redirection
  (`Location`) → risque moyen (empoisonnement du lien de reset / redirection ouverte), dans le corps
  de la page → risque faible (candidat à l'empoisonnement de cache). **Détection seulement** : Hades
  signale le reflet, il n'essaie pas vraiment d'empoisonner un cache (ça resterait derrière `--exploit`).
  Le témoin étant unique et bidon, aucune fausse alerte possible.
- **Indicateurs de désérialisation** (`deser_detect`) : quand une appli « désérialise » (reconstruit
  un objet depuis) des données venues du client sans précaution, un attaquant peut parfois exécuter du
  code (RCE). Le signe révélateur : un paramètre, un cookie ou un champ caché qui contient un objet
  sérialisé reconnaissable. Hades inspecte ces entrées et reconnaît les formats Java, PHP, pickle
  Python, Marshal Ruby et ViewState .NET. **Heuristique seulement** : il reconnaît le format, il ne
  fabrique aucun exploit et ne désérialise rien. La preuve n'affiche que le format et un court début de
  valeur — jamais la valeur complète (elle pourrait contenir des données sensibles).

**Les mots nouveaux**

- **En-tête Host** : la ligne de la requête qui dit « quel site je veux » ; si le serveur lui fait
  trop confiance pour construire des liens, on peut le tromper.
- **Empoisonnement de cache (cache poisoning)** : forcer le cache d'un site à garder une page piégée,
  qui est ensuite servie à tous les visiteurs suivants.
- **Sérialisation / désérialisation** : transformer un objet en texte pour le transmettre, puis le
  reconstruire. Reconstruire du texte venu d'un inconnu est dangereux.
- **Gadget chain** : l'enchaînement d'objets qu'un attaquant assemble pour qu'une désérialisation
  exécute son code. Hades ne fabrique jamais ça — il repère seulement le blob sérialisé.

**Pourquoi ça compte**

On garde l'équilibre voulu dans la ROADMAP : deux modules de la Track 1 (détection d'abord, sans
option). Ils élargissent la couverture vers deux classes de failles web classiques et à fort impact,
tout en restant strictement du côté « détection » — pas d'exploitation. Les deux arrivent avec leurs
tests, sont câblés dans le profil `full` et la taxonomie (CWE/OWASP/MITRE). La suite de tests passe à
507 au vert.

**La suite**

Il reste des idées en Track 1 (par ex. l'en-tête `security.txt`) et des améliorations de précision en
Track 3. Les capacités actives (Track 2) restent derrière `--exploit`, sur cibles autorisées
uniquement.

---

## 2026-11-25 (après-midi 2 — élargir la couverture de 3 modules d'exposition)

**Ce que j'ai amélioré aujourd'hui**

- **Identifiants par défaut** : Hades reconnaît maintenant une vingtaine d'interfaces d'administration
  de plus (Zabbix, Grafana, SonarQube, MinIO, Keycloak, Jupyter, Airflow, Webmin, pfSense, Splunk…) et
  rappelle leurs identifiants par défaut documentés. Il ne tente jamais de se connecter (ce serait
  intrusif) : il prévient juste « cette interface existe, vérifie que le mot de passe par défaut a été
  changé ».
- **Fichiers sensibles** : ajout de cibles à fort impact, chacune confirmée par le contenu réel du
  fichier (pour éviter les fausses alertes) — l'état Terraform (`terraform.tfstate`, qui peut contenir
  des secrets en clair), la config Kubernetes (`.kube/config`), les identifiants de déploiement SFTP
  des éditeurs (VS Code, Sublime, Atom), la config Spring (`application.properties`), celle de
  phpMyAdmin, et le journal Git (`.git/logs/HEAD`).
- **Fichiers de sauvegarde** : Hades cherche maintenant plus de types d'archives (`.war` Java, `.xz`,
  bases `.sqlite3`/`.db`) et détecte le code source servi « en texte » (suffixes `.txt`/`.inc`). Un
  fichier n'est signalé que si son contenu prouve que c'est une vraie archive/sauvegarde.

**Les mots nouveaux**

- **Identifiants par défaut** : le login/mot de passe livré d'usine avec un logiciel (ex. admin/admin) ;
  s'il n'est pas changé, n'importe qui entre.
- **Terraform / état** : Terraform décrit l'infrastructure ; son fichier « d'état » peut contenir des
  mots de passe et clés en clair — à ne jamais exposer sur le web.
- **Magic bytes** : les premiers octets d'un fichier qui identifient son type (ex. « PK » pour un ZIP) —
  Hades les vérifie pour confirmer qu'une sauvegarde est réelle.

**Pourquoi ça compte**

Ces trois modules cherchent des secrets exposés par erreur — la cause de nombreuses fuites réelles.
Élargir leur catalogue (sans ajouter de fausses alertes, car tout est confirmé par le contenu) rend
Hades nettement plus utile sur des cibles modernes (cloud, conteneurs, CI/CD).

**La suite**

Continuer à durcir d'autres modules (admin_panel, cloud_buckets, http_methods…) au même standard :
plus de couverture réelle, zéro faux positif, tests à l'appui.

## 2026-11-25 (midi — amélioration de 7 modules existants)

**Ce que j'ai amélioré aujourd'hui** (sur des modules qui existaient déjà, pas seulement les miens)

- **En-têtes de sécurité** : Hades repère maintenant une protection « CSP » envoyée seulement en mode
  « rapport » — elle a l'air présente mais ne bloque RIEN (piège classique). Il signale aussi des
  réglages CSP trop larges (scripts autorisés depuis n'importe quel site, styles en ligne, formulaires
  sans restriction).
- **Cookies** : détection des préfixes `__Host-` / `__Secure-` mal configurés. Ces préfixes sont une
  promesse de sécurité ; si les règles ne sont pas respectées, le navigateur **jette le cookie en
  silence** — on croit être protégé alors qu'on ne l'est pas. Hades le dit maintenant.
- **Clickjacking** : correction d'un faux « tout va bien ». Avant, si un site autorisait l'affichage
  dans un cadre « depuis n'importe quel site HTTPS », Hades le considérait à tort comme protégé.
  Corrigé : seule une vraie liste de sites de confiance compte comme une protection.
- **CORS** (partage entre domaines) : ajout des contournements classiques de liste blanche
  (`monsite.com.attaquant.com`, `pasmonsite.com`) — ça attrape les serveurs qui vérifient mal l'origine.
- **Certificats TLS** : Hades signale maintenant les certificats signés avec de vieux algorithmes
  cassés (MD5, SHA-1) et les clés trop petites (RSA/DSA de moins de 2048 bits).
- **JWT (jetons de connexion)** : liste de « mots de passe faibles » élargie (plus de secrets par défaut
  de frameworks testés), et nouvelle alerte quand un jeton contient des données sensibles (mot de passe,
  clé d'API…) — car un JWT n'est PAS chiffré, juste signé : tout le monde peut le lire.
- **Détection de pare-feu (WAF/CDN)** : une vingtaine de nouvelles signatures (AWS WAF, Azure, Google,
  Fastly, Citrix, Fortinet, Imperva par cookie, etc.).
- **Chaîne de redirections** : Hades alerte maintenant si une redirection transporte un jeton ou un
  secret dans l'URL (code OAuth, identifiant de session…) — surtout grave quand c'est envoyé vers un
  autre domaine, car l'URL fuit dans l'historique, les journaux et l'en-tête « Referer ».
- **DNS / e-mail** : correction d'un bug qui déformait certains noms de domaine (ceux commençant par
  « w »), et nouvelles alertes sur les réglages anti-usurpation faibles : SPF « +all » (laisse
  n'importe qui envoyer des mails au nom du domaine) et DMARC « p=none » (surveille mais ne bloque
  rien).

**Les mots nouveaux**

- **CSP (Content-Security-Policy)** : une règle qui dit au navigateur quelles ressources il a le droit
  de charger — une défense clé contre le XSS.
- **Préfixe de cookie `__Host-`** : un préfixe spécial qui force le navigateur à n'accepter le cookie
  que s'il est bien sécurisé ; sinon il le refuse.
- **CORS** : le mécanisme qui autorise (ou non) un site A à lire les données d'un site B depuis le
  navigateur. Mal configuré, il laisse fuiter des données entre domaines.
- **WAF** : un pare-feu applicatif web, qui filtre les requêtes malveillantes devant un site.

**Pourquoi ça compte**

Un scanner crédible ne se juge pas qu'au nombre de types de failles, mais à la **justesse** de chaque
module. Ces 7 améliorations corrigent des angles morts (protections qui n'en sont pas) et élargissent
la détection sur des réglages très courants — le tout avec ~30 nouveaux tests pour éviter les
régressions.

**La suite**

Deux idées ajoutées au backlog : la détection de « confusion d'algorithme » JWT (RS256→HS256) et un
contrôle `security.txt` / `.well-known`. Sinon, continuer à durcir les modules restants.

## 2026-11-25 (soir — nouveau tour de renforcement)

**Ce que j'ai ajouté aujourd'hui**

- **SSTI plus fiable (injection de template).** Ce module vérifie si le serveur *calcule* une
  multiplication qu'on lui glisse (par ex. `9787 × 7919 = 77523853`) : si le résultat apparaît, c'est
  qu'il exécute notre code. J'ai ajouté un garde-fou : avant de crier « faille », Hades vérifie que ce
  nombre n'était pas *déjà* présent sur la page (ça pourrait être un vrai numéro de commande). Résultat :
  moins de fausses alertes. J'ai aussi ajouté deux nouvelles syntaxes de template reconnues (Smarty et
  Mako), donc Hades détecte plus de moteurs.
- **Redirections ouvertes mieux détectées.** Une « redirection ouverte », c'est quand un site peut être
  forcé à renvoyer le visiteur vers n'importe quel autre site (utile pour le phishing). Avant, Hades ne
  testait qu'une seule forme d'attaque ; maintenant il en essaie plusieurs (`//site`, `https:/site`,
  antislash, `utilisateur@site`…), car beaucoup de sites bloquent la forme évidente mais oublient les
  variantes. Il détecte donc des cas qu'il ratait avant.
- **Filet de sécurité sur les rapports.** J'ai écrit une série de tests qui « verrouillent » le format
  du rapport JSON (le fichier de résultats lisible par d'autres outils) : score, note, nombre de failles
  par gravité, données de couverture, et le statut « vérifié » de chaque faille. Si un jour une
  modification casse ce format par accident, un test échouera tout de suite.
- **Tests.** 6 nouveaux tests. La suite passe de 460 à **466 tests**, tous au vert.

**Les mots nouveaux**

- **SSTI (Server-Side Template Injection)** : une faille où une donnée de l'utilisateur est traitée
  comme du code de « gabarit » côté serveur, ce qui mène souvent à l'exécution de commandes.
- **Redirection ouverte** : un paramètre d'URL qui permet d'envoyer le visiteur vers un site externe
  arbitraire — classique pour le hameçonnage (le lien commence sur un site de confiance).
- **Garde-fou / baseline** : une mesure de référence « avant attaque » à laquelle on compare, pour être
  sûr que c'est bien notre test qui a provoqué le changement — et pas un hasard.

**Pourquoi ça compte**

Toujours la même logique : un bon scanner détecte plus de vraies failles **et** signale moins de
fausses. Ce tour améliore les deux côtés (SSTI et redirections) et ajoute un filet de sécurité pour que
le format des rapports reste stable dans le temps.

**La suite**

Finir le durcissement anti-faux-positifs sur les derniers modules, puis repartir sur le Track 1
(nouveaux modules : injection d'en-tête Host / cache-poisoning, indices de désérialisation).

## 2026-11-25 (après-midi — renforcement des modules existants)

**Ce que j'ai ajouté aujourd'hui**

- **Moins de fausses alertes (très important).** J'ai créé un détecteur central de « pages de blocage »
  — ces pages d'erreur qu'un pare-feu applicatif (WAF) renvoie quand il bloque une requête. Problème :
  certains tests de Hades concluent « faille ! » juste parce que deux requêtes donnent des réponses
  *différentes*. Or si le WAF bloque l'une et laisse passer l'autre, la différence est factice.
  Maintenant, l'injection SQL « à l'aveugle » et l'injection NoSQL ignorent ces cas → beaucoup moins
  de fausses alertes, donc des rapports plus crédibles.
- **Détection XSS plus fine.** J'ai appris à Hades un nouveau cas : quand une donnée est reflétée dans
  un « gabarit de texte » JavaScript (entre accents graves `` ` ``). Avant, Hades risquait de crier à
  tort à la faille dans ce cas ; maintenant il vérifie le vrai motif dangereux (`${...}`). J'ai aussi
  ajouté des variantes d'attaque par contexte (balise SVG, injection d'un gestionnaire d'événement)
  pour contourner les filtres naïfs — sans jamais baisser le niveau de preuve exigé.
- **Détection LFI élargie.** Le module qui repère la lecture de fichiers interdits sait maintenant
  essayer plus de variantes : traversées de dossier doublement encodées, chemins Windows absolus et à
  antislash encodé (`win.ini`), et plus de « wrappers PHP » pour récupérer le code source (dont
  `config.php` et `wp-config.php`). La confirmation reste basée sur le *contenu réel du fichier*, donc
  on élargit la couverture sans ajouter de fausses alertes.
- **Tests.** 10 nouveaux tests automatiques, dont des tests « anti-régression » qui garantissent que
  les fausses alertes de WAF ne reviendront pas.

**Les mots nouveaux**

- **WAF (Web Application Firewall)** : un pare-feu qui filtre les requêtes vers un site et bloque
  celles qui ressemblent à une attaque, souvent en renvoyant une page « accès refusé ».
- **Faux positif** : quand un outil signale une faille qui n'existe pas en réalité. On cherche à en
  avoir le moins possible.
- **Gabarit de texte JS (template literal)** : une chaîne de caractères en JavaScript écrite entre
  accents graves `` `…` ``, dans laquelle `${expression}` exécute du code — d'où le risque XSS.

**Pourquoi ça compte**

Un scanner qui crie « faille ! » à tort fait perdre du temps et perd la confiance de celui qui l'utilise.
En réduisant les fausses alertes et en élargissant les vraies détections (XSS et LFI), Hades devient à
la fois plus fiable et plus complet — exactement ce qu'on attend d'un outil sérieux.

**La suite**

Continuer le Track 3 : augmenter encore la couverture de tests sur les modules de rapport
(`scanner/output/*`), puis reprendre le Track 1 (en-tête Host / cache-poisoning, désérialisation).

## 2026-11-25

**Ce que j'ai ajouté aujourd'hui**

- **Détection des failles XXE** (XML External Entity). Quand un site accepte du XML (formulaires,
  API, services SOAP…), Hades lui envoie désormais un XML piégé pour voir si le serveur se laisse
  manipuler. S'il arrive à lire un fichier interne du serveur (comme la liste des comptes `/etc/passwd`),
  c'est une preuve solide marquée en gravité « HAUTE ». Il y a aussi un test « canari » totalement
  inoffensif qui vérifie juste si le serveur traite les entités XML (le signe avant-coureur d'une XXE).
- **Détection des injections NoSQL** (bases de données type MongoDB). Certaines applis modernes
  n'utilisent pas du SQL classique mais des bases « NoSQL ». Hades sait maintenant repérer quand on
  peut glisser des « opérateurs » dans une requête (par exemple « différent de » au lieu de « égal à »)
  pour contourner une page de connexion ou lire des données qu'on ne devrait pas voir. Il confirme la
  faille en comparant deux réponses du serveur, donc il ne crie pas « faille ! » à tort.
- **Reconnaissance des API GraphQL**. GraphQL est une façon moderne de construire des API. Hades
  cherche maintenant les points d'entrée GraphQL (`/graphql`, etc.) et vérifie trois mauvais réglages
  fréquents : si le plan complet de l'API est téléchargeable par n'importe qui (« introspection »), si
  les messages d'erreur soufflent des noms de champs (« Did you mean… »), et il rappelle de limiter la
  profondeur des requêtes.
- Pour chacun de ces trois modules : branchement dans le profil de scan `full`, étiquettes
  professionnelles (CWE / OWASP) pour que les rapports soient crédibles, lien vers les « playbooks »
  d'exploitation correspondants, et des tests automatiques (17 au total) pour que ça reste fiable.

**Les mots nouveaux**

- **XXE (XML External Entity)** : une faille où un serveur qui lit du XML peut être forcé à ouvrir des
  fichiers internes ou à contacter d'autres machines à la place de l'attaquant.
- **Injection NoSQL** : comme l'injection SQL, mais pour les bases de données modernes (MongoDB…) ;
  on injecte des « opérateurs » plutôt que du texte pour tromper la requête.
- **GraphQL / introspection** : GraphQL est un langage de requêtes pour API ; l'« introspection » est
  une fonction pratique pour les développeurs qui, laissée active en production, livre tout le plan de
  l'API à un attaquant.

**Pourquoi ça compte**

Ces trois ajouts élargissent nettement la couverture de Hades vers des technologies très présentes
dans les applis web d'aujourd'hui (API JSON/XML, bases NoSQL, GraphQL). Un pentester qui lance Hades
sur une cible autorisée verra maintenant des catégories de failles que l'outil ignorait hier — le tout
en mode détection, sans rien casser côté serveur.

**La suite**

Continuer la feuille de route Track 1 (nouveaux modules de détection) avec l'injection d'en-tête Host
/ indices de cache-poisoning, puis les indices de désérialisation non sécurisée — en gardant l'équilibre
avec le Track 3 (améliorer la précision des modules existants).

## 2026-11-24

**Ce que j'ai ajouté aujourd'hui**

- Un statut « vérifié » (`✓ verified`) sur les failles. Jusqu'ici, Hades disait seulement à quel
  point il était *confiant* qu'une faille existe. Maintenant, quand il a une *preuve concrète* (il a
  envoyé une attaque et le serveur a réagi exactement comme prévu), il la marque clairement comme
  prouvée, avec une petite phrase qui explique comment.
- Ce marqueur apparaît partout : une coche verte dans le terminal, un badge dans le rapport HTML, et
  deux champs (`verified` et `verification`) dans le rapport JSON pour les outils automatiques.
- J'ai branché ce statut sur tous les modules d'attaque « active » : injection SQL, XSS, injection de
  commandes, SSTI (templates), lecture de fichiers (LFI), redirection ouverte, et SSRF. Chacun écrit
  sa propre preuve (par ex. « le serveur a attendu le temps exact de la commande sleep injectée »).
- J'ai écrit 10 nouveaux tests automatiques pour garantir que ce comportement reste correct dans le
  temps, et j'ai mis à jour le README et la feuille de route.
- Un « registre de couverture » (coverage ledger). À la fin d'un scan, Hades dit maintenant
  clairement ce qu'il a *réellement testé* : quels modules ont tourné, lesquels ont été sautés (par
  exemple en mode sûr), lesquels ont planté ou dépassé le temps imparti, et lesquels n'ont pas été
  lancés du tout. Il indique aussi la « surface » trouvée en explorant le site (nombre de pages,
  d'URL avec paramètres, de formulaires) et si un module d'attaque a bien testé cette surface.
- Ce registre s'affiche dans le terminal (section « Coverage ») et dans le rapport HTML, et il est
  aussi dans le rapport JSON pour les outils automatiques. 11 tests de plus pour le fiabiliser.
- Un « gouverneur de bruit ». Hades gère maintenant mieux son rythme d'envoi de requêtes : il ajoute
  un petit décalage aléatoire entre chaque requête (pour ne pas ressembler à une machine trop
  régulière) et, surtout, il ralentit tout seul quand le serveur dit « trop de requêtes » (erreurs
  429/503) — en respectant le délai d'attente que le serveur demande. Dès que ça repart bien, il
  réaccélère progressivement.
- Deux nouvelles options en ligne de commande : `--quiet` (lent et discret) et `--aggressive` (rapide
  et bruyant), pour choisir selon la cible autorisée. 7 tests de plus.
- Un export « SARIF ». En plus des rapports HTML et JSON, Hades écrit maintenant un fichier dans un
  format standard (SARIF) que GitHub et les outils d'intégration continue savent lire directement.
  Concrètement : les failles trouvées peuvent s'afficher automatiquement dans l'onglet « Security »
  d'un projet GitHub, avec leur niveau de gravité et leurs étiquettes (CWE/OWASP). 6 tests de plus.
- Une « CI » (vérification automatique). J'ai ajouté une configuration GitHub Actions qui relance
  tout seul, à chaque modification envoyée sur GitHub, le contrôle des imports et les tests —
  sur trois versions de Python (3.10, 3.11, 3.12). Si quelque chose casse, GitHub le signale tout de
  suite, ce qui protège la règle « ne jamais casser la branche principale ».
- Bonus : dès sa première exécution, la CI a trouvé un vrai bug caché — un bout de code qui marchait
  sur Python 3.12 mais plantait sur 3.10/3.11, alors que le projet promet de fonctionner à partir de
  3.10. Je l'ai corrigé et ajouté un test pour qu'il ne revienne jamais. La CI justifie déjà son
  existence.

**Les mots nouveaux**

- **Faille vérifiée** : une faille dont Hades a la preuve directe, par opposition à une faille
  seulement « soupçonnée » à partir d'indices. Un pentester peut donc traiter en priorité ce qui est
  certain.
- **XSS** : une faille qui permet d'injecter du code (JavaScript) dans une page, exécuté chez la victime.
- **SSTI** (Server-Side Template Injection) : le serveur « calcule » du texte fourni par l'utilisateur
  comme s'il s'agissait de code de template — ça mène souvent à l'exécution de commandes.
- **SSRF** (Server-Side Request Forgery) : on force le serveur à aller chercher une URL à notre place,
  ce qui permet d'atteindre des services internes normalement inaccessibles.

**Les mots nouveaux (suite)**

- **Couverture (coverage)** : la liste honnête de ce qu'un scan a examiné. Un rapport « tout va
  bien » n'a pas la même valeur si l'outil a tout testé ou s'il n'a touché qu'une petite partie du
  site. La couverture rend cette différence visible.
- **Surface d'attaque** : l'ensemble des endroits où une attaque est possible (pages, paramètres
  d'URL, formulaires). Plus la surface explorée est grande, plus le scan est complet.
- **429 / 503** : des codes d'erreur que renvoie un serveur quand il est débordé (« ralentis ! »).
  Un bon outil les écoute et lève le pied, au lieu de continuer à cogner.
- **Jitter (gigue)** : un petit délai aléatoire ajouté entre les requêtes pour que le trafic
  paraisse moins « robotique » et déclenche moins les systèmes de défense.
- **SARIF** : un format de fichier standard pour partager des résultats d'analyse de sécurité.
  Beaucoup d'outils (dont GitHub) le comprennent, donc produire du SARIF rend Hades compatible avec
  eux sans effort supplémentaire.
- **CI (intégration continue)** : un système qui vérifie automatiquement le code à chaque
  modification. Lui donner du SARIF permet de bloquer ou signaler les failles au bon moment.

**Pourquoi ça compte**

Dans un rapport, séparer ce qui est *prouvé* de ce qui est *probable* fait gagner un temps énorme :
le pentester sait tout de suite quelles failles sont du solide à montrer au client, sans devoir
re-tester à la main. Et la couverture évite le piège du faux sentiment de sécurité : un rapport
propre après un scan partiel n'est pas une preuve que le site est sûr. Ces deux ajouts sont des
marqueurs de sérieux qu'on retrouve dans les outils professionnels.

**La suite**

La **reprise de scan** (`--resume`) : permettre à un scan interrompu de repartir là où il s'était
arrêté au lieu de tout recommencer. C'est un chantier plus délicat (il touche au cœur du moteur qui
lance les tests en parallèle), donc il mérite une session dédiée.
