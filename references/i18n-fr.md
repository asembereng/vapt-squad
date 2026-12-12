# French reports: terminology and style

Use this when `--lang` includes `fr`. Write natural professional French as used in audit and cybersecurity reports in francophone Africa and France (ANSSI vocabulary). Keep identifiers unchanged: CVE, CWE, CVSS, OWASP, ASVS, MASVS, ISO 27001, PCI DSS, finding IDs (F-###), file names and code.

## Terms

| English | French |
|---|---|
| Vulnerability assessment and penetration test (VAPT) | Évaluation des vulnérabilités et test d'intrusion |
| Penetration test | Test d'intrusion (pentest accepted in technical sections) |
| Finding | Constat (not "trouvaille") |
| Recommendation | Recommandation |
| Short-term workaround | Mesure palliative à court terme |
| Fix | Correction |
| Retest | Contre-test / test de vérification |
| Remediation roadmap | Feuille de route de remédiation |
| Executive summary | Synthèse managériale |
| Release opinion: Ready / Conditional / Not ready | Avis de mise en production : Favorable / Favorable sous conditions / Défavorable |
| Critical / High / Medium / Low / Info | Critique / Élevée / Moyenne / Faible / Information |
| Critical – Silent | Critique – Silencieuse (non détectée) |
| Mission impact | Impact sur la mission |
| Scope / out of scope | Périmètre / hors périmètre |
| Rules of engagement | Règles d'engagement |
| Written authorisation | Autorisation écrite |
| Evidence | Preuves / éléments probants |
| Chain of custody | Chaîne de traçabilité des preuves |
| Coverage gap | Lacune de couverture / point non testé |
| Tested and passed | Contrôle vérifié conforme |
| Access control | Contrôle d'accès |
| Broken access control | Contrôle d'accès défaillant |
| Privilege escalation | Élévation de privilèges |
| Segregation of duties | Séparation des tâches |
| Four-eyes / two-person rule | Principe des quatre yeux |
| Audit trail | Piste d'audit / journal d'audit |
| Tamper-evident | Inviolable / permettant de détecter toute altération |
| Threat model | Modèle de menaces |
| Attack chain | Chaîne d'attaque |
| Insider | Initié malveillant / menace interne |
| Supply chain | Chaîne d'approvisionnement logicielle |
| Hardening | Durcissement |
| Secret (credential) | Secret / identifiant d'authentification |
| Data residency | Localisation des données |
| Personal data | Données à caractère personnel |
| Data controller / processor | Responsable du traitement / sous-traitant |
| Owner (of a fix) | Responsable |
| Effort S/M/L | Effort Faible/Moyen/Important |
| Vulnerability vs evidence of exploitation | Vulnérabilité (exploitation possible) / Preuve d'exploitation (exploitation avérée) |
| Confidence: confirmed / probable / suspected | Niveau de confiance : confirmé / probable / présumé |

## Style
- Formal register; impersonal constructions in technical sections ("Il a été constaté que…"), direct ones in recommendations ("Mettre en œuvre…", "Désactiver…").
- Dates as `12 décembre 2026`; numbers with a space as thousands separator (`1 773`) and a comma for decimals (`7,1`), except inside CVSS scores and code where the original form is kept.
- Accents and typographic spaces before `: ; ? !` (use a normal space if a non-breaking one is not available).
- Do not translate role codes (A00–A13) or status values in the register; translate them in narrative text only.
