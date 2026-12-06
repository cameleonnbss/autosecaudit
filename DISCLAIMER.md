# Legal Disclaimer and Terms of Use

AutoSecAudit is a security assessment tool. Read this page before using it.

## 1. Authorized use only

You may use AutoSecAudit **only** on systems that you own, or on systems for
which you hold **explicit, written authorization** from the owner to perform
security testing. This includes the networks, hosts, subdomains and services
you point the tool at, and every URL, IP address or credential you supply.

Proof of ownership (`--require-proof`, see the README) exists to make that
requirement enforceable. It is not a substitute for written authorization
when the law or a contract requires one.

## 2. No warranty

The software is provided "AS IS", without warranty of any kind, express or
implied, including but not limited to the warranties of merchantability,
fitness for a particular purpose and non-infringement. See [LICENSE](LICENSE).

## 3. Limitation of liability

To the maximum extent permitted by applicable law, the author (cameleonnbss,
aka camzzz) and any contributor are **not liable** for any claim, damage,
loss, service interruption, data loss, legal action or other liability
arising from the use or misuse of this software.

**All responsibility for how this tool is used rests with the person who runs
it.** If you point it at infrastructure you do not control, that is your act
and your liability alone.

## 4. What the tool does and does not do

- It performs **non-destructive** checks and safe proof-of-concept probes
  (markers only, no data modification).
- It does **not** provide destructive exploitation, persistence, lateral
  movement, data exfiltration or denial-of-service capabilities.
- Results can contain false positives or false negatives. Always verify
  findings manually before acting on them.

## 5. Criminal law

Unauthorized access to, or interference with, a computer system is a criminal
offence in most jurisdictions, for example:

- France: Code pénal, articles 323-1 to 323-8 (accès et maintien frauduleux
  dans un système de traitement automatisé de données, entrave, modification
  de données).
- European Union: Directive 2013/40/EU on attacks against information systems.
- United States: Computer Fraud and Abuse Act (18 U.S.C. § 1030).
- United Kingdom: Computer Misuse Act 1990.

"Educational purposes" or "I was only testing" is **not** a legal defence
when you did not have authorization.

## 6. Personal data

Scans may reveal personal data. Handle results in accordance with the GDPR
and any other applicable data-protection law, and do not retain data you do
not need.

## 7. Acceptance

By cloning, installing or running AutoSecAudit you confirm that you have read
and accepted this disclaimer, and that you will use the tool only within the
limits described above.

---

## Résumé en français

AutoSecAudit ne doit être utilisé que sur des systèmes qui vous appartiennent
ou pour lesquels vous disposez d'une autorisation écrite explicite du
propriétaire. L'outil effectue des vérifications non destructives et des
preuves de concept inoffensives ; il ne fournit pas d'exploitation
destructrice. Le créateur du dépôt et les contributeurs déclinent toute
responsabilité quant à l'usage qui en est fait : **l'utilisateur est seul
responsable de son usage**. Un accès non autorisé à un système informatique
est une infraction pénale (en France, articles 323-1 et suivants du Code
pénal). Le fait d'invoquer un but « éducatif » ne constitue pas une
autorisation. En installant ou en exécutant cet outil, vous acceptez ces
conditions.
