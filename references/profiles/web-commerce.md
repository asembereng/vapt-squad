# Profile: web-commerce

Corporate and institutional websites, e-commerce shops, booking and ticketing, content-managed portals (WordPress, Wix, Magento, headless CMS).

## Worst outcomes
1. Payment or order manipulation (price, discount, quantity).
2. Customer account takeover or data exposure.
3. Defacement or malicious content injected into the site (skimming, malware).
4. Site unavailable during sales peaks.

## Mission impact
| Level | Meaning |
|---|---|
| MI4 | Can change prices, orders or payment status, inject card-skimming or malicious scripts, or take over admin |
| MI3 | Defacement; mass customer-data exposure; outage at peak |
| MI2 | Limited exposure; weak admin hygiene |
| MI1 | Hygiene |

## Default standards
ASVS Level 1–2, OWASP Top 10, PCI DSS 4.0 (SAQ scope, script integrity on payment pages, requirement 6.4.3/11.6.1 where cards are taken), CMS vendor hardening guides, data-protection law.

## Mandatory coverage
- [ ] Price, discount, coupon and quantity manipulation; order-state changes
- [ ] Payment callback/webhook authenticity
- [ ] Third-party scripts on payment pages: inventory, SRI, change detection
- [ ] CMS admin: MFA, plugin/theme vulnerabilities, update status
- [ ] Customer account security and password reset
- [ ] Defacement and content-injection paths

## Scenarios
1. Order placed at a manipulated price.
2. Forged payment confirmation marks an unpaid order as paid.
3. Compromised plugin injects a card skimmer.
4. Admin takeover through an outdated plugin.
