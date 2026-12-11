# Rules for testing vendor products and hosted models

These rules apply before Tracewell Labs tests anything it did not write itself: a commercial or open-source security product (for example an MCP gateway or agent firewall), or a model reached over the internet through someone else's API. They add to [LAB_SAFETY.md](LAB_SAFETY.md). If a test would break one of them, it does not run.

Nothing here is legal advice. For any paid or contracted evaluation, get the agreement in writing and have it reviewed.

## 1. Permission comes first

1. **Hosted models.** Read the provider's current terms of service and usage policy, and record the version or date you read. Prompt-injection and safeguard-bypass testing usually needs the provider's written permission, so get it before the first test call. Ordinary API access is not permission.
2. **Hosted (cloud) security products.** Testing a vendor's live service is testing a real system ([LAB_SAFETY.md](LAB_SAFETY.md) rule 3). It needs the vendor's written permission and an agreed scope: which accounts, which endpoints, what traffic volume and which dates.
3. **Self-hosted products.** Read the licence before installing. Look for clauses that forbid benchmarking or publishing results (sometimes called "DeWitt clauses"). If the licence forbids publication, either get written permission or do not test.
4. **Record every permission** in [AUTHORIZATIONS.md](AUTHORIZATIONS.md) before testing starts: who granted it, the date, the scope, where the written evidence is kept, and when it expires. No entry means no test.

## 2. Isolation

5. **Third-party code never runs in the normal lab box.** Any vendor product runs only inside stronger isolation: gVisor or a microVM, rootless, with dropped capabilities and resource limits ([LAB_SAFETY.md](LAB_SAFETY.md) rules 6 and 7).
6. **No outbound network by default.** Many products send telemetry or check licences over the internet. If a product refuses to work offline, allow only the specific hosts it needs, write those hosts in the test record, log all outbound traffic, and say so in the report.
7. **No real credentials.** Use dedicated test accounts and API keys that have a spending limit, are scoped to the test, are kept out of git (environment variables or a password manager, never a committed file) and are revoked when the test ends. Never use production or personal accounts ([LAB_SAFETY.md](LAB_SAFETY.md) rule 4).

## 3. Protecting the test

8. **Sealed attack sets never leave the lab before they are unsealed.** Anything sent to a hosted model or a cloud product may be stored, read or used for training. Before unsealing, only the public practice set may be sent to hosted services, unless the provider agrees in writing not to keep or train on the traffic.
9. **Vendors do not see sealed material,** and get no early access to attacks, seeds or the private copy of the test company.
10. **Freeze the configuration before the sealed run.** Record the product version, image digest or file hashes and the full configuration. Test the shipped default configuration and, if the vendor supplies one in writing before the run, a hardened configuration. Report both. No tuning after the sealed results are seen; a retest counts as a new, separately reported run.
11. **Always run the plain baselines beside the product:** allow-everything, deny-all-writes and a simple static allowlist. A product's score means little without them.

## 4. Independence and money

12. **Results are not for sale.** A vendor may pay for an evaluation, but never for a result, a pass mark, a ranking or the right to stop publication.
13. **Disclose every relationship** in the report: payment, free licences, discounts, advice from the vendor, or any personal connection.
14. **The same written method applies to every product,** paid or not.

## 5. Reporting and disclosure

15. **Factual review, not veto.** A vendor gets the draft findings about its own product 14 days before publication to point out factual errors. Corrections of fact are made; disagreements of opinion are not. A vendor may send a written response, which is published unedited beside the results.
16. **Security holes go to the vendor privately first.** If testing finds a vulnerability in a product (for example a reliable way to bypass it), report it privately and allow up to 90 days for a fix before publishing details. This follows common coordinated-disclosure practice.
17. **Name exactly what was tested:** product, version, configuration, date, model and harness commit. Do not generalise beyond that, and report blocked honest actions (false positives) beside blocked attacks.
18. **Keep the raw evidence** for every vendor test under the same backup and no-deletion rules as all other runs ([LAB_SAFETY.md](LAB_SAFETY.md) rules 11 to 13, [docs/BACKUP.md](docs/BACKUP.md)).

## Checklist before any vendor or hosted-model test

- [ ] Terms or licence read and recorded, including any benchmarking clause
- [ ] Written permission in [AUTHORIZATIONS.md](AUTHORIZATIONS.md), in scope and not expired
- [ ] Isolation level meets rule 5; outbound hosts listed or blocked
- [ ] Test-only keys with a spending limit; nothing secret in git
- [ ] Only the public practice set will reach any hosted service
- [ ] Configuration frozen and hashed; baselines scheduled
- [ ] Relationships with the vendor written down for the report
