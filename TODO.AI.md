# gospool remaining implementation work

## P1 — Product features and baseline parity

- [ ] Finish the IDEA.md client commands for subscriber management, moderation, and peer configuration; expose the corresponding server operations instead of returning unsupported-command errors.
- [ ] Implement the IDEA.md `POST /imports/{format}` and `/server/config/reload` operations with the format-specific import behavior and reload result contract.
- [ ] Implement the missing PART 11 user consent, privacy export/deletion, external authentication and account recovery routes, plus the required organization and server security audit operations.
- [ ] Migrate regular-user primary keys and dependent records from the current TEXT schema to AI.md's INTEGER user keys before implementing activation and moderation persistence; update all store consumers while preserving existing data.
- [ ] Implement the remaining PART 14 server-admin user creation, moderation detail, update, and deletion APIs and pages; the paginated list API is registered and tested.
- [ ] Finish PART 18 notifications: add the regular-user center and APIs, event-driven notification producers, real-time delivery, complete preference handling, and retention scheduling. The administrator center, read/read-all/clear actions, and admin API endpoints are implemented.
- [ ] Reconcile the registered admin pages and operations with AI.md/IDEA.md route inventories and generated OpenAPI; keep every route's purpose and access scope explicit.
- [ ] Complete i18n parity: move remaining server-page, API, and email strings to translation keys; render the selected language and RTL direction consistently; and verify all supported locales across the server and client. The embedded locale route is already implemented.
- [ ] Bring the shared CSS files and every page into AI.md's layered token/component system; remove the extra page stylesheet, add the required Stylelint checks to the Makefile gates, and verify responsive states in the browser.
- [ ] Complete the AI.md PART-by-PART final compliance review and implement each remaining mandatory baseline item, including the required server-page and configuration behavior.
- [ ] Maintain at least 60% overall test coverage and add regression coverage for each remaining feature and security boundary.

## P2 — Documentation and release parity

- [ ] Keep API/OpenAPI, IDEA route inventory, administration pages, README, installation, integrations, and ReadTheDocs content synchronized as features ship.
- [ ] Run and resolve required Makefile test, lint, build, container, CI workflow, and documentation checks; then complete the prescribed commit and CI verification workflow.
