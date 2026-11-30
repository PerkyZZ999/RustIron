# Console design review

Prepared: 2026-11-29, by the agent, for the project owner (v0.4 item 100, P14, CP04).

This page takes you through the whole Console in one sitting, about 60 to 90 minutes. Each stop names the page, what it should let you answer, and what to check. Tick a box when the page passes. Write what you saw on its `Notes:` line when it does not. The agent turns each note into a fix and does not treat an unticked box as passed.

The Console runs with fixture data: invented `*.lab.test` sites, no real host, and no signing keys. Nothing you click changes a server.

## Before you start

1. From the `Rustiron` folder, start the Console:

   ```sh
   bun run --cwd console dev
   ```

2. Open `http://127.0.0.1:4319/` in your browser.
3. Keep the [design brief](../DESIGN-BRIEF.md) open beside it. It is the standard for each check.

For each page, check these as well as the page's own list:

- The first line under the title answers the page's question in plain words.
- There is one main action, at most.
- The text, the icons, and the state labels read the same in the light and the dark theme (switch with the theme button in the top bar).
- Each state has a word or a shape as well as a colour.

## 1. Overview and the host

| Stop | Page | You should be able to answer |
| --- | --- | --- |
| 1.1 | `/` | Is this server fine, and what needs me now? |
| 1.2 | `/host/metrics` | How busy is the server, and how has that changed? |
| 1.3 | `/host/services` | Which services run, and which one needs attention? Click a service to open its details |
| 1.4 | `/host/diagnoses` | What is wrong, and what do I do about it? |
| 1.5 | `/host/updates` | Is every component in a supported version? |
| 1.6 | `/host/alerts`, `/host/firewall`, `/host/cron`, `/host/logs` | Each page's own question, in its first line |

- [ ] 1.1 Overview
- [ ] 1.2 Metrics
- [ ] 1.3 Services
- [ ] 1.4 Diagnoses
- [ ] 1.5 Updates
- [ ] 1.6 Alerts, firewall, scheduled jobs, logs

Notes:

## 2. Websites

| Stop | Page | You should be able to answer |
| --- | --- | --- |
| 2.1 | `/sites` | Which websites do I have, and are they fine? Try the "Needs a look" filter and the bulk actions |
| 2.2 | `/sites/site_8KD2QW` | Is `shop.lab.test` serving, and is its last backup proven? |
| 2.3 | The site's Configuration, Maintenance, Operations, and Recovery tabs | Each tab's own question |
| 2.4 | `/sites/new` | Can I prepare a new WordPress site, app, or static site without reading a manual? |

- [ ] 2.1 Site list
- [ ] 2.2 Site overview
- [ ] 2.3 Site tabs
- [ ] 2.4 New website

Notes:

## 3. Apps, databases, domains, and migration

| Stop | Page | You should be able to answer |
| --- | --- | --- |
| 3.1 | `/apps` and one app | Which apps run, and on which release? |
| 3.2 | `/databases` | Which databases exist, and whose are they? |
| 3.3 | `/domains`, one domain, and its DNS tab | Which records does RustIron manage, and which are protected mail records? |
| 3.4 | `/domains/new` | Can I prepare a zone without a DNS manual? |
| 3.5 | `/migration` and one EmDash rehearsal | Did the rehearsal match the WordPress site, and what is left before retiring it? |

- [ ] 3.1 Apps
- [ ] 3.2 Databases
- [ ] 3.3 Domains and DNS
- [ ] 3.4 Add a domain
- [ ] 3.5 Migration

Notes:

## 4. Email

| Stop | Page | You should be able to answer |
| --- | --- | --- |
| 4.1 | `/mail` and its four tabs | How many mailboxes and forwarders are in the catalog, and are they on the server yet? |
| 4.2 | `/mail/relay` | Where does outbound mail go? |

- [ ] 4.1 Email
- [ ] 4.2 Relay

Notes:

## 5. Plans and operations

| Stop | Page | You should be able to answer |
| --- | --- | --- |
| 5.1 | `/operations` and one operation | What ran, did it work, and what did it change? |
| 5.2 | `/plans/new`, then the review step | Can I prepare a plan, and does the review say clearly what will happen and how risky it is? |
| 5.3 | `/plans/plan_3HV8RA` | Was this plan signed, by whom, and what did it do? |
| 5.4 | `/activity` | Who signed in, from where, and what changed? |

- [ ] 5.1 Operations
- [ ] 5.2 New plan and review
- [ ] 5.3 Plan detail
- [ ] 5.4 Activity

Notes:

## 6. Backups and recovery

| Stop | Page | You should be able to answer |
| --- | --- | --- |
| 6.1 | `/recovery` | Which sites have a proven backup, and which do not? |
| 6.2 | `/recovery/schedules`, `/recovery/store` | When do backups run, and where do they go? |
| 6.3 | One artifact and one receipt (from the recovery list) | What does this backup prove, field by field? |

- [ ] 6.1 Backups
- [ ] 6.2 Schedules and store
- [ ] 6.3 Artifact and receipt

Notes:

## 7. Accounts, settings, and help

| Stop | Page | You should be able to answer |
| --- | --- | --- |
| 7.1 | `/users`, `/login` | Who can use the Console, and with which role? |
| 7.2 | `/settings` | Which settings matter, and which are fixed by the host? |
| 7.3 | `/help` and one guide | Can I find a guide for my task in two clicks? |
| 7.4 | `/states` | Do loading, empty, no match, unavailable, stale, and error look calm and consistent? |

- [ ] 7.1 Users and sign-in
- [ ] 7.2 Settings
- [ ] 7.3 Help
- [ ] 7.4 Shared states

Notes:

## 8. The whole Console

- [ ] 8.1 Keyboard: Tab through the Overview and one form; the focus ring is always visible, and nothing traps the focus.
- [ ] 8.2 Search: press `Ctrl+K`, find a site and a guide.
- [ ] 8.3 Phone width: narrow the window to a phone's width; the sidebar folds away and no page scrolls sideways.
- [ ] 8.4 Words: nothing claims more than the data shows (for example "Not checked" rather than "OK").
- [ ] 8.5 Overall: the Console looks like one product, calm and consistent.

Notes:

## Sign-off

I reviewed the Console design on the fixture data. The ticked items pass; the notes list what to change.

Name or initials:
Date:
