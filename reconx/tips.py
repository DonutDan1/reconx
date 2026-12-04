"""Tips & tricks knowledge base.

One card per finding class reconx actually produces: what it is, why it matters,
how to confirm it safely, what escalates it, where triagers push back, and the
WSTG id to cite. Written to be read *before* you write a report.

The AI explainer (`reconx explain`) feeds the matching cards into the prompt, so
explanations stay anchored to this file instead of being improvised.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict


@dataclass(frozen=True)
class Tip:
    id: str
    title: str
    category: str
    signal: str          # which artifact / phase surfaces it
    what: str
    why: str
    verify: str
    escalate: str
    fp: str
    wstg: str = ""
    bounty: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


TIPS: list[Tip] = [
    Tip(
        id="exposed-git",
        title="Exposed .git directory",
        category="Source exposure",
        signal="urls_sensitive.txt, bfac, feroxbuster 200s on /.git/",
        what="The web root serves the repository metadata (.git/config, .git/logs/HEAD, "
             "objects). The site is deployed by copying a working tree, not by exporting a build.",
        why="`git checkout` against the exposed objects reconstructs the source, including "
            "comments, feature flags, internal hostnames and sometimes committed secrets. It "
            "converts a black-box target into a white-box audit, which is the single biggest "
            "time-saver in web recon.",
        verify="1) GET /.git/HEAD — a 200 with `ref: refs/heads/...` is the signal. "
               "2) GET /.git/config for remotes. 3) Only then run a dumper against your OWN "
               "copy; do not crawl objects blind if you already have source elsewhere.",
        escalate="Source → hardcoded keys (grep for api_key/secret/token) → live credential. "
                 "Source → internal endpoint list → IDOR/authz tests that were invisible before.",
        fp="A 200 on /.git/HEAD from a catch-all SPA route is not exposure — check the body "
           "starts with `ref:` and that /.git/config returns git config syntax.",
        wstg="WSTG-CONF-04",
        bounty="Usually Medium alone; High when the source contains live credentials.",
    ),
    Tip(
        id="env-file",
        title="Exposed .env / config file",
        category="Source exposure",
        signal="urls_sensitive.txt, feroxbuster/ffuf hits on .env, config.json, .aws/credentials",
        what="A dotenv or config file is reachable over HTTP: database URLs, SMTP creds, "
             "payment keys, JWT signing secrets, third-party API tokens.",
        why="These are production credentials, not hints. One `JWT_SECRET` turns session "
            "forgery into account takeover; one DB URL turns read into write; one SMTP cred "
            "turns mail spoofing into phishing at the company's domain.",
        verify="1) Fetch the file and confirm it parses as `KEY=value` (not an HTML error page). "
               "2) Redact secrets in your notes immediately. 3) Prove impact with the "
               "least-destructive call available — a read-only whoami against the API the key "
               "belongs to — never a write.",
        escalate="JWT secret → forge a token for an account you own → confirm privilege. "
                 "DB creds → connect read-only to a metadata table, count rows, stop.",
        fp="Placeholder values (`your_key_here`), test/sandbox keys, or keys that are already "
           "public in the frontend bundle are not findings by themselves.",
        wstg="WSTG-CONF-04",
        bounty="High to Critical depending on which credential is live.",
    ),
    Tip(
        id="js-secret",
        title="Secret in a JavaScript bundle",
        category="Source exposure",
        signal="secrets.txt, js_jsluice_secrets.txt, secrets_trufflehog.jsonl",
        what="An API key, token, or credential is embedded in client-side JS — it ships to "
             "every visitor's browser.",
        why="Client-side secrets are not secrets. A live key can mean billing abuse (maps, "
            "SMS, LLM), data access (read APIs), or infrastructure access (cloud keys). Impact "
            "depends entirely on what the key can do, which is why the next step is a "
            "read-only scope check, not a report.",
        verify="1) Identify the key family (AKIA…, AIza…, ghp_…, xox…, eyJ…). "
               "2) Test with the provider's own read-only endpoint, from your own account. "
               "3) Record the minimum proof: one request, one response field.",
        escalate="Read API key → data access. Write API key → integrity impact. Cloud key → "
                 "account enumeration → the whole cloud is the blast radius.",
        fp="Public-by-design keys (Stripe publishable, reCAPTCHA site key, Firebase web config, "
           "Algolia search-only) are not vulnerabilities. Check the provider's docs before "
           "claiming one.",
        wstg="WSTG-INFO-05",
        bounty="Info if dead, Low–Medium if live with limited scope, High+ if it reaches data.",
    ),
    Tip(
        id="sourcemap",
        title="Source map exposed in production",
        category="Source exposure",
        signal="js_sourcemaps.txt (.js.map reachable)",
        what="A `.map` file next to a minified bundle, usually with `sourcesContent` inline — "
             "the original TypeScript/React source.",
        why="Comments, TODO markers, internal endpoint names, feature flags, and sometimes "
            "committed secrets reappear. It also reveals the exact client-side validation and "
            "authorization flow, which tells you where the server *should* be checking.",
        verify="1) GET the .map and confirm it is JSON with `sources`/`sourcesContent`. "
               "2) Reconstruct locally and grep for endpoints and secrets. "
               "3) Diff the recovered routes against what the UI exposes.",
        escalate="Recovered internal endpoints → hidden admin/user APIs → IDOR or authz bugs.",
        fp="A 200 that returns the SPA index.html instead of JSON is a rewrite, not exposure. "
           "Maps without secrets or new endpoints are Informational.",
        wstg="WSTG-INFO-05",
        bounty="Low alone; report it as an enabler with whatever endpoint it revealed.",
    ),
    Tip(
        id="takeover",
        title="Subdomain takeover candidate",
        category="DNS / hosting",
        signal="takeover_candidates.txt, takeover_subzy.txt, dns_cnames.txt",
        what="A DNS record (usually CNAME) points at a third-party service that no longer "
             "claims that name — Heroku, S3, GitHub Pages, Azure, Zendesk, Netlify, Vercel…",
        why="Anyone can register the unclaimed resource and serve content under the company's "
            "domain. That breaks cookie scoping, CSP allow-lists, OAuth redirect_uri lists and "
            "brand trust at once — the reason this class pays even when the page is 'only' "
            "static content.",
        verify="1) `dig host CNAME` — confirm the target. 2) Request the host and match the "
               "provider's 'not found' signature (NoSuchBucket, 'No such app', 'There isn't a "
               "GitHub Pages site here'). 3) Check the apex' cookie domain and CSP before "
               "claiming impact — you do NOT need to register the resource to prove it.",
        escalate="Cookie on .apex → session theft. In CSP → bypass on the main app. In an "
                 "OAuth redirect_uri allow-list → auth code interception.",
        fp="A live service behind that CNAME is not a takeover. Parked pages and provider "
           "error pages that still serve the provider's app are not claimable.",
        wstg="WSTG-CONF-10",
        bounty="Low–Medium for a bare takeover, High+ with cookies/OAuth/CSP in play.",
    ),
    Tip(
        id="origin-ip",
        title="Origin IP behind a WAF/CDN",
        category="Infrastructure",
        signal="origin_candidates.txt, favicon_hash.txt, cdn_classification.txt",
        what="An IP that serves the same application (or favicon) as the CDN-fronted hostname, "
             "reachable directly — bypassing Cloudflare/Akamai/Fastly.",
        why="The WAF, rate limiting and bot protection live at the edge. The origin usually has "
            "none of it, so every 'blocked' attack becomes reachable: brute force, scanning, "
            "and sometimes debug/admin interfaces bound to internal-only names.",
        verify="1) Compare favicon hash / TLS cert / Server header against the fronted host. "
               "2) `curl -H 'Host: target.com' http://ORIGIN/` and confirm the same body. "
               "3) Test one benign control (e.g. a 404 body) to prove it is the same app.",
        escalate="Origin + no rate limit → credential brute force. Origin + internal vhost → "
                 "staging/admin exposure. Origin + debug port → RCE class bugs.",
        fp="A shared CDN IP, a parked page, or a different app that reuses the icon is not the "
           "origin. Confirm three independent signals before believing it.",
        wstg="WSTG-CONF-01",
        bounty="Medium alone; the real payout is what the bypass unlocks.",
    ),
    Tip(
        id="vhost",
        title="Virtual host discovered on a shared IP",
        category="Infrastructure",
        signal="vhosts.txt, vhost_*.txt, vhost_hosthunter.txt",
        what="The IP answers differently for a different `Host:` header — an internal, "
             "staging, or admin site that has no public DNS record.",
        why="These services are frequently unpatched, lack SSO, expose Swagger/Actuator, or "
            "carry 'trusted network' assumptions (X-Forwarded-For honoured, admin paths open). "
            "They are the classic 'not supposed to be reachable' surface.",
        verify="1) Reproduce with `curl -H 'Host: candidate.internal' http://IP/`. "
               "2) Compare against the default vhost body — different title/headers confirm it. "
               "3) Only test the in-scope name; an unrelated tenant's vhost is out of scope.",
        escalate="Dev/staging vhost → disabled auth, verbose errors, seeded test accounts → "
                 "ATO. Internal API vhost → authz gaps worth testing properly.",
        fp="Catch-all vhosts that return the same page for every Host header are noise — "
           "compare response sizes/hashes across two random Host names first.",
        wstg="WSTG-CONF-01, WSTG-INFO-04",
        bounty="Depends on what the vhost gives you; usually Medium+.",
    ),
    Tip(
        id="nuclei-hit",
        title="nuclei template hit",
        category="Known issues",
        signal="nuclei.txt, nuclei_exposures.txt",
        what="A template matched: a CVE, a default login, an exposed panel, a misconfiguration, "
             "or a leaked file.",
        why="Templates are written to be *detectable*, not to prove impact. A matched CVE means "
            "the version looked right; a matched exposure means a path returned 200. Your job "
            "is to turn detection into demonstrated impact — that difference is the bounty.",
        verify="1) Read the template that matched to see exactly what it asserted. "
               "2) Reproduce manually with curl. 3) Get one concrete artefact: a version "
               "string, a file's first lines, an authenticated dashboard, or a callback.",
        escalate="Version → find the public PoC → reproduce read-only. Exposed panel → default "
                 "creds → data access. Leaked file → secrets → live credential.",
        fp="Version-based matches without a working exploit, generic 'exposed panel' pages "
           "behind SSO, and templates that fire on soft-404s are the three usual false "
           "positives.",
        wstg="varies — cite the matching test (CONF/INPV/ATHN)",
        bounty="Varies wildly; always convert to impact before submitting.",
    ),
    Tip(
        id="open-ports",
        title="Non-standard open port / service",
        category="Infrastructure",
        signal="ports_open.txt, nmap_versions.txt",
        what="A port that is not 80/443: 8080/8443 admin panels, 9200 Elasticsearch, "
             "6379 Redis, 27017 MongoDB, 2375 Docker, 5432 Postgres, 6443 Kubernetes, "
             "9000 PHP-FPM, 5601 Kibana, 3000 Grafana.",
        why="Exposed data services are usually unauthenticated by default and often hold the "
            "same data as the app. Docker API on 2375 is remote root. Elasticsearch without "
            "auth is a full data dump. These are the fastest 'Critical' in recon.",
        verify="1) Identify the service from the banner (`nmap -sV` result). "
               "2) Send the protocol's cheapest read: `GET /` for HTTP services, INFO for "
               "Redis, a single `find` limit 1 for Mongo. 3) Stop at one record.",
        escalate="Unauthenticated data store → count documents, screenshot schema, do not "
                 "exfiltrate. Docker/K8s API → container listing is sufficient proof.",
        fp="A port that accepts TCP but returns a TLS handshake error, or a service with "
           "auth enabled, is not exposure. Also check it is the *target's* infrastructure, "
           "not a shared host.",
        wstg="WSTG-CONF-01",
        bounty="High/Critical for open data stores and container APIs.",
    ),
    Tip(
        id="idor-candidate",
        title="IDOR candidate (numeric object identifiers)",
        category="Access control",
        signal="idor_candidates.txt, params.txt",
        what="URLs, parameters or JSON bodies carrying sequential or guessable object ids "
             "(`/api/invoices/1042`, `?user_id=88`, `documentId=...`).",
        why="The single most-paid web class. If the server checks *who you are* but not *what "
            "you may read*, the impact is other users' data — invoices, messages, documents, "
            "PII — with no user interaction required.",
        verify="1) Two accounts, same tenant, different tenants if possible. "
               "2) Capture the request as account A, replay with B's session and A's id. "
               "3) Repeat with PUT/PATCH/DELETE — read is Medium, write is High. "
               "4) Test batch endpoints (`?ids=1,2,3`) and GraphQL `node(id:)`.",
        escalate="Read → write → delete. Cross-tenant beats same-tenant. Combine with an "
                 "export/report endpoint for bulk impact.",
        fp="Ids that are unguessable AND authorization-checked elsewhere (e.g. signed URLs), "
           "or data that is already public, are not IDOR. Always verify with two accounts, "
           "never one account against itself.",
        wstg="WSTG-ATHZ-04",
        bounty="#1 paid class: Medium (read) to Critical (cross-tenant write/ATO).",
    ),
    Tip(
        id="open-redirect",
        title="Open redirect candidate",
        category="Client-side",
        signal="urls_redirect.txt (redirect, next, url, return, goto, callback, dest)",
        what="A parameter that steers where the app sends the browser after an action.",
        why="Alone it is Informational — nobody pays for it. It becomes High the moment an "
            "OAuth/OIDC `redirect_uri`, a reset link, or a login flow trusts the same "
            "parameter, because then it steals codes and tokens instead of just moving pixels.",
        verify="1) Send `?next=https://example.org` and check the 30x Location — not just the "
               "page body. 2) Try protocol-relative `//example.org`, `\\@`, `%2f%2f`, and "
               "allow-list bypass forms. 3) Then look for the flow that consumes it.",
        escalate="redirect_uri accept → auth code interception → ATO. Reset link → token theft "
                 "→ ATO. CSP/referrer interactions can leak tokens via Referer.",
        fp="Redirects constrained to same-site paths, or ones that only accept a fixed enum, "
           "are safe. `/redirect?url=/dashboard` is not a finding.",
        wstg="WSTG-CLNT-04",
        bounty="Info alone; High when chained into OAuth/ATO.",
    ),
    Tip(
        id="admin-panel",
        title="Exposed admin / management interface",
        category="Exposure",
        signal="urls_admin.txt, dirs.txt, nuclei exposed-panels",
        what="`/admin`, `/jenkins`, `/grafana`, `/kibana`, `/actuator`, `/swagger`, "
             "`/phpmyadmin`, `/horizon`, `/telescope` — reachable without SSO.",
        why="Admin surfaces concentrate power: user management, config, logs, sometimes "
            "command execution. Reachability with default or weak credentials, or with an IP "
            "header bypass, is a direct path to full compromise.",
        verify="1) Load the page unauthenticated — SSO redirect means protected. "
               "2) Try the documented default credential pair once (not a brute force). "
               "3) Try `X-Forwarded-For: 127.0.0.1` / `X-Original-URL` bypasses. "
               "4) Stop after confirming access; do not change configuration.",
        escalate="Default creds → full admin. Actuator/env → secrets. Jenkins script console → "
                 "RCE. Grafana/Kibana → datasource credentials.",
        fp="A login page that is properly enforced is not a finding. 'Panel is reachable' is "
           "Informational — you need access or a bypass.",
        wstg="WSTG-CONF-05",
        bounty="High–Critical when you actually get in.",
    ),
    Tip(
        id="graphql",
        title="GraphQL endpoint with introspection",
        category="API",
        signal="urls_api.txt, /graphql, /gql, hunt-graphql",
        what="A GraphQL API answering `{__schema{types{name}}}` and, more importantly, "
             "exposing object fetches by id.",
        why="Introspection alone is Informational, but it hands you the entire data model — "
            "every field, every mutation, every id. Missing field-level authorization on "
            "`node(id:)` or a nested type is a documented, frequently-paid path to mass PII "
            "exfiltration in one request.",
        verify="1) Introspect and save the SDL. 2) Find one query you can run as user A that "
               "returns an object you own. 3) Swap the id for user B's — same request, "
               "different id. 4) Test batching/aliasing only if rate limits matter to the claim.",
        escalate="Field-level authz → PII dump. Mutation without authz → data integrity. "
                 "Depth/alias abuse → DoS (usually out of scope — check policy).",
        fp="Introspection disabled but a guessed query still works is a lesser finding. "
           "An endpoint that only serves public data is not a bug.",
        wstg="WSTG-APIT-01",
        bounty="Medium (introspection) to High/Critical (field authz → data).",
    ),
    Tip(
        id="upload-endpoint",
        title="File upload endpoint",
        category="Input handling",
        signal="urls_upload.txt",
        what="Any endpoint taking a file: avatars, imports, attachments, invoice PDFs, "
             "document previews.",
        why="Upload bugs are the shortest path from web to RCE: webshell via extension or "
            "content-type confusion, stored XSS via SVG/HTML, SSRF via 'fetch from URL', "
            "XXE inside Office/PDF, and path traversal via filename.",
        verify="1) Upload a harmless file and note the returned path/URL. "
               "2) Test one bypass per axis: extension, content-type, magic bytes, filename. "
               "3) Check whether the file is served from the app origin (stored XSS) or a "
               "sandboxed CDN (much lower impact).",
        escalate="Served from origin + HTML/SVG → stored XSS → session theft. Executable "
                 "extension + handler → RCE. Import-from-URL → SSRF.",
        fp="Files stored on a separate domain with `Content-Disposition: attachment` and "
           "nosniff are contained. A rejected upload proves the filter works.",
        wstg="WSTG-BUSL-08, WSTG-BUSL-09",
        bounty="Low for a bypass with no execution; High/Critical with XSS or RCE.",
    ),
    Tip(
        id="cloud-bucket",
        title="Cloud storage reference (S3/GCS/Azure)",
        category="Cloud",
        signal="urls_cloud.txt",
        what="Bucket names in URLs, JS bundles, or config: `bucket.s3.amazonaws.com`, "
             "`storage.googleapis.com/bucket`, `account.blob.core.windows.net`.",
        why="Public listable buckets leak backups, customer exports and internal documents. "
            "Public *writable* buckets let an attacker host content on the company's domain — "
            "useful for phishing and sometimes for stored XSS on an app that loads from it.",
        verify="1) `GET /?list-type=2` (S3) or the GCS/Azure list equivalent, unauthenticated. "
               "2) Listing is the finding; download ONE object to confirm sensitivity is "
               "representative — not hundreds. 3) Check write with a random key only if the "
               "policy permits object creation, then delete it.",
        escalate="Listing → PII/backup exposure. Write → content hosting under brand. "
                 "Bucket in CSP/script-src → XSS chain.",
        fp="403 on listing with objects still readable is a different (weaker) finding. "
           "A public bucket containing only marketing assets is not worth reporting.",
        wstg="WSTG-CONF-11",
        bounty="Medium (assets) to Critical (customer data / write).",
    ),
    Tip(
        id="auth-surface",
        title="Authentication and reset surface",
        category="Authentication",
        signal="urls_auth.txt (login, signin, reset, oauth, token)",
        what="Login, registration, password reset, MFA enrolment, OAuth callbacks and invite "
             "flows — the front door and its side doors.",
        why="Account takeover chains live here: reset poisoning via Host header, token leakage "
            "in Referer, weak/absent rate limiting on OTP, user enumeration, MFA bypass by "
            "response manipulation, OAuth redirect_uri and state mistakes.",
        verify="1) Map every entry/exit pair. 2) For reset: does the link host follow the Host "
               "header? Does the token survive use/reuse? 3) For OTP: one wrong code, then "
               "check lockout and whether the response is client-side only.",
        escalate="Reset poisoning → ATO. Enumerable users + no lockout → credential stuffing "
                 "impact. MFA bypass → ATO of protected accounts.",
        fp="Rate limiting that exists but is generous is not 'missing'. Test the threshold "
           "before claiming it. Never brute-force real users' accounts.",
        wstg="WSTG-ATHN-09, WSTG-ATHN-03, WSTG-IDNT-04",
        bounty="High–Critical for working ATO chains.",
    ),
    Tip(
        id="params",
        title="Discovered parameters / hidden inputs",
        category="Input handling",
        signal="params.txt, arjun_params.txt, param_fuzz.txt",
        what="Parameters the UI never sends: debug flags, `admin=`, `role=`, `format=`, "
             "`callback=`, internal-only ids, feature toggles (from arjun/x8/JS analysis).",
        why="Hidden parameters are where developers left debug paths and mass-assignment "
            "doors. `role=admin` in a profile update, `debug=1` that returns stack traces, "
            "`callback=` that reflects JSONP — each is a distinct bug class reachable only "
            "because you found the name.",
        verify="1) Send the parameter with an unexpected but harmless value and diff the "
               "response (status, length, new fields). 2) For mass assignment, add a field to "
               "an own-profile update and check it persists. 3) Never send destructive values "
               "to unauthenticated endpoints.",
        escalate="Mass assignment on role/tenant → privilege escalation. Debug → stack traces "
                 "→ framework version → CVE. Callback → JSONP/XSSI data leak.",
        fp="Parameters that are accepted but ignored are noise. A reflected value is only a "
           "finding when it is interpreted, not merely echoed.",
        wstg="WSTG-INPV-04, WSTG-BUSL-02",
        bounty="Medium–High depending on what the parameter unlocks.",
    ),
    Tip(
        id="staging-subdomain",
        title="Dev / staging / qa hostname",
        category="Exposure",
        signal="subs_all.txt (dev-, staging-, test-, uat-, qa-, beta-, old-)",
        what="A non-production hostname that is publicly resolvable and usually outside the "
             "SSO boundary of production.",
        why="Staging is built for speed: debug on, auth stubbed, seeded test data, verbose "
            "errors, no WAF, sometimes a copy of production data. It is the highest-yield "
            "subdomain class in recon — *if* it is in scope, which it often is explicitly "
            "excluded. Check the programme page before touching it.",
        verify="1) Confirm it resolves and serves the app. 2) Check headers for framework "
               "debug and stack traces. 3) Compare auth behaviour with production. "
               "4) Look for seeded accounts documented in help pages or JS.",
        escalate="Debug mode → source/secret disclosure. Stubbed auth → direct data access. "
                 "Copied prod DB → PII exposure.",
        fp="If the programme excludes staging/dev, it is out of scope no matter how juicy — "
           "report it as an observation at most. Nagging triagers about out-of-scope hosts "
           "costs reputation.",
        wstg="WSTG-CONF-02",
        bounty="Highly variable; scope-dependent.",
    ),
    Tip(
        id="robots-history",
        title="Historical robots.txt / sitemap paths",
        category="Recon leverage",
        signal="robots_history.txt, roboxtractor, waybackurls",
        what="Paths that used to be disallowed or listed, then removed — admin directories, "
             "internal tools, staging folders.",
        why="A path removed from robots.txt was usually removed because it should not be "
            "public — which means it still exists and now has no crawler protection. It is a "
            "shortcut to directories that brute forcing would take hours to find.",
        verify="1) Fetch each historical path. 2) Check whether it is live, redirects, or "
               "leaks directory listing. 3) Feed any live directory back into phase 9.",
        escalate="Live admin path → auth bypass tests. Directory listing → sensitive file "
                 "download.",
        fp="Paths that 404 are history, not findings. Do not report 'robots.txt discloses "
           "paths' as a vulnerability by itself.",
        wstg="WSTG-INFO-03",
        bounty="Informational alone; feeds higher-impact tests.",
    ),
    Tip(
        id="github-intel",
        title="GitHub / source intelligence hit",
        category="Recon leverage",
        signal="gitdorker.txt, github_secrets.jsonl, github_endpoints.txt, metadata.txt",
        what="Secrets, internal endpoints, employee identities or document metadata found in "
             "public repositories and files.",
        why="Repositories hold what production does not: staging URLs, internal API paths, "
            "old credentials (which are often still valid), CI configuration, and org charts "
            "for password spraying. Verified secrets are the highest-signal item in the list.",
        verify="1) Only trust `--only-verified` trufflehog results as live. 2) Prove access "
               "with a read-only call. 3) For endpoint leaks, request the URL and confirm it "
               "is the target's infrastructure.",
        escalate="Verified key → data access. Internal endpoint → new attack surface. "
                 "Username pattern → targeted enumeration (never spraying).",
        fp="Deleted-then-revoked keys, example keys in docs, and personal projects of "
           "employees that are not the company's infrastructure are not findings.",
        wstg="WSTG-INFO-01",
        bounty="Info to Critical depending on the secret's reach.",
    ),
    Tip(
        id="infra-oversharing",
        title="ASN / CIDR infrastructure map",
        category="Infrastructure",
        signal="asns.txt, cidrs.txt, infra_ips.txt, ptr_domains.txt",
        what="The organisation's own IP ranges, reverse-DNS names, and sibling domains sharing "
             "an analytics id.",
        why="This is where 'not supposed to be reachable' lives: forgotten hosts inside the "
            "corporate range with no DNS, internal admin panels, services on odd ports, and "
            "acquired companies with weaker security. It also defines blast radius for SSRF "
            "and cloud-metadata findings.",
        verify="1) Resolve PTR records and probe the resulting hostnames with HTTP. "
               "2) Classify which are CDN vs origin before assuming. "
               "3) Confirm ownership (whois/ASN) before touching anything.",
        escalate="Forgotten host → unpatched service. Internal panel → auth bypass. "
                 "Shared analytics id → sibling brand with weaker defences.",
        fp="Shared hosting and cloud ranges contain thousands of unrelated tenants. "
           "Only test names that resolve back to the target's own infrastructure.",
        wstg="WSTG-CONF-01, WSTG-INFO-10",
        bounty="Enabler; the payout is what it exposes.",
    ),
    Tip(
        id="sensitive-backup",
        title="Backup / archive / dump file",
        category="Exposure",
        signal="backup_*.txt (bfac), dirs.txt, urls_sensitive.txt",
        what="`backup.zip`, `db.sql`, `site.tar.gz`, `.old`, `.bak`, editor swap files — "
             "archived copies of the site or database left in the web root.",
        why="A database dump is the whole application's data in one download: password hashes, "
            "PII, tokens. Even a source archive usually carries config with live credentials. "
            "This is the shortest path from recon to a Critical, and the most common "
            "'oops' exposure in the wild.",
        verify="1) Confirm it is the real file, not a soft-404 (check status, content-type, "
               "size, magic bytes). 2) Download only enough to prove it (`curl -r 0-1024`). "
               "3) State the file type and that it contains user data — do not enumerate it.",
        escalate="SQL dump → hashes/PII. Source archive → secrets → live service. "
                 "`.git` bundle → full history.",
        fp="Soft-404 HTML with a 200 status is the most common false positive — always check "
           "magic bytes. Empty archives and backups of static assets are low value.",
        wstg="WSTG-CONF-04",
        bounty="High–Critical.",
    ),
]

BY_ID = {tip.id: tip for tip in TIPS}


def all_tips() -> list[Tip]:
    return list(TIPS)


def find(topic: str) -> list[Tip]:
    """Match a tip by id, category or free text."""
    topic = (topic or "").lower().strip()
    if not topic:
        return []
    hits = [t for t in TIPS if topic == t.id]
    if hits:
        return hits
    return [t for t in TIPS
            if topic in t.category.lower() or topic in t.title.lower()
            or topic in t.signal.lower() or topic in t.what.lower()]


MATCHERS: dict[str, list[str]] = {
    "exposed-git": [".git/", ".git/config", "git head", "refs/heads", "ref:"],
    "env-file": [".env", "dotenv", "config.json", "aws/credentials", "client_secret"],
    "js-secret": ["akia", "aiza", "ghp_", "xox", "sk_live", "eyj", "api_key", "apikey",
                  "access_token", "private key"],
    "sourcemap": [".map", "sourcescontent", "source map"],
    "takeover": ["cname", "zendesk", "heroku", "s3.amazonaws", "github.io", "netlify",
                 "vercel", "takeover", "no such app", "nosuchbucket", "unclaimed"],
    "origin-ip": ["origin", "favicon", "cloudflare", "akamai", "fastly", "waf"],
    "vhost": ["vhost", "host:", "virtual host"],
    "nuclei-hit": ["nuclei", "cve-", "template"],
    "open-ports": [":9200", ":6379", ":2375", ":27017", ":5432", ":6443", ":8080",
                   "elastic", "redis", "docker", "kibana", "grafana", "open port"],
    "idor-candidate": ["idor", "invoices/", "user_id", "userid", "?id=", "/api/users/",
                       "objectid", "tenant"],
    "open-redirect": ["redirect", "next=", "return=", "goto", "callback=", "dest="],
    "admin-panel": ["admin", "actuator", "swagger", "jenkins", "grafana", "kibana",
                    "phpmyadmin", "horizon", "telescope"],
    "graphql": ["graphql", "__schema", "/gql", "introspection"],
    "upload-endpoint": ["upload", "attachment", "multipart"],
    "cloud-bucket": ["s3.amazonaws", "storage.googleapis", "blob.core", "bucket",
                     "list-type=2"],
    "auth-surface": ["login", "signin", "reset", "oauth", "otp", "mfa", "2fa", "password"],
    "params": ["arjun", "parameter", "param_fuzz", "hidden param"],
    "staging-subdomain": ["dev.", "staging", "qa.", "uat", "beta", "test."],
    "robots-history": ["robots", "sitemap"],
    "github-intel": ["github", "gitlab", "trufflehog", "dork"],
    "infra-oversharing": ["asn", "cidr", "ptr", "whois"],
    "sensitive-backup": ["backup", ".bak", ".zip", ".sql", "dump", ".tar"],
}


def for_text(text: str, limit: int = 4) -> list[Tip]:
    """Pick the tip cards most relevant to a blob of findings.

    Matching is explicit per card (``MATCHERS``) rather than a bag of words, so
    "zendesk" selects takeover and ".git/config" selects source exposure instead
    of whichever card happens to share vocabulary. Deterministic ordering keeps
    prompt caching stable.
    """
    blob = (text or "").lower()
    if not blob:
        return []
    scored: list[tuple[int, str, Tip]] = []
    for tip in TIPS:
        score = 0
        slug = tip.id.replace("-", " ")
        if tip.id in blob or slug in blob:
            score += 10
        for needle in MATCHERS.get(tip.id, []):
            if needle in blob:
                score += 3
        if score:
            scored.append((score, tip.id, tip))
    scored.sort(key=lambda row: (-row[0], row[1]))
    return [row[2] for row in scored[:limit]]


def _words(value: str) -> list[str]:
    skip = {"the", "and", "for", "with", "from", "your", "that", "this", "txt", "jsonl"}
    parts = {part.strip(" ,./()[]") for part in value.lower().split()}
    return [p for p in parts if len(p) > 3 and p not in skip]
