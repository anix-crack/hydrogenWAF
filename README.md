# HydrogenWAF

**Single-file Python Web Application Firewall (WAF)**: an inline reverse proxy with multi-layer decoding, signature and structural attack detection, login protection, bot verification, threat intelligence and a strict Content-Security-Policy. Python standard library only, no dependencies.

Runs in **detection-only mode by default**. It blocks nothing until you add `--gercek-uygula`.

## Features

### Attack detection
- **Two modes:** inline reverse proxy (inspects requests before your server sees them) and log tailing (nginx / Apache)
- **Signature groups:** SQL injection, XSS, command injection, path traversal / LFI, Log4Shell, XXE, SSI, ESI, CRLF and more ([Free vs Premium](#free-vs-premium))
- **Structural SQL analysis** (libinjection-style): UNION, tautologies, stacked queries and comment termination, in addition to the regex rules
- **Multi-layer decoding:** repeated URL decoding, HTML entities, Unicode NFKC, look-alike characters, base64, hex and SQL comments
- **Evasion handling:** obfuscated shell commands (`c''at`, `$IFS`, `{cat,/x}`), split or hidden JavaScript, overlong-UTF-8 `../`, internal IPs written as decimal, hex or octal
- **Field-level inspection:** URL, query, form, JSON, multipart, cookies and headers, each value checked separately
- **Parser-difference protection:** multipart and cookie tricks that PHP, Flask or Django read differently from a WAF
- **Upload checks:** dangerous extensions, content that does not match the extension, embedded server code, active SVG
- **Unsigned JWT** (`alg=none`) and **SMTP/IMAP command injection** detection
- **Anomaly-score mode:** optional, 4 paranoia levels, adjustable threshold
- **Statistical anomaly detection:** learns the normal shape of each parameter from clean traffic (log-only by default)
- **Custom rules:** add your own regex rules and paths from a file, without editing code

### Protocol hardening
- **Request-smuggling protection:** conflicting or malformed `Content-Length` / `Transfer-Encoding` is rejected
- **HTTP method allow-list**, method-override checks, `Host` allow-list, header and parameter count limits
- **WebSocket inspection:** client text messages go through the signature engine

### Login, bot and abuse protection
- **Login protection:** separate limits per IP and per account, so an attack on one account from many IPs is also slowed
- **Distributed credential-stuffing** warnings
- **Rate limiting:** general, 404 scanning, path enumeration, User-Agent rotation, concurrent connections
- **Slowloris protection:** read timeouts and connection limits
- **Browser verification:** JavaScript challenge, headless-browser detection, optional light proof-of-work
- **hCaptcha integration**
- **Fake search-engine bot detection:** Googlebot, Bingbot and YandexBot verified with two-way DNS
- **TLS fingerprints (JA3/JA4)** when it terminates TLS itself, plus CDN fingerprint / bot-score headers
- **Honeypot link, canary cookie, request-timing analysis**
- **Threat intelligence:** 8 public IP feeds plus your own lists
- **GeoIP** allow / deny (bring your own database)

### Response protection
- **Strict CSP** (`--csp-guclu`): a second layer against XSS. Inline scripts, event handlers, `eval` and unapproved script hosts are blocked by the browser. Report-only mode, per-source permissions and report URL supported
- **Security headers:** HSTS, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, added only when missing
- **Leak scanning:** blocks responses containing private keys or secret API keys; logs SQL errors, stack traces and directory listings

### Optional, off by default
- **GraphQL protection:** introspection, very deep queries, batched login attempts
- **Internal header blocking:** `X-Original-URL`, `X-Middleware-Subrequest` and similar
- **WordPress user-enumeration blocking**
- **Privilege-field blocking:** `role=admin`, `is_admin=true` in forms and JSON

### Operations
- **Multi-process** on Linux, sized to CPU and memory automatically, with shared bans and login counters
- **HTTPS** on both sides: built-in TLS listener and TLS to your server
- **Automatic IP bans** through iptables, with increasing ban times
- **False-positive tuning:** exempt one rule on one path (`--muaf '/admin/report=sql'`); other rules keep working there
- **Fail-closed:** if inspection itself fails, the request is not forwarded
- **JSON event log, health check, statistics endpoint, Telegram alerts**
- Single file, Python 3.8+, no `pip install`

## Architecture

HydrogenWAF runs in front of your web server. It complements a CDN and does not replace one:

`visitor → Cloudflare / CDN → HydrogenWAF → web server`

Its rate limiting helps against application-layer floods. Large volumetric (L3/L4) DDoS must be stopped by your CDN or provider.

## Quick start

**1. Start in detection-only mode.** Nothing is blocked; findings go to `hydrogenwaf_olaylar.log`.

```
python3 hydrogenwaf.py --proxy-modu --dinle-port 8080 --ic-host 127.0.0.1 --ic-port 8000
```

**2. Watch the log for 1–2 weeks** and exempt false positives with `--muaf`.

**3. Turn on blocking.** Run as root so that bans also reach iptables.

```
python3 hydrogenwaf.py --proxy-modu --dinle-port 8080 --ic-host 127.0.0.1 --ic-port 8000 --gercek-uygula
```

Behind nginx or another proxy on the same machine, also pass both `--guvenilir-ag 127.0.0.1/32` and `--ip-basligi X-Real-IP`, and make that proxy set the header. Otherwise all visitors appear to share one IP. Cloudflare addresses are trusted by default.

Option names and messages are in Turkish. The most used ones:

| Option | Meaning |
|---|---|
| `--proxy-modu` | Inline reverse-proxy mode |
| `--dinle-port` | Port to listen on |
| `--ic-host`, `--ic-port` | Your web server |
| `--gercek-uygula` | Actually block (default: detection only) |
| `--muaf 'path=rule'` | Exempt one rule on one path |
| `--csp-guclu` | Strict Content-Security-Policy |
| `--csp-izin 'script-src=https://...'` | Allow a source in the strict CSP |
| `--giris-yolu` | Your login URL, if it is not a common one |
| `--tls-sertifika`, `--tls-anahtar` | Serve HTTPS directly |
| `--surec N` | Worker processes (0 = automatic) |
| `--ozet` | Summarise the event log |

Full list: `python3 hydrogenwaf.py --help`

## Free vs Premium

The engine is identical in both editions, and every feature listed above is included in Free. What differs is the **rule book**, the detection content.

| | Free (AGPL-3.0) | Premium (commercial) |
|---|:---:|:---:|
| Full engine and all features above | ✓ | ✓ |
| **Signature groups** | **21** | **47** |
| SQL injection, XSS, core command injection, path traversal / LFI | ✓ | ✓ |
| Log4Shell, XXE, SSI, ESI, CRLF, sensitive and backup files | ✓ | ✓ |
| Spreadsheet formula and ImageMagick injection, unsigned JWT | ✓ | ✓ |
| Template injection (Jinja2, Twig, Smarty, Freemarker, Java EL) | – | ✓ |
| Unsafe deserialization (PHP, Java, .NET, Python, Ruby, Fastjson) | – | ✓ |
| NoSQL, LDAP and XPath injection | – | ✓ |
| SSRF: internal addresses and cloud metadata | Obfuscated IPs only | ✓ |
| Prototype pollution | – | ✓ |
| Webshell content signatures | Uploads only | ✓ |
| Extended command injection (Windows, downloaders, one-liners, code functions) | – | ✓ |
| Code execution in PHP, Node.js, Python and PowerShell | – | ✓ |
| Known product exploits (Spring4Shell, Text4Shell, Drupal, Laravel, ThinkPHP, Exchange, SharePoint, WebLogic, Ivanti) | A few known paths | ✓ |
| **Known-bad paths** | **988** | **4,988** |
| Rule book files (`kurallar.json`, `yollar.txt`) and rule guide | – | ✓ |
| Rule book updates | – | ✓ |
| Priority support | – | ✓ |
| License | AGPL-3.0 | Commercial, no AGPL obligations |

**Upgrading does not require replacing the program.** The Premium rule book loads into the Free edition:

```
--kural-dosyasi kural-kitabi/kurallar.json --kotu-yol-dosyasi kural-kitabi/yollar.txt
```

Premium contact: https://t.me/webilah

## Limitations

- No WAF stops every attack. Use it as one layer, together with patched software and a CDN or hardened web server in front.
- Signatures cannot see flaws in your application's own logic, such as broken authorization.
- State is shared between processes on one machine, not between several servers.
- The strict CSP can break pages that rely on inline scripts or third-party services until you allow them. Test with `--csp-rapor-modu` first.
- Get an independent penetration test before relying on it in production.

## Licensing

Dual-licensed:

- **AGPL-3.0**: free to use, modify and distribute under the terms in [LICENSE](LICENSE). If you distribute it, or let users interact with a modified version over a network, you must offer them the source under the same license.
- **Commercial license**: for organizations that want HydrogenWAF without AGPL obligations, with the full rule book and support. Contact: https://t.me/webilah

The known-bad path list draws on public sources such as [SecLists](https://github.com/danielmiessler/SecLists) and [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates), both MIT-licensed.

© 2026 anix-crack. All rights reserved for the Premium rule book and commercial licensing.
