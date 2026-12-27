#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# HydrogenWAF - Free Edition
# Copyright (C) 2026 anix-crack
# SPDX-License-Identifier: AGPL-3.0-only
#
# This program is free software: you can redistribute it and/or modify it under the terms of the
# GNU Affero General Public License, version 3, as published by the Free Software Foundation.
# This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
# even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
# See <https://www.gnu.org/licenses/>. Commercial license (no AGPL obligations): https://t.me/webilah
"""
hydrogenwaf.py — Log tabanlı, gerçek zamanlı WAF/saldırı tespit ve otomatik engelleme aracı.

NE YAPAR: Sunucunun kendi erişim log dosyasını (nginx/Apache) CANLI izler (tail -f gibi),
saldırı/tarama/bot belirtisi gösteren istekleri tespit eder ve şüpheli IP'yi sunucu
seviyesinde (iptables ile) GEÇİCİ olarak engeller.

NEREDE ÇALIŞIR: Sitenin barındığı VPS/hosting sunucusunda. Cloudflare'in YERİNE geçmez,
ona EK bir ikinci savunma katmanıdır — Cloudflare'den geçip sunucuya ulaşan istekleri görür.

DÜRÜST SINIRLAR:
  - JA3/TLS parmak izi standart erişim loglarında YOKTUR (TLS el sıkışması HTTP isteğinden
    önce olur, loga hiç yazılmaz). Bu yüzden TLS parmak izi YERİNE, User-Agent dizesinin
    kendi içindeki tutarsızlıkları ve bilinen kötü/araç imzalarını kontrol eder.
  - Cloudflare'in küresel istihbaratı (milyonlarca siteden gelen veri) yoktur; yalnızca
    BU sunucuya gelen istekleri görür.
  - İstek sunucuya ulaştıktan SONRA (loga yazıldıktan sonra) tespit eder; bir sonraki
    isteği engeller, mevcut isteği geriye dönük engelleyemez.

GÜVENLİK: Varsayılan olarak KURU ÇALIŞTIRMA modundadır (iptables komutlarını SADECE YAZAR,
ÇALIŞTIRMAZ). Gerçekten engellemesi için --gercek-uygula bayrağı açıkça verilmelidir.
127.0.0.1, özel IP aralıkları ve --beyaz-liste her zaman korunur (kendi kendini kilitlememe).
"""
import sys, os, re, time, json, ipaddress, argparse, subprocess, signal, urllib.parse
import socket, threading, urllib.request
import html as _html, unicodedata, base64, functools, hashlib, hmac, math, posixpath, queue, secrets, zlib
import gc, itertools, marshal, mmap, pickle, selectors, shutil, tempfile
from collections import deque, defaultdict, Counter, OrderedDict
import datetime
try:
    import fcntl
except ImportError:          # Windows
    fcntl = None

# ============================================================================
# Log formatı: nginx ve Apache'nin varsayılan 'combined' formatı aynıdır.
# ============================================================================
LOG_RX = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<zaman>[^\]]+)\] '
    r'"(?P<istek>[^"]*)" (?P<durum>\d{3}) (?P<boyut>\S+) '
    r'"(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)

VARSAYILAN_LOG_YOLLARI = [
    ("nginx", "/var/log/nginx/access.log"),
    ("Apache (Debian/Ubuntu)", "/var/log/apache2/access.log"),
    ("Apache (RHEL/CentOS)", "/var/log/httpd/access_log"),
]

def log_dosyasi_bul(verilen_yol=None):
    if verilen_yol:
        if os.path.isfile(verilen_yol) and os.access(verilen_yol, os.R_OK):
            return verilen_yol, "kullanıcı tarafından verildi"
        return None, f"Verilen yol bulunamadı/okunamadı: {verilen_yol}"
    for ad, yol in VARSAYILAN_LOG_YOLLARI:
        if os.path.isfile(yol) and os.access(yol, os.R_OK):
            return yol, ad
    return None, "Bilinen hiçbir log yolu bulunamadı (nginx/apache2/httpd denendi)"

def satiri_ayristir(satir):
    m = LOG_RX.match(satir)
    if not m:
        return None
    d = m.groupdict()
    parcalar = d["istek"].split(" ")
    d["yontem"] = parcalar[0] if parcalar else "-"
    d["yol"] = parcalar[1] if len(parcalar) > 1 else d["istek"]
    try:
        d["durum"] = int(d["durum"])
    except ValueError:
        d["durum"] = 0
    return d

# ============================================================================
# Tespit imzaları (hepsi PASİF: yalnızca zaten yapılmış/loglanmış istekleri okur)
# ============================================================================
KOTU_UA_RX = re.compile(
    r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|nessus|openvas|w3af|dirbuster|"
    r"gobuster|wpscan|hydra|metasploit|havij|HeadlessChrome|PhantomJS|"
    r"ffuf|fuzz faster|feroxbuster|wfuzz|^httpx\b|projectdiscovery|^katana\b|\.nasl\b|dalfox|arachni|skipfish|qualys|netsparker|"
    r"burpcollaborator|\boast\b|interact\.sh|\bzap\b|dirb\b|crackmapexec|^-$|^$",
    re.I)
# Genel HTTP kütüphaneleri: saldırı aracı değil, webhook/entegrasyonların da kullandığı
# istemcilerdir. Yalnızca --kutuphane-ua-engelle verilirse engellenir.
KUTUPHANE_UA_RX = re.compile(r"libwww-perl|python-requests|python-urllib|python-httpx|aiohttp|go-http-client", re.I)
KUTUPHANE_UA_ENGELLE = False

# ---- Genişletilmiş, kategorilere ayrılmış saldırı imza kütüphanesi ----
# DÜRÜST SINIR: Standart erişim logu yalnızca istek SATIRINI (yöntem+yol+sorgu) içerir,
# POST GÖVDESİNİ (ör. bir giriş formunun alanlarını) İÇERMEZ. Bu yüzden body içinde
# gönderilen SQLi/XSS (ör. bir login formu alanına yazılan payload) bu araçla görülemez;
# yalnızca URL/sorgu dizesi üzerinden gönderilen saldırılar tespit edilebilir.
_KOMUTLAR = (r"cat|ls|whoami|id|uname|pwd|wget|curl|nc|ncat|netcat|bash|sh|zsh|dash|ksh|echo|printf|ping|sleep|"
             r"nslookup|dig|python\d?|perl|php|ruby|node|env|printenv|ps|netstat|ifconfig|ipconfig|systeminfo|"
             r"tasklist|powershell|cmd(?:\.exe)?|rm|chmod|chown|telnet|tftp|base64|awk|sed|xxd|expr|tac|hostname|getent")
_ONCELIKLI_KATEGORILER = [
    ("Log4Shell (JNDI enjeksiyonu)", re.compile(r"\$\{jndi:|\$\{(?:lower|upper):|\$\{:{1,2}-", re.I)),
    ("SQL Enjeksiyonu", re.compile(
        r"union\s+select|\b(and|or)\s+\d+\s*=\s*\d+|'\s*or\s*'[^']*'\s*=\s*'|"
        r"sleep\(\s*\d|benchmark\(|waitfor\s+delay|pg_sleep\(|dbms_pipe\.receive_message|"
        r"order\s+by\s+\d+\s*(--|#|;|\s*$)|"
        r"information_schema|sysobjects|sys\.tables|"
        r"(?<![A-Za-z0-9+/_-])0x[0-9a-f]{6,}|char\(\d+\)|(?:group_)?concat(?:_ws)?\s*\(\s*(?:0x|char|select|\(|user\s*\(|database\s*\(|version\s*\(|@@|table_name|column_name)|"
        r"\bexec(ute)?\s*\(|xp_cmdshell", re.I)),
    ("XSS (Siteler Arası Betik)", re.compile(
        r"<script|</script|<iframe|<[a-z][^<>]{0,300}[\s/\"']on[a-z]{3,25}\s*=|"
        r"<\W{0,3}/?script\b|<(?:body|img|svg|marquee|video|audio|input|details)\b[^<>]{0,300}[\s/\"']on(?:load|error|start|focus|toggle)|"
        r"(?<![a-z0-9_-])on(error|load|click|mouseover|mouseout|focus|blur|change|submit|keyup|keydown|"
        r"wheel|toggle|drag|input|pointerdown|beforetoggle|scroll(?:end|snapchang(?:e|ing))|animation(?:start|end|iteration|cancel)|"
        r"webkit(?:animation|transition|mouseforce|playbacktarget)\w{2,20}|transition(?:run|start|end|cancel)|pointer(?:over|enter|move|out|leave|up|cancel|rawupdate)|"
        r"mouse(?:enter|leave|move|down|up|wheel)|gotpointercapture|lostpointercapture|contentvisibilityautostatechange|focus(?:in|out)|"
        r"before(?:input|print|unload|match|copy|cut|paste|xrselect)|afterprint|hashchange|pageshow|pagehide|popstate|unhandledrejection|"
        r"dblclick|auxclick|contextmenu|keypress|touch(?:start|end|move|cancel)|loadstart|loadend|loadeddata|loadedmetadata|canplay|canplaythrough|"
        r"timeupdate|durationchange|volumechange|ratechange|securitypolicyviolation|selectionchange|selectstart|fullscreenchange)\s*=|"
        # "JavaScript: The Good Parts (2008)" gibi başlıklar serbest: bosluktan sonra değerin sonuna kadar
        # çağrı/atama yapabilecek hiçbir işaret (parantez, =, `, [, {, ;) yoksa kod çalışamaz.
        r"javascript:(?!\s+\w(?:[^()\[\]{}=`;<>\\\"&]|\((?:19|20)\d\d\)|&(?![\w#])){0,300}(?:$|&\w{1,40}=))|data:text/html|vbscript:|"
        r"String\.fromCharCode|document\.cookie|document\.location|document\.write\(|"
        r"<svg>\s*<animate", re.I)),
    # Etkin içerik taşıyan etiketler. Word/editör yapıştırmasındaki masum <style>, <meta>, <xml>
    # etiketleri değil, yalnızca dışarıdan içerik yükleyen ya da kod çalıştıran biçimleri.
    ("XSS (Etkin İçerik Etiketi)", re.compile(
        r"<(?:object|embed|applet|layer|xml|bgsound)\b[^<>]{0,300}\b(?:data|code|codebase|src|classid)\s*=|"
        r"<base\b[^<>]{0,100}\bhref\s*=|<link\b[^<>]{0,200}\b(?:stylesheet|import)\b|<(?:frameset|portal)\b|"
        r"<meta\b[^<>]{0,200}(?:http-equiv\s*=\s*[\"']?\s*(?:refresh|link|set-cookie)|utf-7)|"
        r"<style\b[^<>]{0,100}(?:text/javascript|>[^<]{0,300}(?:@im|expression\s*\(|-moz-binding|behaviou?r\s*:|javascript))|"
        r"style\s*=(?:(?!style)[^<>]){0,300}?(?:expression\s*\(|-moz-binding|behaviou?r\s*:|(?:\\0{0,4}[0-9a-f]{2}\s?){4})|"
        r"xlink:href\s*=\s*[\"']?\s*(?:/|http|data|java)|<\?import\b|\bdatasrc\s*=|\bsrcdoc\s*=|"
        r"\bj ?a ?v ?a ?s ?c ?r ?i ?p ?t ?: ?[\w.$]{0,40}[(\[`=/%]|&\{\s*\w{1,20}\s*\(|\bADw-\s?/?(?:script|img|svg|iframe|body)|"
        r"\ufffd/?script[\ufffd\s]|\]\]>\s?<!\[CDATA\[\w", re.I)),
    # Var olan bir <script> bloğunun İÇİNE düşen değer: ";alert(1)//  '-prompt(8)-'  window['al'+'ert'](1)
    ("XSS (JavaScript Bağlamı)", re.compile(
        r"['\"`]\s*[)\]}]{0,3}\s*[-+*/;,|&^%?:=!~]{1,3}\s*(?:\w{1,10}\s*=\s*(?:(?:alert|prompt|confirm|eval)\b)?)?"
        r"(?:(?:alert|prompt|confirm|eval|atob|fetch|settimeout|setinterval|import)(?:\s*[(`]|\.\w|\s*=)|"
        r"(?:window|document|self|top|parent|globalthis|location)(?:[\[(=]|\.\w))|"
        r"['\"`]\s*[-+*;,|&^]\s*\w{1,10}\s*=\s*(?:alert|prompt|confirm|eval)\b|"
        r"\b(?:alert|prompt|confirm)(?:\((?:\d{1,8}\)|/|\)|['\"`]\s*(?:\d{1,6}['\"`]|xss)|document\.|location|window\.|origin\b|xss)|`)|"
        r"\b(?:window|self|top|parent|this|globalthis|frames|document|defaultview)\s?(?:\?\s?\.\s?)?\[\s?['\"`/]|"
        r"\(\s*(?:alert|prompt|confirm|eval)\s*\)\s*\(|"
        r"\b(?:alert|prompt|confirm|eval)\s*(?:\?\s*\.|\.\s*(?:call|apply|bind))\s*\(|"
        r"\b(?:eval|settimeout|setinterval|function)\s*\(\s*atob\s*\(", re.I)),
    # Aynı kodun adı saklanarak yazılmış halleri: [1].map(alert)  (0,alert)(1)  top[atob('..')](1)  {let{alert:a}=window;a(1)}
    ("XSS (Gizlenmiş JavaScript)", re.compile(
        r"\.\s?(?:map|find|findlast|findindex|findlastindex|some|every|filter|foreach|flatmap|sort|reduce|reduceright|then|catch|finally|from|replace|replaceall|call|apply)"
        r"\s?\((?:[^()<>]{0,60},)?\s?(?:alert|prompt|confirm|eval)\s?[,)]|"
        r"[(,=|&?:]\s?(?:alert|prompt|confirm|eval)\s?\)\s?[(`]|"
        r"\b\w{1,20}\s?=\s?(?:alert|prompt|confirm|eval)\s?[,;)]\s?\w{1,20}\s?[(`]|"
        r"\{[^{}]{0,80}\b(?:alert|prompt|confirm|eval)\s?(?::\s?[\w$]{1,20}\s?)?\}\s?=\s?(?:window|self|top|parent|frames|globalthis|this)\b|"
        r"\{[^{}]{0,80}\b(?:get|set|value|valueof|tostring|then|toprimitive\s?\])\s?:\s?(?:alert|prompt|confirm|eval)\s?[,}]|"
        r"\breflect\s?\.\s?(?:apply|get|construct|set|defineproperty)\s?\(|"
        r"\b(?:window|self|top|parent|this|globalthis|frames|document)\[\s?(?:(?:atob|unescape|decodeuri\w{0,9}|string|object|array|reflect|json|name|location)\s?[.(\]]|\w{1,20}\s?=|\[\s?[\"'`])|"
        r"\b(?:window|self|top|parent|this|globalthis|frames|document)\[[^\]]{0,60}\btostring\s?\(|"
        r"\[\s?(?:alert|prompt|confirm|eval)\s?\]\s?(?:\.\s?\w{1,20}\s?)?(?:[;)]\s?\w{1,20}\s?)?\(|\b(?:alert|prompt|confirm|eval)\s?//\s?\(|"
        r"(?:=>|\breturn|\bthrow)\s?(?:alert|prompt|confirm|eval)\s?[;)}]|\)\s?\(\s?(?:alert|prompt|confirm|eval)\s?\)|"
        r"[\"'`]\s?;[^\"'`]{0,60}\b(?:alert|prompt|confirm)\s?\(\s?\w{1,20}\s?\)|"
        r"[\"'`][^\"'`]{0,60}\(\s?(?:alert|prompt|confirm)\s?\(\s?\w{1,20}\s?\)\s?\)|"
        r"\b(?:alert|prompt|confirm|eval)\s?\(\s?\.{3}|[?:]\s?(?:alert|prompt|confirm|eval)\s?:[^()]{0,30}\)\s?[(`]|"
        r"[\"'`][^\"'`]{0,40}\b(?:alert|prompt|confirm)\s\(\s?\d{1,8}\s?\)|[\"'`]\s?[-+*/;,|&^%?:=!<>~]{1,3}\s?print\s?\(\s?\)|[\"'`]\s?print\s?\(\s?\)\s?(?://|;|\s[\"'`])|"
        r"\bon\w{1,30}\s?=\s?(?:alert|prompt|confirm|eval)\b|"
        r"\b(?:requestanimationframe|requestidlecallback|queuemicrotask|addeventlistener|settimeout|setinterval|setimmediate)\s?\((?:[^()]{0,60},)?\s?(?:alert|prompt|confirm|eval|print)\b|"
        r"\bobject\s?\.\s?\w{4,30}\s?\([^()]{0,80}\b(?:alert|prompt|confirm|eval)\b|"
        r"\b(?:fetch|open|websocket|eventsource)\s?\(\s?[\"'`](?:https?:|wss?:)?//[^()\"'`]{0,200}[\"'`]\s?[+,]?\s?(?:json|document|localstorage|sessionstorage|location|navigator)\b|"
        r"\b(?:settimeout|setinterval)\s?\(\s?[\"'`]|\bfunction\([\"'`]|\bsendbeacon\s?\(|"
        r"\bconstructor\s?\(\s?[\"'`]|\[\s?[\"'`]constructor[\"'`]\s?\]|\.\s?constructor\s?\.\s?constructor\b|"
        r"\[\]\[\[\]\]|\[\+!{0,2}\[\]\]|\(!{1,2}\[\]\s?\+\s?\[\]\)|"          # JSFuck: yalnızca []()!+ ile yazılmış kod
        r"\bimport\s?\(\s?[\"'`]\s?(?:data:|https?:|//)", re.I)),
    ("Komut Enjeksiyonu", re.compile(
        # ayraç (; | &&) + komut
        r"(?:;|\||&&)(?![;|&])\s*(?:/[\w./-]{0,40}/)?(?:" + _KOMUTLAR + r")(?=\s|$|[;|&<>$`\"'\\])|"
        # tek & : "Kindle & Echo", "dog & cat" gibi yazılarla karışmasın diye argüman şart
        r"&\s*(?:sleep\s+\d|ping\s+-|whoami\b|(?:wget|curl|nslookup|dig)\s+\S)|"
        # $(komut) ve $(herhangi_bir_komut argüman). jQuery $(document), $(this), $(function(){}) hariç
        r"\$\(\s*(?:/[\w./-]{0,40}/)?(?:" + _KOMUTLAR + r")(?=[\s)`;|&<>$]|$)|"
        r"\$\(\s*(?!(?:function|async|await|new|typeof|void)\b)[a-z_./][\w./-]{0,40}\s+(?:[\w\"'$/.]|-\w)|"
        r"\$\(\(\s*[\w$]{1,20}\s*[-+*/%]|\$\(\s*<\s*[/\w.]|"
        r"`\s*(?:/[\w./-]{0,40}/)?(?:" + _KOMUTLAR + r")(?=[\s`;|&<>$]|$)|"
        r"\$\{IFS|\$IFS|[|;&]\s*set\s+/a\b", re.I)),
    ("SSI (Server-Side Include)", re.compile(
        r"<!--#\s*(?:exec|include|echo|config|fsize|flastmod|printenv|set|if)\b", re.I)),
    ("LFI/RFI/Path Traversal", re.compile(
        # ../ geçişleri ve sistem yolları dosya_yolu_saldirisi_mi() içinde, yol sadeleştirildikten sonra aranır
        r"\.\.%2f|%2e%2e%2f|data://text|"
        r"\bphp://(?:filter|input|data|stdin|temp|memory|fd)|"
        r"\b(?:phar|zip|rar|glob|expect|ogg|compress\.(?:zlib|bzip2)|ssh2\.\w{1,10})://", re.I)),
    ("XXE (XML Dış Varlık)", re.compile(r"<!ENTITY|<!DOCTYPE[^<>]{0,300}(?:SYSTEM|PUBLIC\s*[\"'][^\"']{0,200}[\"']\s*[\"'](?!https?://www\.w3\.org/))|"
        r"xmlns:(?:php|java|msxsl|xalan)\s*=|<xi:include\b|"
        # UTF-7 ile gizlenmiş DTD; uzak şema ekleme. Geçerli xsi:schemaLocation "ad-alanı adres" ÇİFTİDİR
        # (e-Fatura, site haritası): tek başına uzak adres yalnızca saldırıda görülür.
        r"<\?xml\b[^<>]{0,100}encoding\s?=\s?[\"']?utf-?7|\bADwAIQ-\s?(?:DOCTYPE|ENTITY)|"
        r"<\w{1,10}:(?:include|redefine)\b[^<>]{0,300}[\"']\s?(?:https?|ftp|file):|"
        r":schemalocation\s?=\s?[\"']\s?(?:https?|ftp|file):[^\s\"'<>]{1,300}\s?[\"']", re.I)),
    ("Açıkta Hassas Dosya Erişim Denemesi", re.compile(
        r"/\.env\b|/\.git/|wp-config\.php|/phpmyadmin", re.I)),
    ("Web-Shell / Bilinen RCE Yolu", re.compile(
        r"/(c99|r57|wso|b374k|shell|webshell|cmd|eval-stdin)\.php|"
        r"vendor/phpunit/phpunit/src/util/php/eval-stdin\.php|"
        r"class\.module\.classloader|think[/\\]app/invokefunction", re.I)),
    ("Webshell Komut Parametresi", re.compile(
        r"[?&](cmd|c|exec|command|run|shell|act|download|dir|telnet)=\s*"
        r"(whoami|id|uname|ls|dir|cat|pwd|net\s+user|ipconfig|ifconfig|wget|curl|nc\s|ncat|"
        r"type\s|systeminfo|tasklist|ps\s|/bin/|cmd\.exe|powershell)(?![\w-])", re.I)),
    ("Yedek/Yapılandırma Dosyasına Erişim Denemesi", re.compile(
        r"\.sql(?:[\s?&]|$)|\.sql\.gz(?:[\s?&]|$)|\.tar\.gz(?:[\s?&]|$)|"
        r"config\.php\.bak|wp-config\.php\.(bak|old|save)|\.htpasswd(?:[\s?&]|$)|"
        r"\.DS_Store(?:[\s?&]|$)|web\.config\.bak|"
        r"\.(bak|old|swp|swo|orig|save)(?:[\s?&]|$)", re.I)),
    # ---- Aşağıdakiler OWASP CRS'in HEDEFLEDİĞİ saldırı kategorilerinden ilham alınarak
    # yazılmıştır; CRS'in kendi kural dosyaları (SecLang) DEĞİLDİR, kendi regex motorumuz
    # için kendi yazdığımız, aynı saldırı sınıflarını hedefleyen imzalardır. ----
    ("CRLF/Header Enjeksiyonu (HTTP Response Splitting)", re.compile(r"%0d%0a|%0d%0d%0a|\r\n", re.I)),
    # ---- Bilinen gerçek saldırı aileleri (program nesnesi, kod çalıştırma, hazır sistem açıkları) ----
    ("Log4Shell (iç içe gizleme)", re.compile(
        r"\$\{\$\{[^}]{0,40}\}[^{}]{0,12}(?:\$\{[^}]{0,40}\}[^{}]{0,12}){0,8}(?:ldaps?|rmi|dns|iiop|corba|nis|http)\b", re.I)),
    ("ESI Enjeksiyonu", re.compile(r"<esi:(?:include|vars|inline|assign|eval|debug|remove)\b", re.I)),
    ("Tablo Formülü Enjeksiyonu (CSV/Excel)", re.compile(
        r"^\s?[=+@-][^|]{0,60}\|\s?'\s?/[ck]\s|^\s?=\s?(?:hyperlink|importxml|importdata|importhtml|webservice)\s?\(", re.I)),
    ("Resim İşleyici Enjeksiyonu (ImageMagick/Ghostscript)", re.compile(r"push graphic-context|%pipe%", re.I)),
]

HASSAS_UC_RX = re.compile(r"/wp-login\.php|/xmlrpc\.php|/administrator/|/admin/login", re.I)

# ============================================================================
# Bal küpü (honeypot): hiçbir meşru kullanıcının/botun BİLEREK ziyaret etmeyeceği
# gizli bir yol. robots.txt'e Disallow olarak eklenir — yasalara uyan taramacılar
# (Google dahil) bu yola hiç girmez; giren neredeyse kesin kötü niyetlidir.
# Hem log-izleme hem proxy modunda çalışır (ikisi de tek bir yol string'ini karşılaştırır).
# ============================================================================
def robots_tuzagini_ekle(robots_dosyasi, tuzak_yolu):
    """robots.txt'e Disallow satırını ekler; zaten varsa tekrar eklemez (idempotent)."""
    satir = f"Disallow: {tuzak_yolu}"
    mevcut = ""
    if os.path.exists(robots_dosyasi):
        try:
            with open(robots_dosyasi) as f:
                mevcut = f.read()
        except Exception:
            return False
    if satir in mevcut:
        return False
    try:
        with open(robots_dosyasi, "a") as f:
            if mevcut and not mevcut.endswith("\n"):
                f.write("\n")
            f.write(f"User-agent: *\n{satir}\n")
        return True
    except Exception:
        return False


# ============================================================================
# GeoIP ülke engelleme/izin. DÜRÜST NOT: ülke-IP veritabanı gerektirir (ücretsiz:
# IP2Location LITE / MaxMind GeoLite2 CSV). Dosya satır formatı: "CIDR,ÜLKE" veya
# "başlangıç_ip,bitiş_ip,ÜLKE". O(log n) aralık araması (bisect) — hızlı.
# ============================================================================
import bisect as _bisect

def geoip_yukle(dosya):
    if not dosya or not os.path.exists(dosya):
        return []
    araliklar = []
    try:
        with open(dosya, encoding="utf-8", errors="ignore") as f:
            for s in f:
                s = s.strip()
                if not s or s.startswith("#"):
                    continue
                try:
                    p = s.split(",")
                    if "/" in p[0]:
                        net = ipaddress.ip_network(p[0].strip(), strict=False)
                        araliklar.append((int(net.network_address), int(net.broadcast_address), p[1].strip().upper()))
                    else:
                        araliklar.append((int(ipaddress.ip_address(p[0])), int(ipaddress.ip_address(p[1])), p[2].strip().upper()))
                except Exception:
                    pass
    except OSError:
        return []
    araliklar.sort()
    return araliklar

def geoip_ulke(ip, araliklar):
    if not araliklar:
        return None
    try:
        n = int(ipaddress.ip_address(ip))
    except ValueError:
        return None
    i = _bisect.bisect_right(araliklar, (n, float("inf"), "")) - 1
    if 0 <= i < len(araliklar) and araliklar[i][0] <= n <= araliklar[i][1]:
        return araliklar[i][2]
    return None

_BODY_SONU_RX = re.compile(rb"</body>", re.I)

def honeypot_link_enjekte(govde_bytes, tuzak_yolu):
    """HTML yanıtına GÖRÜNMEZ bir tuzak linki ekler. Bayt düzeyinde çalışır; sayfanın karakter
    kodlamasına (ör. ISO-8859-9 Türkçe) dokunmaz."""
    son = None
    for son in _BODY_SONU_RX.finditer(govde_bytes):
        pass
    if son is None:
        return govde_bytes, False
    tuzak = (f'<a href="{_html.escape(tuzak_yolu)}" style="display:none" aria-hidden="true" '
             f'rel="nofollow" tabindex="-1">admin</a>').encode("ascii", "ignore")
    return govde_bytes[:son.start()] + tuzak + govde_bytes[son.start():], True

def honeypot_tetiklendi_mi(yol, tuzak_yolu):
    if not tuzak_yolu:
        return False
    return yol.split("?")[0].rstrip("/").lower() == tuzak_yolu.rstrip("/").lower()

SPAM_REFERRER_RX = re.compile(
    r"semalt\.com|buttons-for-website|best-seo-offer|darodar\.com|"
    r"econom\.co|ilovevitaly|7makemoneyonline|hulfingtonpost|"
    r"free-social-buttons|trafficmonetizer|social-buttons-for-your-website|"
    r"ranksonic|sitevaluation\.org|4webmasters\.org", re.I)

def referrer_spam_mi(referrer):
    return bool(referrer and referrer != "-" and SPAM_REFERRER_RX.search(referrer))

# ============================================================================
# Bilinen kötü yol imzaları — herkese açık kaynaklardan (SecLists, nuclei vb.)
# yüzlerce/binlerce kuralı PERFORMANS KAYBI OLMADAN eklemenin doğru yolu.
# frozenset O(1) arama: 10 yol da 10.000 yol da aynı hızda. Her istekte yüzlerce
# ayrı regex çalıştırmak yerine tek bir normalize-edilmiş-yol araması yapılır.
# Yalnızca MEŞRU kullanıcının ASLA istemeyeceği, yüksek-sinyalli yollar bulunur
# (yönetim panelleri gibi belirsiz yollar burada DEĞİL — onlar puanlama/oran sınırında).
# ============================================================================
KOTU_YOLLAR = frozenset(x.lower() for x in [
    "/+cscoe+/logon.html", "/+cscou+/logon.html", "/.aws", "/.aws/config",
    "/.aws/credentials", "/.azure", "/.azure/credentials", "/.bash_history",
    "/.boto", "/.bzr/branch", "/.circleci/config.yml", "/.docker/config.json",
    "/.dockercfg", "/.dockerenv", "/.ds_store", "/.env",
    "/.env.000", "/.env.1", "/.env.2", "/.env._bak",
    "/.env.backup", "/.env.bak", "/.env.bkp", "/.env.copy",
    "/.env.dev", "/.env.development", "/.env.example.bak", "/.env.inc",
    "/.env.local", "/.env.new", "/.env.old", "/.env.orig",
    "/.env.php", "/.env.prod", "/.env.production", "/.env.production.local",
    "/.env.save", "/.env.staging", "/.env.swo", "/.env.swp",
    "/.env.test", "/.env.testing", "/.env.tmp", "/.env.txt",
    "/.env.vault.backup", "/.env.vault.bak", "/.env.vault.orig", "/.env.vault.save",
    "/.env.vault.txt", "/.env.vault~", "/.env.www", "/.env~",
    "/.git-credentials", "/.git/config", "/.git/description", "/.git/head",
    "/.git/index", "/.git/logs/head", "/.git/packed-refs", "/.git/refs/heads/master",
    "/.gitignore.bak", "/.gitlab-ci.yml", "/.hg/store", "/.htaccess.bak",
    "/.htpasswd", "/.idea/workspace.xml", "/.kube", "/.kube/config",
    "/.my.cnf", "/.mysql_history", "/.netrc", "/.npmrc",
    "/.pgpass", "/.s3cfg", "/.ssh/authorized_keys", "/.ssh/id_dsa",
    "/.ssh/id_ed25519", "/.ssh/id_rsa", "/.svn/entries", "/.svn/wc.db",
    "/.terraform/terraform.tfstate", "/.travis.yml", "/.vs/config/applicationhost.config", "/.vscode/sftp.json",
    "/0byt3m1n1.php", "/1337.php", "/__clockwork/latest", "/_cat/indices",
    "/_ignition/execute-solution", "/_ignition/health-check", "/_phpmyadmin", "/_profiler/latest",
    "/_profiler/phpinfo", "/_search", "/a.php", "/actuator",
    "/actuator/beans", "/actuator/caches", "/actuator/configprops", "/actuator/env",
    "/actuator/gateway/routes", "/actuator/heapdump", "/actuator/httptrace", "/actuator/loggers",
    "/actuator/mappings", "/actuator/metrics", "/actuator/scheduledtasks", "/actuator/sessions",
    "/actuator/shutdown", "/actuator/threaddump", "/admin-console", "/adminer.php",
    "/administrator/components/com_users", "/administrator/manifests/files/joomla.xml", "/ak47.php", "/alfa.php",
    "/angel.php", "/ansible.cfg", "/api/.env", "/api/__swagger__",
    "/api/jsonws", "/api/jsonws/invoke", "/api/swagger-ui.html", "/api/v1/namespaces",
    "/app/.env", "/app/etc/env.php", "/app/etc/local.xml", "/application/config/database.php",
    "/asp.php", "/aspnet_client", "/axis2/axis2-admin", "/b374k.php",
    "/backdoor.php", "/backend/.env", "/bitrix/.settings.php", "/bitrix/admin",
    "/boaform/admin/formlogin", "/boaform/admin/formping", "/bypass.php", "/c99.php",
    "/cert.pem", "/certificate.pfx", "/cfg.php", "/cfide/administrator/enter.cfm",
    "/cfide/administrator/index.cfm", "/cgi-bin/../../../../bin/sh", "/cgi-bin/authlogin.cgi", "/cgi-bin/bash",
    "/cgi-bin/luci", "/cgi-bin/php", "/cgi-bin/php-cgi", "/cgi-bin/status",
    "/cgi-bin/test-cgi", "/ckeditor/samples", "/cmd.php", "/config.default.php.backup",
    "/config.default.php.bak", "/config.default.php.old", "/config.default.php.save", "/config.default.php.swp",
    "/config.default.php~", "/config.inc.php.000", "/config.inc.php.1", "/config.inc.php.2",
    "/config.inc.php._bak", "/config.inc.php.backup", "/config.inc.php.bak", "/config.inc.php.bkp",
    "/config.inc.php.copy", "/config.inc.php.dev", "/config.inc.php.inc", "/config.inc.php.new",
    "/config.inc.php.old", "/config.inc.php.orig", "/config.inc.php.prod", "/config.inc.php.save",
    "/config.inc.php.swo", "/config.inc.php.swp", "/config.inc.php.tmp", "/config.inc.php.txt",
    "/config.inc.php~", "/config.js", "/config.js.backup", "/config.js.old",
    "/config.js.orig", "/config.js.save", "/config.js.txt", "/config.json.000",
    "/config.json.1", "/config.json.2", "/config.json._bak", "/config.json.backup",
    "/config.json.bak", "/config.json.bkp", "/config.json.copy", "/config.json.inc",
    "/config.json.local", "/config.json.new", "/config.json.old", "/config.json.orig",
    "/config.json.prod", "/config.json.save", "/config.json.swo", "/config.json.swp",
    "/config.json.tmp", "/config.json.txt", "/config.json~", "/config.js~",
    "/config.old.php", "/config.old.php.bak", "/config.old.php.old", "/config.old.php.orig",
    "/config.old.php.swp", "/config.old.php.txt", "/config.php.000", "/config.php.1",
    "/config.php.2", "/config.php.3", "/config.php.backup", "/config.php.bak",
    "/config.php.bkp", "/config.php.copy", "/config.php.dev", "/config.php.inc",
    "/config.php.inc.backup", "/config.php.inc.old", "/config.php.inc.orig", "/config.php.inc.swp",
    "/config.php.inc.txt", "/config.php.local", "/config.php.new", "/config.php.old",
    "/config.php.orig", "/config.php.prod", "/config.php.save", "/config.php.swo",
    "/config.php.swp", "/config.php.swp.bak", "/config.php.swp.old", "/config.php.swp.save",
    "/config.php.swp.swp", "/config.php.swp~", "/config.php.test", "/config.php.tmp",
    "/config.php.txt", "/config.php~", "/config.ru.000", "/config.ru.1",
    "/config.ru.2", "/config.ru._bak", "/config.ru.backup", "/config.ru.bak",
    "/config.ru.bkp", "/config.ru.copy", "/config.ru.inc", "/config.ru.local",
    "/config.ru.new", "/config.ru.old", "/config.ru.orig", "/config.ru.prod",
    "/config.ru.save", "/config.ru.swo", "/config.ru.swp", "/config.ru.tmp",
    "/config.ru.txt", "/config.ru~", "/config.yaml.000", "/config.yaml.1",
    "/config.yaml.2", "/config.yaml.3", "/config.yaml.backup", "/config.yaml.bak",
    "/config.yaml.bkp", "/config.yaml.copy", "/config.yaml.dev", "/config.yaml.inc",
    "/config.yaml.new", "/config.yaml.old", "/config.yaml.orig", "/config.yaml.prod",
    "/config.yaml.save", "/config.yaml.swo", "/config.yaml.swp", "/config.yaml.test",
    "/config.yaml.tmp", "/config.yaml.txt", "/config.yaml~", "/config.yml.1",
    "/config.yml.2", "/config.yml.3", "/config.yml._bak", "/config.yml.backup",
    "/config.yml.bak", "/config.yml.copy", "/config.yml.dev", "/config.yml.inc",
    "/config.yml.local", "/config.yml.old", "/config.yml.orig", "/config.yml.prod",
    "/config.yml.save", "/config.yml.swo", "/config.yml.swp", "/config.yml.test",
    "/config.yml.tmp", "/config.yml.txt", "/config.yml~", "/config/.env",
    "/config/config_global.php", "/config/database.yml", "/config2.php", "/configuration.php",
    "/configuration.php-dist.1", "/configuration.php-dist.2", "/configuration.php-dist._bak", "/configuration.php-dist.backup",
    "/configuration.php-dist.bak", "/configuration.php-dist.copy", "/configuration.php-dist.dev", "/configuration.php-dist.local",
    "/configuration.php-dist.new", "/configuration.php-dist.orig", "/configuration.php-dist.prod", "/configuration.php-dist.save",
    "/configuration.php-dist.swp", "/configuration.php-dist.test", "/configuration.php-dist.txt", "/configuration.php-dist~",
    "/configuration.php.1", "/configuration.php.2", "/configuration.php.3", "/configuration.php._bak",
    "/configuration.php.backup", "/configuration.php.bak", "/configuration.php.bkp", "/configuration.php.copy",
    "/configuration.php.inc", "/configuration.php.local", "/configuration.php.new", "/configuration.php.old",
    "/configuration.php.orig", "/configuration.php.save", "/configuration.php.swo", "/configuration.php.swp",
    "/configuration.php.test", "/configuration.php.tmp", "/configuration.php.txt", "/configuration.php~",
    "/confluence/template/aui/text-inline.vm", "/connect.php", "/console", "/console/css/%2e%2e%2fconsole.portal",
    "/constants.php", "/containers/json", "/core/install.php", "/credentials.json",
    "/credentials.yml.000", "/credentials.yml.1", "/credentials.yml.2", "/credentials.yml.3",
    "/credentials.yml._bak", "/credentials.yml.backup", "/credentials.yml.bak", "/credentials.yml.copy",
    "/credentials.yml.dev", "/credentials.yml.inc", "/credentials.yml.local", "/credentials.yml.old",
    "/credentials.yml.orig", "/credentials.yml.prod", "/credentials.yml.save", "/credentials.yml.swo",
    "/credentials.yml.swp", "/credentials.yml.test", "/credentials.yml.tmp", "/credentials.yml.txt",
    "/credentials.yml~", "/current/.env", "/currentsetting.htm", "/dana-na/../dana/html5acc/guacamole",
    "/dana-na/auth/url_default/welcome.cgi", "/database.7z", "/database.bak", "/database.gz",
    "/database.jar", "/database.php.000", "/database.php.1", "/database.php.2",
    "/database.php._bak", "/database.php.backup", "/database.php.bak", "/database.php.bkp",
    "/database.php.copy", "/database.php.dev", "/database.php.inc", "/database.php.new",
    "/database.php.old", "/database.php.orig", "/database.php.prod", "/database.php.save",
    "/database.php.swo", "/database.php.swp", "/database.php.tmp", "/database.php.txt",
    "/database.php~", "/database.rar", "/database.sql", "/database.sql.gz",
    "/database.sql.php", "/database.sql.php.backup", "/database.sql.php.old", "/database.sql.php.orig",
    "/database.sql.php.save", "/database.sql.php.txt", "/database.sql.php~", "/database.sql.zip",
    "/database.tar", "/database.tar.gz", "/database.tgz", "/database.war",
    "/database.yml", "/database.yml.000", "/database.yml.1", "/database.yml.2",
    "/database.yml._bak", "/database.yml.backup", "/database.yml.bak", "/database.yml.bkp",
    "/database.yml.copy", "/database.yml.dev", "/database.yml.inc", "/database.yml.new",
    "/database.yml.old", "/database.yml.orig", "/database.yml.prod", "/database.yml.save",
    "/database.yml.swo", "/database.yml.swp", "/database.yml.tmp", "/database.yml.txt",
    "/database.yml~", "/database.zip", "/dbadmin", "/dbconfig.php",
    "/dbconnect.php", "/debug/default/view", "/debug/pprof", "/defacer.php",
    "/docker-compose.prod.yml", "/docker-compose.yml", "/dockerfile", "/downloader",
    "/druid/coordinator", "/druid/coordinator/v1/metadata", "/druid/websession.html", "/dz.php",
    "/ecp", "/elmah.axd", "/env.js", "/env.js.backup",
    "/env.js.bak", "/env.js.orig", "/env.js.save", "/env.js.txt",
    "/env.js~", "/env.php.1", "/env.php.2", "/env.php.3",
    "/env.php._bak", "/env.php~", "/evil.php", "/ews/exchange.asmx",
    "/examples/jsp/snp/snoop.jsp", "/examples/servlets/servlet/sessionexample", "/exp.php", "/fckeditor/editor/filemanager/connectors/php/connector.php",
    "/filemanager.php", "/gaza.php", "/gel4y.php", "/geoserver/web",
    "/glpi/status.php", "/god.php", "/goform/setsyscfg", "/grafana/login",
    "/h2-console", "/hack.php", "/hnap1", "/horizon/api/stats",
    "/host-manager/html", "/human.aspx", "/id_dsa", "/id_ecdsa",
    "/id_ed25519", "/id_rsa", "/images/0byt3m1n1.php", "/images/0day.php",
    "/images/1337.php", "/images/adminer.php", "/images/ak47.php", "/images/alfa.php",
    "/images/asp.php", "/images/aspx.php", "/images/b374k.php", "/images/backdoor.php",
    "/images/bypass.php", "/images/c99.php", "/images/cgishell.php", "/images/cmd.php",
    "/images/config2.php", "/images/deface.php", "/images/dz.php", "/images/evil.php",
    "/images/exp.php", "/images/gaza.php", "/images/gel4y.php", "/images/god.php",
    "/images/h4x.php", "/images/hack.php", "/images/info2.php", "/images/izo.php",
    "/images/jsp.php", "/images/leaf.php", "/images/madspot.php", "/images/mass.php",
    "/images/mini.php", "/images/o.php", "/images/p0wny.php", "/images/panel.php",
    "/images/perl.php", "/images/phpspy.php", "/images/poc.php", "/images/priv8.php",
    "/images/r57.php", "/images/root.php", "/images/s1.php", "/images/sh.php",
    "/images/shell.php", "/images/sym.php", "/images/symlink.php", "/images/system.php",
    "/images/tools.php", "/images/tryag.php", "/images/up.php", "/images/upload.php",
    "/images/vuln.php", "/images/wp-conf.php", "/images/wshell.php", "/images/wso.php",
    "/images/x7.php", "/images/xleet.php", "/images/xx.php", "/images/z1.php",
    "/includes/configure.php", "/indoxploit.php", "/info.php", "/inventory.ini",
    "/invoker/jmxinvokerservlet", "/izo.php", "/jenkins/api/json", "/jenkins/script",
    "/jmx-console", "/jolokia", "/jolokia/list", "/jsp.php",
    "/k2ll33d.php", "/k8s.yaml", "/keys/private.pem", "/kibana/app/kibana",
    "/kubernetes.yaml", "/language/en-gb/en-gb.xml", "/laravel-websockets", "/laravel/.env",
    "/latest.sql", "/leaf.php", "/login.cgi", "/madspot.php",
    "/magento_version", "/manager/html", "/manager/text/list", "/marijuana.php",
    "/mass.php", "/meta-inf/maven", "/metrics", "/mgmt/tm/util/bash",
    "/mifs/.;/services", "/mini.php", "/moveitisapi/moveitisapi.dll", "/myadmin",
    "/mysql/admin", "/mysqladmin", "/nagios", "/nifi-api/access/token",
    "/o.php", "/oauth/token", "/old-site.zip", "/orders/123/../../admin",
    "/owa", "/owa/auth/logon.aspx", "/owned.php", "/p0wny.php",
    "/pages/createpage-entervariables.action", "/panel.php", "/perl.php", "/phpinfo.php",
    "/phpmy", "/phpmyadmin", "/phpmyadmin-old", "/phpmyadmin/index.php",
    "/phpmyadmin/scripts/setup.php", "/phpmyadmin/sql.php", "/phpmyadmin2", "/phpspy.php",
    "/playground", "/pma", "/pma/scripts/setup.php", "/portainer/api/status",
    "/priv8.php", "/private.key", "/privkey.pem", "/prometheus/graph",
    "/protected/config/main.php", "/public/.env", "/pwn.php", "/r57.php",
    "/rabbitmq/api/overview", "/remote/fgt_lang", "/remote/login", "/root.php",
    "/rpc", "/rss/catalog/notifystock", "/s1.php", "/script",
    "/secrets.json", "/secrets.yml~", "/server-info", "/server-status",
    "/service/extension/clientuploader/upload", "/settings.ini~", "/settings.json", "/settings.json~",
    "/settings.php~", "/settings.py~", "/setup.cgi", "/sh.php",
    "/shell.php", "/sitemap.xml.bak", "/sites/default/files/.ht.sqlite", "/sites/default/settings.php",
    "/smevk.php", "/soap.cgi", "/solr/admin/cores", "/solr/admin/info/system",
    "/sqladmin", "/sqlmanager", "/ssl/private.key", "/ssl/server.key",
    "/sslvpn_logon.shtml", "/star.key", "/storage/logs/laravel.log", "/struts2-rest-showcase",
    "/struts2-showcase", "/swagger-resources", "/swagger-ui.html", "/sym.php",
    "/symlink.php", "/system.php", "/system/console", "/telescope/requests",
    "/terraform.tfstate", "/tiny_mce", "/tmp/adminer.php", "/tmp/alfa.php",
    "/tmp/angel.php", "/tmp/asp.php", "/tmp/aspx.php", "/tmp/backdoor.php",
    "/tmp/bypass.php", "/tmp/cgishell.php", "/tmp/cmd.php", "/tmp/config2.php",
    "/tmp/deface.php", "/tmp/defacer.php", "/tmp/dz.php", "/tmp/evil.php",
    "/tmp/fox.php", "/tmp/gaza.php", "/tmp/gel4y.php", "/tmp/god.php",
    "/tmp/h4x.php", "/tmp/izo.php", "/tmp/jsp.php", "/tmp/k2ll33d.php",
    "/tmp/leaf.php", "/tmp/madspot.php", "/tmp/marijuana.php", "/tmp/p0wny.php",
    "/tmp/panel.php", "/tmp/phpspy.php", "/tmp/poc.php", "/tmp/priv8.php",
    "/tmp/r57.php", "/tmp/root.php", "/tmp/s1.php", "/tmp/sh.php",
    "/tmp/shell.php", "/tmp/smevk.php", "/tmp/system.php", "/tmp/tools.php",
    "/tmp/tryag.php", "/tmp/up.php", "/tmp/upload.php", "/tmp/vuln.php",
    "/tmp/weevely.php", "/tmp/wshell.php", "/tmp/wso.php", "/tmp/x.php",
    "/tmp/xleet.php", "/tmp/xx.php", "/tmp/z.php", "/tmui/login.jsp",
    "/tmui/login.jsp/..;/tmui/locallb/workspace/tmshcmd.jsp", "/tools.php", "/trace.axd", "/tryag.php",
    "/typo3/install", "/typo3conf/l10n", "/typo3conf/localconf.php", "/ui/vropspluginui/rest/services/uploadova",
    "/up.php", "/upload.php", "/uploads/0byt3m1n1.php", "/uploads/0day.php",
    "/uploads/1337.php", "/uploads/a.php", "/uploads/adminer.php", "/uploads/ak47.php",
    "/uploads/alfa.php", "/uploads/angel.php", "/uploads/asp.php", "/uploads/backdoor.php",
    "/uploads/bypass.php", "/uploads/c99.php", "/uploads/cfg.php", "/uploads/cgishell.php",
    "/uploads/cmd.php", "/uploads/config2.php", "/uploads/deface.php", "/uploads/defacer.php",
    "/uploads/dz.php", "/uploads/evil.php", "/uploads/exp.php", "/uploads/gaza.php",
    "/uploads/gel4y.php", "/uploads/god.php", "/uploads/h4x.php", "/uploads/hack.php",
    "/uploads/izo.php", "/uploads/jsp.php", "/uploads/k2ll33d.php", "/uploads/leaf.php",
    "/uploads/madspot.php", "/uploads/marijuana.php", "/uploads/owned.php", "/uploads/perl.php",
    "/uploads/phpspy.php", "/uploads/poc.php", "/uploads/priv8.php", "/uploads/r57.php",
    "/uploads/root.php", "/uploads/s1.php", "/uploads/sh.php", "/uploads/shell.php",
    "/uploads/smevk.php", "/uploads/system.php", "/uploads/tools.php", "/uploads/tryag.php",
    "/uploads/up.php", "/uploads/upload.php", "/uploads/vuln.php", "/uploads/weevely.php",
    "/uploads/wp-conf.php", "/uploads/wshell.php", "/uploads/wso.php", "/uploads/x.php",
    "/uploads/xleet.php", "/uploads/xx.php", "/uploads/z1.php", "/v1.24/containers/json",
    "/var/export", "/vendor/phpunit/phpunit/src/util/php/eval-stdin.php", "/vendor/phpunit/src/util/php/eval-stdin.php", "/vpns/cfg/smb.conf",
    "/vpns/portal/scripts/newbm.pl", "/vuln.php", "/web-console", "/web-inf/classes",
    "/web-inf/web.xml", "/web/i18n.ashx", "/webdav", "/webtools/control/main",
    "/webtools/control/xmlrpc", "/weevely.php", "/wls-wsat/coordinatorporttype", "/wp-admin/install.php",
    "/wp-backup.zip", "/wp-conf.php", "/wp-config.php~", "/wp-config.txt~",
    "/wp-content-shell.php", "/wp-content/0byt3m1n1.php", "/wp-content/1337.php", "/wp-content/a.php",
    "/wp-content/ak47.php", "/wp-content/alfa.php", "/wp-content/asp.php", "/wp-content/aspx.php",
    "/wp-content/b374k.php", "/wp-content/bypass.php", "/wp-content/c99.php", "/wp-content/cgishell.php",
    "/wp-content/cmd.php", "/wp-content/debug.log", "/wp-content/deface.php", "/wp-content/defacer.php",
    "/wp-content/dz.php", "/wp-content/exp.php", "/wp-content/fox.php", "/wp-content/gel4y.php",
    "/wp-content/god.php", "/wp-content/h4x.php", "/wp-content/indoxploit.php", "/wp-content/info2.php",
    "/wp-content/jsp.php", "/wp-content/k2ll33d.php", "/wp-content/madspot.php", "/wp-content/marijuana.php",
    "/wp-content/mass.php", "/wp-content/o.php", "/wp-content/owned.php", "/wp-content/panel.php",
    "/wp-content/perl.php", "/wp-content/plugins/admin-management-xtended", "/wp-content/plugins/all-in-one-seo-pack", "/wp-content/plugins/calculated-fields-form",
    "/wp-content/plugins/caldera-forms", "/wp-content/plugins/db-backup", "/wp-content/plugins/defender-security", "/wp-content/plugins/drag-and-drop-multiple-file-upload",
    "/wp-content/plugins/duplicator", "/wp-content/plugins/elementor-pro", "/wp-content/plugins/email-template-designer", "/wp-content/plugins/file-manager-advanced",
    "/wp-content/plugins/league-table", "/wp-content/plugins/memberpress", "/wp-content/plugins/mstore-api", "/wp-content/plugins/profile-builder",
    "/wp-content/plugins/quform", "/wp-content/plugins/revslider/temp/update_extract", "/wp-content/plugins/shield-security", "/wp-content/plugins/simple-social-buttons",
    "/wp-content/plugins/social-warfare", "/wp-content/plugins/sucuri-scanner", "/wp-content/plugins/two-factor", "/wp-content/plugins/under-construction-page",
    "/wp-content/plugins/weforms", "/wp-content/plugins/woo-order-export-lite", "/wp-content/plugins/woocommerce", "/wp-content/plugins/woocommerce-pdf-invoices",
    "/wp-content/plugins/workreap", "/wp-content/plugins/wp-automatic", "/wp-content/plugins/wp-cerber", "/wp-content/plugins/wp-courseware",
    "/wp-content/plugins/wp-fastest-cache", "/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php", "/wp-content/plugins/wp-fileupload", "/wp-content/plugins/wp-google-maps",
    "/wp-content/plugins/wp-pagenavi", "/wp-content/plugins/wp-paginate", "/wp-content/plugins/wp-security-audit-log", "/wp-content/plugins/wp-table-builder",
    "/wp-content/plugins/wp-time-capsule", "/wp-content/plugins/wp-ultimate-csv-importer", "/wp-content/plugins/wpdiscuz", "/wp-content/poc.php",
    "/wp-content/priv8.php", "/wp-content/pwn.php", "/wp-content/root.php", "/wp-content/s1.php",
    "/wp-content/shell.php", "/wp-content/smevk.php", "/wp-content/symlink.php", "/wp-content/system.php",
    "/wp-content/tools.php", "/wp-content/up.php", "/wp-content/upload.php", "/wp-content/uploads/0byt3m1n1.php",
    "/wp-content/uploads/0day.php", "/wp-content/uploads/1337.php", "/wp-content/uploads/a.php", "/wp-content/uploads/adminer.php",
    "/wp-content/uploads/ak47.php", "/wp-content/uploads/alfa.php", "/wp-content/uploads/angel.php", "/wp-content/uploads/asp.php",
    "/wp-content/uploads/b374k.php", "/wp-content/uploads/backdoor.php", "/wp-content/uploads/bypass.php", "/wp-content/uploads/c99.php",
    "/wp-content/uploads/cache.php", "/wp-content/uploads/cfg.php", "/wp-content/uploads/cgishell.php", "/wp-content/uploads/cmd.php",
    "/wp-content/uploads/config2.php", "/wp-content/uploads/defacer.php", "/wp-content/uploads/dz.php", "/wp-content/uploads/evil.php",
    "/wp-content/uploads/exp.php", "/wp-content/uploads/fox.php", "/wp-content/uploads/gaza.php", "/wp-content/uploads/gel4y.php",
    "/wp-content/uploads/god.php", "/wp-content/uploads/h4x.php", "/wp-content/uploads/hack.php", "/wp-content/uploads/indoxploit.php",
    "/wp-content/uploads/info2.php", "/wp-content/uploads/izo.php", "/wp-content/uploads/jsp.php", "/wp-content/uploads/k2ll33d.php",
    "/wp-content/uploads/leaf.php", "/wp-content/uploads/madspot.php", "/wp-content/uploads/marijuana.php", "/wp-content/uploads/mass.php",
    "/wp-content/uploads/mini.php", "/wp-content/uploads/o.php", "/wp-content/uploads/owned.php", "/wp-content/uploads/p0wny.php",
    "/wp-content/uploads/panel.php", "/wp-content/uploads/perl.php", "/wp-content/uploads/phpspy.php", "/wp-content/uploads/poc.php",
    "/wp-content/uploads/priv8.php", "/wp-content/uploads/pwn.php", "/wp-content/uploads/r57.php", "/wp-content/uploads/root.php",
    "/wp-content/uploads/s1.php", "/wp-content/uploads/sh.php", "/wp-content/uploads/shell.php", "/wp-content/uploads/sym.php",
    "/wp-content/uploads/symlink.php", "/wp-content/uploads/system.php", "/wp-content/uploads/test123.php", "/wp-content/uploads/tools.php",
    "/wp-content/uploads/tryag.php", "/wp-content/uploads/up.php", "/wp-content/uploads/upload.php", "/wp-content/uploads/vuln.php",
    "/wp-content/uploads/weevely.php", "/wp-content/uploads/wp-conf.php", "/wp-content/uploads/wp-content-shell.php", "/wp-content/uploads/wp.php",
    "/wp-content/uploads/wshell.php", "/wp-content/uploads/wso.php", "/wp-content/uploads/x.php", "/wp-content/uploads/x7.php",
    "/wp-content/uploads/xleet.php", "/wp-content/uploads/xx.php", "/wp-content/uploads/z.php", "/wp-content/uploads/z1.php",
    "/wp-content/uploads/zone-h.php", "/wp-content/vuln.php", "/wp-content/weevely.php", "/wp-content/wshell.php",
    "/wp-content/wso.php", "/wp-content/xleet.php", "/wp-content/xx.php", "/wp-content/z1.php",
    "/wp-json", "/wp-json/wp/v2/pages", "/wp-json/wp/v2/users", "/wpad.dat",
    "/wshell.php", "/wso.php", "/x.php", "/xleet.php",
    "/xx.php", "/z.php", "/zabbix/jsrpc.php", "/zone-h.php",
])
KOTU_YOL_ONEKLERI = ("/.git/", "/.svn/", "/.hg/", "/.bzr/", "/.aws/", "/.ssh/", "/actuator/",
                     "/solr/", "/jolokia/", "/telescope/", "/_profiler/")
_YOL_COK_SLAS = re.compile(r"/{2,}")

def yol_normalize(path):
    p = path.split("?", 1)[0].split("#", 1)[0]
    for _ in range(3):                      # çok-katmanlı kaçışları çöz (%252e gibi)
        y = urllib.parse.unquote(p)
        if y == p:
            break
        p = y
    p = _YOL_COK_SLAS.sub("/", p.replace("\\", "/")).lower()
    if "/." in p:                           # /a/../.env ve /./.env -> /.env
        p = posixpath.normpath(p)
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    return p

def kotu_yol_dosyasi_yukle(dosya):
    """Dışarıdan (SecLists/nuclei vb.) satır satır kötü yol listesi yükler. Boş döner hata olursa."""
    if not dosya:
        return frozenset()
    try:
        with open(dosya, encoding="utf-8", errors="ignore") as f:
            return frozenset(yol_normalize(s.strip()) for s in f
                             if s.strip() and not s.startswith("#"))
    except OSError as e:
        print(f"UYARI: Yol listesi okunamadı, içindeki yollar ENGELLENMİYOR: {dosya} ({e})")
        return frozenset()

# Kötü yol listesinde bulunup MEŞRU istemcilerin de istediği adresler (OAuth/OIDC, sağlık
# kontrolü, Outlook, API belgeleri). Kapatmak isterseniz --kotu-yol-dosyasi ile ekleyin.
MESRU_YOLLAR = frozenset([
    "/.well-known/openid-configuration", "/.well-known/openid-configuration/jwks",
    "/.well-known/acme-challenge/test", "/actuator/health", "/api-docs", "/v2/api-docs",
    "/v3/api-docs", "/autodiscover/autodiscover.xml", "/crossdomain.xml",
    "/clientaccesspolicy.xml", "/changelog.txt", "/graphql"])

def kotu_yol_mu(path, ek_set=frozenset()):
    p = yol_normalize(path)
    if p in ek_set:
        return True
    if p in MESRU_YOLLAR:
        return False
    if p in KOTU_YOLLAR or p.startswith(KOTU_YOL_ONEKLERI):
        return True
    # "/dana-na/../dana/..." gibi kayıtlar sadeleştirilince listedeki haline uymaz; ham adres de aranır
    return path.split("?", 1)[0].lower() in KOTU_YOLLAR

def imza_kural_sayisi():
    return len(_ONCELIKLI_KATEGORILER) + 2             # + gizlenmiş iç adres ve imzasız JWT denetimleri

STATIK_RX = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|"
                       r"mp4|webm|mp3|ogg|wasm)$", re.I)

def statik_mi(yol):
    """Resim/betik/stil dosyası mı? Tek bir sayfa bunlardan onlarcasını yükler; bu yüzden
    'çok farklı yol' ve genel oran sayaçlarında sayfa istekleriyle aynı kefeye konmaz."""
    return bool(STATIK_RX.search(yol.split("?", 1)[0]))

ANORMAL_METOD = {"TRACE", "CONNECT", "PROPFIND", "TRACK"}
# Kurumsal giriş (SAML/OAuth) ve reklam bağlantıları 2-6 KB olabilir; nginx ve Apache'nin varsayılan
# sınırı da 8 KB'tır. İçerik zaten baştan sona taranır; uzunluk tek başına saldırı sayılmaz.
MAKS_ISTEK_UZUNLUGU = 8192

def ekstra_kontroller(istek, yontem):
    """Kategori imzalarına girmeyen, ayrı mantık gerektiren kontroller."""
    if yontem in ANORMAL_METOD:
        return f"Anormal HTTP metodu: {yontem} (WebDAV keşfi veya TRACE tabanlı saldırı olabilir)"
    if len(istek) > MAKS_ISTEK_UZUNLUGU:
        return f"Aşırı uzun istek ({len(istek)} karakter) — obfuscation/taşırma denemesi olabilir"
    return None

def _cozul(metin):
    """URL-encode edilmiş payload'ları çözer (çift-encode'a karşı 2 kez dener) VE
    sqlmap'in --tamper=space2comment gibi SQL-yorumuyla (/**/+) anahtar kelimeleri
    bölme tekniğini normalize eder (kelime sınırını korumak için boşlukla değiştirilir,
    yoksa 'UNION/**/SELECT' birleşip tespit edilemez hale gelirdi).
    NOT: Bu, anomali dedektörünün ÖĞRENİLMİŞ TABANLARIYLA uyumlu kalması için sade tutulur;
    imza taraması için daha derin derin_normalize_formlar() kullanılır."""
    onceki = metin
    for _ in range(2):
        sonraki = urllib.parse.unquote_plus(onceki)
        if sonraki == onceki:
            break
        onceki = sonraki
    if "/*" not in onceki:
        return onceki
    out, son = [], 0                       # doğrusal: kapanmayan binlerce /* süreyi katlamasın
    while (i := onceki.find("/*", son)) >= 0 and (j := onceki.find("*/", i + 2)) >= 0:
        out += (onceki[son:i], " ")
        son = j + 2
    return "".join(out) + onceki[son:]

# ============================================================================
# Derin normalizasyon hattı (ModSecurity'nin transformation fonksiyonları tarzı).
# İmza taraması, aşağıdaki normalize edilmiş varyantların HER BİRİNE karşı çalışır;
# böylece saldırganın çok-katmanlı kaçış teknikleri (çift/üçlü URL-encode, HTML-entity,
# tam-genişlik unicode, inline yorum, null-byte, %u/\x/\u kaçışları, alternatif boşluk)
# imzayı atlatamaz. İki yorum-varyantı üretilir çünkü yorum hem kelime-İÇİNE
# (UN/**/ION→UNION) hem kelime-ARASINA (UNION/**/SELECT→UNION SELECT) girebilir.
# ============================================================================
_NORM_YORUM_RX = re.compile(r"/\*.*?\*/", re.S)
_NORM_U_RX = re.compile(r"%u([0-9a-fA-F]{4})")
_NORM_HEX_RX = re.compile(r"\\x([0-9a-fA-F]{2})")
_NORM_UNI_RX = re.compile(r"\\u([0-9a-fA-F]{4})")
_NORM_UNI2_RX = re.compile(r"\\u\{0*([0-9a-fA-F]{1,6})\}")      # JavaScript: \u{61}lert = alert
_NORM_NULL_RX = re.compile(r"\x00+")
_NORM_BOSLUK_RX = re.compile(r"[\t\n\r\f\v\u00a0\u2028\u2029\u3000]+")
_NORM_COKBOSLUK_RX = re.compile(r" {2,}")

def _yorum_isle(s, yerine):
    """SQL yorumlarını doğrusal zamanda kaldırır. MySQL'in ÇALIŞTIRDIĞI /*!50000 ... */
    yorumlarının içeriği korunur (yoksa /*!union*/ /*!select*/ görünmez olurdu)."""
    i = s.find("/*")
    if i < 0:
        return s
    out, son = [], 0
    while i >= 0:
        j = s.find("*/", i + 2)
        if j < 0:
            break
        out.append(s[son:i])
        if s.startswith("!", i + 2):
            out.append(" " + s[i + 3:j].lstrip("0123456789") + " ")
        else:
            out.append(yerine)
        son = j + 2
        i = s.find("/*", son)
    out.append(s[son:])
    return "".join(out)

def _ters_bolu_coz(s):
    s = _NORM_HEX_RX.sub(lambda m: chr(int(m.group(1), 16)), s)
    s = _NORM_UNI_RX.sub(lambda m: chr(int(m.group(1), 16)), s)
    if "\\u{" in s:
        s = _NORM_UNI2_RX.sub(lambda m: chr(n) if (n := int(m.group(1), 16)) < 0x110000 else m.group(0), s)
    return s

def _norm_temel(s):
    """Metnin TAMAMINI normalize eder. (Eskiden ilk 8192 karakterden sonrası atılıyordu;
    önüne dolgu koyan saldırgan denetimi tümüyle atlatabiliyordu.)"""
    if "%" in s or "+" in s:
        for _ in range(4):  # çok-katmanlı URL-encode'u aç
            y = urllib.parse.unquote_plus(s)
            if y == s:
                break
            s = y
        if "%u" in s or "%U" in s:
            s = _NORM_U_RX.sub(lambda m: chr(int(m.group(1), 16)), s)
    if "\\" in s:
        s = _ters_bolu_coz(s)
    for _ in range(2):                  # &amp;#106; gibi çift kodlama
        if "&" not in s:
            break
        y = _html.unescape(s)
        if y == s:
            break
        s = _ters_bolu_coz(y) if "\\" in y else y      # onclick="\u{6&#53;}..." : önce HTML, sonra JavaScript çözülür
    if not s.isascii():                 # NFKC pahalı; yalnızca unicode varsa çalıştır
        s = unicodedata.normalize("NFKC", s)
    if "\x00" in s:
        s = s.replace("\x00", "")       # null-byte'ı SİL (kelime-içi kaçışı birleştirir)
    return _NORM_BOSLUK_RX.sub(" ", s)  # tab/newline/alternatif boşluk → tek boşluk

# Unicode homoglyph/confusable → ascii (saldırıda görünümü gizlemek için kullanılanlar)
_CONFUS = {
    "ѕ": "s", "е": "e", "а": "a", "о": "o", "с": "c", "р": "p", "х": "x", "і": "i", "ј": "j",
    "ԁ": "d", "ⅼ": "l", "Ο": "O", "Ѕ": "S", "ο": "o", "ν": "v", "ԛ": "q", "ѡ": "w", "ɡ": "g",
    "＇": "'", "’": "'", "‘": "'", "＂": '"', "“": '"', "”": '"', "‹": "<", "›": ">", "‚": ",",
    "∕": "/", "⁄": "/", "⧸": "/", "∖": "\\", "⧵": "\\",
}
_CONFUS_RX = re.compile("|".join(map(re.escape, _CONFUS)))
_B64_RX = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")
_HEXLIT_RX = re.compile(r"0x((?:[0-9a-fA-F]{2}){2,})")
_CHAR_RX = re.compile(r"(?:chr|char)\s*\(\s*([0-9,\s]+)\)", re.I)

def _confusable_katla(s):
    if s.isascii():
        return s
    return _CONFUS_RX.sub(lambda m: _CONFUS[m.group(0)], s)

_B64_PARCA_RX = re.compile(r"[A-Za-z0-9+/_-]{10,}")

_YAZI_DIZISI_RX = re.compile(rb"[\x20-\x7e\t\r\n]{8,}")

def _b64_metni(ham):
    """Çözülen baytlar düzgün metinse aynen; değilse içindeki en az 8 karakterlik okunur diziler.
    CSRF belirteci, oturum anahtarı, resim gibi RASTGELE verinin tesadüfen imzaya benzemesini önler;
    çöp baytların arasına gizlenen gerçek saldırı ise okunur bir dizi olduğu için yine görülür."""
    try:
        d = ham.decode("utf-8")
        if all(c.isprintable() or c in "\r\n\t\0" for c in d):
            return d
    except UnicodeDecodeError:
        pass
    return " ".join(m.decode("ascii") for m in _YAZI_DIZISI_RX.findall(ham))

def _ek_cozumler(s):
    """base64 blob + SQL hex-literal (0x..) + CHAR()/CHR() çözümlerini EKLER (tarama için).
    PERFORMANS: pahalı çözümler yalnızca metinde ilgili İŞARET varsa çalışır."""
    if len(s) < 6:
        return ""
    ekler = []
    for i, m in enumerate(_B64_RX.finditer(s)):
        if i >= 200:
            break
        b = m.group(0).rstrip("=")
        b = b[:-1] if len(b) % 4 == 1 else b
        try:
            d = _b64_metni(base64.b64decode(b + "=" * (-len(b) % 4)))
        except ValueError:
            continue
        if d:
            ekler.append(d)
    # Aynısı / işaretinden bölünmüş parçalar ve URL-güvenli alfabe (-_) için: /DQpWMTAw... adresinde
    # baştaki / çözümü kaydırırdı. Sıradan kelimeler de bu alfabeye uyar; bu yüzden yalnızca
    # HATASIZ UTF-8 olan ve tamamı yazdırılabilen sonuç kabul edilir.
    for i, m in enumerate(_B64_PARCA_RX.finditer(s)):
        if i >= 200:
            break
        for b in {m.group(0).strip("/"), *(m.group(0).split("/") if "/" in m.group(0) else ())}:
            if len(b) < 10 or len(b) % 4 == 1:
                continue
            try:
                d = base64.b64decode(b.replace("-", "+").replace("_", "/") + "=" * (-len(b) % 4)).decode("utf-8")
            except ValueError:
                continue
            if d not in ekler and all(c.isprintable() or c in "\r\n\t\0" for c in d[:256]):
                ekler.append(d)
    sl = s.lower()
    if "0x" in sl:
        for i, m in enumerate(_HEXLIT_RX.finditer(s)):
            if i >= 200:
                break
            ekler.append(bytes.fromhex(m.group(1)).decode("utf-8", "ignore"))
    if "char" in sl or "chr" in sl:
        for i, m in enumerate(_CHAR_RX.finditer(s)):
            if i >= 200:
                break
            ekler.append("".join(chr(int(x)) for x in re.findall(r"\d{1,7}", m.group(1)[:4096])
                                 if 0 < int(x) < 0x110000))
    return " ".join(ekler)

def _formlar_ve_ek(metin):
    """Döner: (taranacak normalize biçimler, base64/hex/CHAR çözümlerinin ham hali)."""
    t = _confusable_katla(_norm_temel(metin))
    silinmis = _NORM_COKBOSLUK_RX.sub(" ", _yorum_isle(t, ""))
    formlar = [silinmis]
    if "/*" in t:
        bosluklu = _NORM_COKBOSLUK_RX.sub(" ", _yorum_isle(t, " "))
        if bosluklu != silinmis:
            formlar.append(bosluklu)
    ek = _ek_cozumler(silinmis)
    if ek:
        # Satır sonları boşluğa iner: base64 ile gelen sıradan çok satırlı metin CRLF saldırısı değildir
        duz = _NORM_BOSLUK_RX.sub(" ", ek.replace("\0", ""))
        ic = _norm_temel(ek)      # çözülen metnin İÇİNDEKİ kodlama (&#x41; \\u0027 %27 a+b)
        formlar += [duz] if ic == duz else [duz, ic]
    return tuple(formlar), ek

def derin_normalize_formlar(metin):
    return _formlar_ve_ek(metin)[0]

def ua_supheli_mi(ua):
    """DÜRÜST NOT: Burada yalnızca KESİN kötü imzaları (bilinen saldırı araçları, tamamen
    boş UA) kontrol ediyoruz. Eskiden burada 'Mozilla' önekinin eksik olması da bir sebepti,
    ama bu, curl/Postman/webhook'lar/mobil uygulamalar/health-check monitörleri gibi ÇOK
    sayıda MEŞRU, tarayıcı-olmayan istemciyi de yakalayan aşırı geniş bir kuraldı — özellikle
    proxy modunda bu TEK SİNYAL tek başına isteği 403'leyebildiği için gerçek API trafiğini
    kilitleme riski taşıyordu. Kaldırıldı."""
    if not ua or ua == "-":
        return "UA boş/yok (botlarda sık görülür)"
    if KOTU_UA_RX.search(ua):
        return "Bilinen tarama/saldırı aracı imzası"
    if KUTUPHANE_UA_ENGELLE and KUTUPHANE_UA_RX.search(ua):
        return "Genel HTTP kütüphanesi"
    return None

# ============================================================================
# libinjection-tarzı SQL tokenizasyonu (yapısal tespit). Regex'e EK bir katman:
# normalize edilmiş metinde YAPISAL saldırı desenlerini (UNION...SELECT,
# boolean tautoloji, stacked query, yorumla sonlandırma) arar. Boşluk/yorum/büyük-küçük
# harf token'a katlandığı için atlatmaya dayanıklı; yapı araması gerektirdiği için
# tek bir anahtar kelimeden (ör. "select kutusu") daha az yanlış-alarmlıdır.
# ============================================================================



# (ad, ön eleme, desen). Ön eleme: her gruptan en az bir parça metinde yoksa desen hiç çalıştırılmaz.
_SQL_YAPI = [
    ("UNION...SELECT", (("union",),), re.compile(
        r"\bunion\b[\s(]{0,20}(?:(?:all|distinct)\b[\s(]{0,20})?select\b", re.I)),
    # Tautoloji: OR/AND'den ÖNCE değerin başı, rakam, tırnak ya da parantez olmalı. Böylece
    # "x and 5 > 3 dogru" gibi düz yazı değil, "1 or 5>3" ve "' or 'a'='a" yakalanır.
    ("boolean tautoloji", (("or", "and", "||", "&&"), ("=", "<", ">", "like", "in")), re.compile(
        r"(?:^|['\"`)\d])\s*(?:\|\||&&|\b(?:x?or|and)\b)\s*(?:not\b\s*)?[\s('\"]{0,5}"
        r"(?:\d{1,20}|(?<=['\"])\w{0,40})[\s)'\"]{0,5}(?:={1,3}|<>|!=|<=|>=|<|>|\blike\b|\bin\b)[\s('\"]{0,5}"
        r"(?:\d|['\"]|(?<=['\"])\w)", re.I)),
    ("boolean tautoloji", (("or", "and", "||", "&&"), ("'",'"')), re.compile(
        r"['\"]\s*(?:\|\||&&|\bx?or\b|\band\b)\s*\(?\s*(?:true\b|1\b|not\s+false\b|(\w{1,40})\s*=\s*\1\b)\s*\)?\s*"
        r"(?:--|#|;|$)", re.I)),
    # Önünde ne olursa olsun düz yazıda bulunmayan kalıplar: or a=a, or 'x'='x', and 1 in (select ...
    ("boolean tautoloji", (("or", "and", "having", "sleep"), ("=", "<", ">", "like", "select", "sleep")), re.compile(
        r"\b(?:x?or|and|having)\s+(?:\(?\s*(\w{1,40})\s*={1,2}\s*\1\b|['\"][^'\"]{0,40}['\"]\s*(?:=|<>|!=|<|>|\blike\b)\s*n?['\"]|"
        r"\S{1,40}\s+in\s*\(\s*select\b)|"
        r"\b(?:x?or|and|select|where)\s*\(?\s*sleep\s*\(|\bsleep\s*\([^()]{0,40}\)\s*(?:#|--)", re.I)),
    ("yorumla sonlandırma", (("or", "and", "*/"), ("--", "#")), re.compile(
        r"(?:^|['\")])\s*(?:x?or|and)\s+\d{1,10}\s*\)*\s*(?:--|#)|\*/\s*=\s*\d+\s*(?:--|#)", re.I)),
    ("boolean tautoloji", (("'",'"',"--", "#", ";"),), re.compile(
        r"(?:^|['\")])\s*\)*\s*(?:\|\||&&|\b(?:x?or|and)\b)\s*\(?\s*(?:not\s+)?(?:true|false|\d{1,10})\s*\)*\s*(?:--|#|;\s*$)|"
        r"^[^'\"]{0,60}(['\"])\s*(?:\b(?:x?or|and)\b|\|\||&&)\s*\1\1|^[^'\"]{0,60}(['\"])\s*(?:x?or|\|\|)\s*\2\s*$|"
        r"^\s*(['\"])\s*[-&^*+|=%]\s*\3\s*$", re.I)),
    ("koşul", (("or", "and", "where", "having", "case", "group"), ("'",'"',"between", "(", "case", "having")), re.compile(
        r"['\"]\s*\)*\s*(?:x?or|and)\s+[\w.]{1,60}\s+(?:not\s+)?(?:(?:like|regexp|rlike)\s*['\"(]|is\s+(?:not\s+)?null\b|"
        r"between\s+['\"\d]|in\s*\()|\b(?:or|and)\s+\d{1,10}\s+between\s+\d{1,10}\s+and\s+\d|"
        r"\b(?:x?or|and|where|having)\s+(?:not\s+)?\(?\s*(?:(?:isnull|exists|ascii|substr(?:ing)?|ifnull|coalesce|benchmark|"
        r"extractvalue|updatexml|current_user|system_user)\s*\(|(?:length|mid|if|char|hex|ord|user|version|database)\()|"
        r"\bcase\s+when\s+[(\d'\"]|\bgroup\s+by\s+[\w.,\s]{1,60}\bhaving\s+[\w.(]{1,40}\s*[=<>)]", re.I)),
    ("alt sorgu", (("select", "print"),), re.compile(
        r"\(\s*select\s+(?:top\s+\d|count\s*\(|distinct\s|\*|@@|null\b|\d{1,10}\s*(?:\)|,|from\b|where\b|limit\b)|"
        r"(?:substr|ascii|char|concat|group_concat|sleep|version|user|database|load_file|pg_sleep|if)\w{0,8}\s*\(|"
        r"[\w.@]{1,40}(?:\s*,\s*[\w.@]{1,40}){0,5}\s+from\s+(?!(?:the|your|a|an|this|our|these|those|my|all|any|list|menu|below|above)\b)[\w.`\[\"])|"
        r"\bselect\s+(?:\*|count\s*\(\s*\*\s*\))\s*from\b|\b(?:select|print)\s+@@\w|\bselect\s+@\w|"
        r"\bselect\s(?:(?!\bselect\b).){1,200}?\bfrom\s+[\w.`\[\]\"]{1,60}\s+where\s+[\w.`]{1,40}\s*(?:=|<|>|\blike\b|\bin\s*\(|\bis\b|\bbetween\b)", re.I)),
    ("tehlikeli işlev", (("utl_", "dbms_", "bfilename", "load_file", "extractvalue", "updatexml", "pg_read", "lo_import", "sp_", "xp_", "exec", "declare", "outfile", "dumpfile", "analyse", "shutdown"),), re.compile(
        r"\butl_(?:http|inaddr|file|smtp)\b|\bdbms_\w{2,30}\.|\bbfilename\s*\(|\b(?:load_file|extractvalue|updatexml|pg_read_file|lo_import)\s*\(|"
        r"\bsp_(?:password|executesql|oacreate|oamethod|makewebtask|configure|addlogin)\b|\bxp_(?:cmdshell|reg\w{2,20}|dirtree|fileexist)\b|"
        r"\bexec(?:ute)?\s+(?:master\b|[xs]p(?:_|\b))|\bdeclare\s+@\w{1,40}\s+\w|\binto\s+(?:out|dump)file\b|\bprocedure\s+analyse\s*\(|"
        r"['\"]\s*;\s*shutdown\b", re.I)),
    ("stacked query", ((";",),), re.compile(
        r";\s*(?:drop\s+(?:table|database|view|user|schema|index|column)|insert\s+into|"
        r"update\s+[\w.`\"\[\]]{1,64}\s+set|delete\s+from|"
        r"alter\s+(?:table|user|database|role)|truncate\s+table|create\s+(?:table|user|database|function|role)|"
        r"exec(?:ute)?\s+\w|declare\s+@|select\s+(?:[\d'\"@(*]|[\w.,\s]{1,100}\sfrom\s))", re.I)),
    ("yorumla sonlandırma", (("--", "#", "/*"),), re.compile(r"^\s*-?\d{1,20}\s*['\")\s]{0,8}(?:--[\s+-]*|#|;?\s*/\*)\s*$")),
]
_SQL_TIRNAK_YORUM_RX = re.compile(r"(['\"])\s*\)*\s*;?\s*(?:--(?=[\s+-]|$)|#|/\*)")
# Tırnak-yorum serbest yazıda da görülür ("silver sound'--", "#hashtag" içeren yorum, "wouldn't").
# Bu yüzden tek başına yetmez; şu iki biçimden biri aranır:
#  (a) klasik giriş-atlatma: en başta boşluksuz tek bir kimlik + tırnak + yorum (admin'--, 1')#), ya da
#  (b) yorumun değerin SONUNU kapatması (' or 1=1-- gibi gerçek sonlandırıcı) — ortadaki #hashtag/
#      tırnak+devam eden cümle (tweet, CSV, yorum metni) böylece elenir.
_SQL_GIRIS_ATLAT_RX = re.compile(r"^\s*['\"]?[\w.@$-]{1,40}['\"]\s*\)*\s*;?\s*(?:--|#|/\*)")

def sqli_tokenize_mi(s, low=None, uzun=None):
    """Yapısal SQL denetimi. DOĞRUSAL zamanda çalışır (her desenin tekrarı sınırlıdır)."""
    low = _kucult(s) if low is None else low
    for ad, kapi, rx in _SQL_YAPI:
        if all(any(p in low for p in grup) for grup in kapi) and (rx.search(s) if uzun is None else _DALLI[rx].ara(uzun)):
            return f"SQL Enjeksiyonu (yapısal: {ad})"
    # admin'--  : tırnağı KAPATIP gerisini yoruma alma. Tek sayılı tırnakla metinden çıkılır;
    # 'a' -- b gibi dengeli tırnaklı düz yazı sayılmaz.
    if "'" in s or '"' in s:
        konum, sayi = 0, {"'": 0, '"': 0}
        for m in _SQL_TIRNAK_YORUM_RX.finditer(s):
            for t in sayi:
                sayi[t] += s.count(t, konum, m.start() + 1)
            konum = m.start() + 1
            if s[m.start() - 1:m.start()] == "(" and re.match(r"#[\w-]+['\"]", s[m.end() - 1:m.end() + 80]):
                continue                         # jQuery seçicisi: $('#kutu')
            # Serbest yazıdaki tek tırnak + "--"/"#" (ör. "#hashtag metni", CSV, tweet) yanlış
            # alarmını kesmek için: ya başta "kimlik'--" biçimi olmalı, ya da yorum değerin SONUNU
            # kapatmalı (gerisinde söz kalmamalı). Ortada #hashtag + devam eden cümle böylece elenir.
            son_mu = m.group(0).rstrip().endswith("/*") or (
                len(s) - m.end() <= 300 and s[m.end():].strip(" \t-+") == "")
            if sayi[m.group(1)] % 2 and (_SQL_GIRIS_ATLAT_RX.match(s) or son_mu):
                return "SQL Enjeksiyonu (yapısal: yorumla sonlandırma)"
    return None

# Özel kural motoru (sanal yama): alıcı kendi regex kurallarını JSON dosyasından ekler
_OZEL_KURALLAR = []  # [(ad, compiled_rx), ...]

def _kitap_kurali_ekle(ad, rx, k):
    """Kural kitabı kaydını YERLEŞİK kural olarak ekler: ön eleme, uzun metin hızlandırması, gizlenmiş komut
    çözümü ve anomali puanı yerleşiklerle aynı çalışır. Zaten varsa eklemez (iki kez puanlanmasın)."""
    if any(a == ad and r.pattern == rx.pattern for a, r in _ONCELIKLI_KATEGORILER):
        return 0
    _DALLI[rx] = _DalliArama(rx)
    if k.get("puan"):
        _KATEGORI_PUAN[ad] = (int(k["puan"]), int(k.get("paranoya", 1)))
    _ONCELIKLI_KATEGORILER.append((ad, rx))
    _KURALLAR.append((ad, rx.search, tuple(k["on_eleme"]), bool(k.get("yalniz_url"))))
    if ad.startswith("Komut"):
        _KOMUT_KURALLARI.append(rx.search)
    return 1

def ozel_kurallari_yukle(dosya):
    """JSON kural dosyası: [{"ad":..., "desen":regex}]. "on_eleme" alanı da olan kayıtlar kural kitabı
    kuralıdır. Okunamayan dosya ya da kural SESSİZCE geçilmez: koruma eksikse yönetici bilmeli."""
    if not dosya:
        return []
    try:
        with open(dosya, encoding="utf-8") as f:
            ham = json.load(f)
        if not isinstance(ham, list):
            raise ValueError("en dışta bir liste [...] olmalı")
    except (OSError, ValueError) as e:
        print(f"UYARI: Kural dosyası okunamadı, içindeki kurallar ÇALIŞMIYOR: {dosya} ({e})")
        return []
    out, kitap = [], 0
    for no, k in enumerate(ham, 1):
        try:
            ad, rx = str(k.get("ad", "özel kural")), re.compile(k["desen"], re.I)
            if k.get("on_eleme"):
                kitap += _kitap_kurali_ekle(ad, rx, k)
            else:
                out.append((ad, rx))
        except Exception as e:
            print(f"UYARI: Kural dosyasındaki {no}. kural geçersiz, atlandı ({type(e).__name__}: {e})")
    if kitap:
        print(f"Kural kitabı yüklendi: {kitap} imza grubu")
    return out

# Ucuz ön eleme: her kategori için, o kategorinin eşleşebilmesi için metinde GEÇMESİ ŞART olan
# parçalar. Hiçbiri yoksa regex hiç çalıştırılmaz. Normal isteklerin çoğu burada biter.
_ON_ELEME = {
    "Log4Shell (JNDI enjeksiyonu)": ("${",),
    "SQL Enjeksiyonu": ("union", "=", "sleep(", "benchmark(", "waitfor", "pg_sleep", "dbms_pipe", ";",
                        "order", "information_schema", "sysobjects", "sys.tables", "0x", "char(",
                        "concat", "exec", "xp_cmdshell"),
    "XSS (Siteler Arası Betik)": ("<", "=", "javascript:", "vbscript:", "data:text/html",
                                 "fromcharcode", "document."),
    "XSS (Etkin İçerik Etiketi)": ("<", "style", "xlink", "datasrc", "srcdoc", "&{", "adw-", "script", "t:", "t :"),
    "XSS (JavaScript Bağlamı)": ("alert", "prompt", "confirm", "eval", "atob", "fetch", "settimeout", "setinterval", "import",
                                 "window", "document", "self", "top", "parent", "globalthis", "location", "this", "frames", "defaultview"),
    "XSS (Gizlenmiş JavaScript)": ("alert", "prompt", "confirm", "eval", "reflect", "window", "self", "top", "parent", "this", "frames", "document",
                                   "settimeout", "setinterval", "function", "sendbeacon", "constructor", "[]", "import", "print",
                                   "fetch", "open", "websocket", "eventsource"),
    "Komut Enjeksiyonu": (";", "|", "&", "$(", "`", "${ifs", "$ifs"),
    "LFI/RFI/Path Traversal": ("..%2f", "%2e", "://"),
    "XXE (XML Dış Varlık)": ("<!", "xmlns:", "<xi:", "<?xml", "adwaiq-", ":include", ":redefine", ":schemalocation"),
    "SSI (Server-Side Include)": ("<!--#",),
    "Açıkta Hassas Dosya Erişim Denemesi": ("/.env", "/.git/", "wp-config", "phpmyadmin"),
    "Web-Shell / Bilinen RCE Yolu": (".php", "classloader", "invokefunction"),
    "Webshell Komut Parametresi": ("?", "&"),
    "Yedek/Yapılandırma Dosyasına Erişim Denemesi": (".",),
    "CRLF/Header Enjeksiyonu (HTTP Response Splitting)": ("%0d", "\r"),
    "Log4Shell (iç içe gizleme)": ("${${",),
    "ESI Enjeksiyonu": ("<esi:",),
    "Tablo Formülü Enjeksiyonu (CSV/Excel)": ("|", "hyperlink", "importxml", "importdata", "importhtml", "webservice"),
    "Resim İşleyici Enjeksiyonu (ImageMagick/Ghostscript)": ("graphic-context", "%pipe%"),
}
# Bunlar yalnızca istenen ADRESTE anlamlıdır; form/yorum metninde "phpmyadmin" ya da
# "yedek.sql" yazmak saldırı değildir.
_YALNIZ_URL = {"Açıkta Hassas Dosya Erişim Denemesi", "Yedek/Yapılandırma Dosyasına Erişim Denemesi",
               "Web-Shell / Bilinen RCE Yolu"}
_KURALLAR = [(ad, rx.search, _ON_ELEME.get(ad), ad in _YALNIZ_URL) for ad, rx in _ONCELIKLI_KATEGORILER]
_KOMUT_KURALLARI = [ara for ad, ara, _, _ in _KURALLAR if ad.startswith("Komut")]
_XSS_KURALLARI = [ara for ad, ara, _, _ in _KURALLAR if ad in ("XSS (Siteler Arası Betik)", "XSS (JavaScript Bağlamı)", "XSS (Gizlenmiş JavaScript)")]
_I_KATLA = (("\u0130", "i"), ("\u0131", "i"), ("\u017f", "s"))   # re.I, İ/ı ve ſ harflerini i ve s ile eşler; ön eleme de eşlemeli

def _kucult(s):
    if not s.isascii():
        for a, b in _I_KATLA:
            if a in s:
                s = s.replace(a, b)
    return s.lower()

# ============================================================================
# Uzun metinlerde hızlı arama. "A|B|C" kalıbının bütün metni tek tek denemesi 100 KB'lık bir yazıda
# yüzlerce ms sürer. Burada her kalıp | işaretlerinden dallarına ayrılır; her dalın eşleşmesi için metinde
# GEÇMESİ ŞART olan parçalar kalıbın kendisinden çıkarılır. Parça yoksa dal hiç denenmez, seyrekse yalnızca
# o parçanın çevresine bakılır. Sonuç rx.search(s) ile birebir aynıdır (test_uzun_metin_esdeger denetler).
# ============================================================================
try:
    from re import _parser as _re_cozumleyici          # Python 3.11+
except ImportError:
    try:
        import sre_parse as _re_cozumleyici            # Python 3.8 - 3.10
    except ImportError:
        _re_cozumleyici = None                         # yoksa kalıplar bütün olarak aranır (yavaş ama doğru)

_UZUN_METIN = 1000          # bundan kısa metinlerde kalıbı doğrudan çalıştırmak daha hızlı
_SONSUZ = 1 << 30
_CIFT_BOSLUK_RX = re.compile(r"\s\s")
_SOZCUK_RX = re.compile(r"\w+")

def _dallara_bol(kalip):
    """Kalıbı en üst düzeydeki | işaretlerinden böler."""
    parca, bas, derin, sinif, i = [], 0, 0, False, 0
    while i < len(kalip):
        c = kalip[i]
        if c == "\\":
            i += 2
            continue
        if sinif:
            sinif = c != "]"
        elif c == "[":
            sinif = True
            if kalip[i + 1:i + 2] == "^":
                i += 1
            if kalip[i + 1:i + 2] == "]":
                i += 1
        elif c == "(":
            derin += 1
        elif c == ")":
            derin -= 1
        elif c == "|" and not derin:
            parca.append(kalip[bas:i])
            bas = i + 1
        i += 1
    return parca + [kalip[bas:]]

def _en_genis(dugum):
    """Dalın en uzun eşleşmesi (karakter). Ardışık boşluk içermeyen metin varsayılır: \\s* en çok 1 karakter."""
    n = 0
    for islem, av in dugum:
        ad = str(islem)
        if ad in ("LITERAL", "NOT_LITERAL", "ANY", "IN"):
            n += 1
        elif ad == "BRANCH":
            n += max(_en_genis(x) for x in av[1])
        elif ad == "SUBPATTERN":
            n += _en_genis(av[3])
        elif ad in ("MAX_REPEAT", "MIN_REPEAT"):
            cok, alt = int(av[1]), av[2]
            if len(alt) == 1 and str(alt[0][0]) == "IN" and [str(x[1]) for x in alt[0][1]] == ["CATEGORY_SPACE"]:
                n += min(cok, 1)
            elif cok > 5000:
                return _SONSUZ
            else:
                n += cok * _en_genis(alt)
        elif ad in ("ASSERT", "ASSERT_NOT"):
            if av[0] == 1 and _en_genis(av[1]) > 150:  # uzağa bakan (?=...) / (?!...): pencere yetmez
                return _SONSUZ
        elif ad != "AT":
            return _SONSUZ                             # geri başvuru vb.: pencere kullanılmaz
        if n >= _SONSUZ:
            return _SONSUZ
    return n

def _sart_parcalar(dugum):
    """Eşleşmenin içinde bulunması ŞART olan parça kümeleri: her kümeden en az biri metinde geçmelidir."""
    kumeler, koz = [], []
    def bitir():
        if koz:
            kumeler.append(("".join(koz),))
            koz.clear()
    def gez(d):
        for islem, av in d:
            ad = str(islem)
            if ad == "LITERAL":
                koz.append(_kucult(chr(av)))
            elif ad == "SUBPATTERN":
                gez(av[3])
            elif ad not in ("AT", "ASSERT", "ASSERT_NOT"):
                bitir()
                if ad == "BRANCH":
                    birlesim = []
                    for x in av[1]:
                        alt = _sart_parcalar(x)
                        if not alt:
                            break
                        birlesim += max(alt, key=lambda k: (min(map(len, k)), -len(k)))
                    else:
                        kumeler.append(tuple(dict.fromkeys(birlesim)))
                elif ad == "IN" and len(av) <= 6 and all(str(x[0]) == "LITERAL" for x in av):
                    kumeler.append(tuple(_kucult(chr(x[1])) for x in av))
                elif ad in ("MAX_REPEAT", "MIN_REPEAT") and av[0] >= 1:
                    kumeler.extend(_sart_parcalar(av[2]))
    gez(dugum)
    bitir()
    return kumeler

@functools.lru_cache(maxsize=4096)
def _en_uzun_sozcuk(p):
    return max(_SOZCUK_RX.findall(p), key=len, default="")

class _UzunMetin:
    """Aranan metin + küçük harfli hali + parça sayıları (aynı parça yeniden sayılmasın diye)."""
    __slots__ = ("s", "low", "say", "pencere", "harfler", "sozluk")
    def __init__(self, s, low=None):
        self.s, self.low, self.say = s, _kucult(s) if low is None else low, {}
        self.pencere = len(self.low) == len(s) and not _CIFT_BOSLUK_RX.search(s)
        self.harfler = set(self.low)
        self.sozluk = " ".join(set(_SOZCUK_RX.findall(self.low)))   # her sözcük bir kez: metinden çok daha kısa

    def adet(self, p):
        c = self.say.get(p)
        if c is None:
            if not self.harfler.issuperset(p) or _en_uzun_sozcuk(p) not in self.sozluk:
                c = 0
            else:
                c = self.low.count(p)
            self.say[p] = c
        return c

class _DalliArama:
    def __init__(self, rx):
        self.rx, self.dallar = rx, None
        if _re_cozumleyici is None:
            return
        try:
            dallar, grup, bayrak = [], 0, rx.flags & ~re.U
            for p in _dallara_bol(rx.pattern):
                if grup:                               # önceki dallardaki gruplar gitti: \2 -> \1
                    p = re.sub(r"(?<!\\)\\([1-9])(?!\d)", lambda m, g=grup: "\\%d" % (int(m.group(1)) - g), p)
                r, agac = re.compile(p, bayrak), _re_cozumleyici.parse(p, bayrak)
                genis = _en_genis(agac)
                kumeler = sorted(_sart_parcalar(agac), key=lambda k: (-min(map(len, k)), len(k)))[:4]
                kumeler.sort(key=len)                  # önce sayması ucuz olan küçük kümeler
                dallar.append((kumeler, r, genis))
                grup += r.groups
            self.dallar = dallar
        except Exception:                              # beklenmeyen kalıp: bölmeden ara
            self.dallar = None

    def ara(self, u):
        """bool(rx.search(u.s)) ile aynı sonuç."""
        s, low, adet = u.s, u.low, u.adet
        if self.dallar is None:
            return bool(self.rx.search(s))
        for kumeler, r, genis in self.dallar:
            enaz, secilen = None, ()
            for k in kumeler:
                n = 0
                for p in k:
                    n += adet(p)
                if enaz is None or n < enaz:
                    enaz, secilen = n, k
                if n * (2 * genis + 300) < len(s) // 16:   # yeterince seyrek: diğer kümeleri saymaya değmez
                    break
            if enaz == 0:
                continue
            if enaz is None or not u.pencere or enaz * (2 * genis + 300) > len(s):
                if r.search(s):
                    return True
            elif self._cevrede(r, genis, s, low, secilen):
                return True
        return False

    @staticmethod
    def _cevrede(r, genis, s, low, parcalar):
        yerler = []
        for p in parcalar:
            i = low.find(p)
            while i >= 0:
                yerler.append(i)
                i = low.find(p, i + 1)
        yerler.sort()
        bas, son = None, 0
        for i in yerler + [None]:
            if bas is not None:
                if i is not None and i - genis <= son:
                    son = i + genis + 200              # 200: kalıbın ileriye bakan (?=...) kısımları için pay
                    continue
                # Pencerenin yapay sonu $ ya da \b gibi davranabilir; bulgu metnin tamamında doğrulanır.
                # Oradan sonuna dek eşleşme yoksa kalan pencerelere bakmaya da gerek yoktur.
                if r.search(s, bas, son):
                    return r.search(s, bas) is not None
            if i is not None:
                bas, son = max(i - genis, 0), i + genis + 200
        return False

# ============================================================================
# Dosya yolu (LFI / Path Traversal) denetimi. Yol önce TEK biçime indirilir: küçük harf,
# \ -> /, // ve /./ -> /. Böylece ..\..\, /etc//passwd, /etc/./passwd aynı desene düşer.
#   1) Metnin HER yerinde: ../ geçişleri ve yalnızca saldırıda anlamlı dosyalar.
#   2) Değerin TAMAMI bir sistem yoluysa (dosya=/var/log/auth.log): boşluk içeren düz yazı
#      ("/etc/hosts dosyasını düzenledim") buna girmez.
# ============================================================================
_YOL_SADE_RX = re.compile(r"/(?:\.?/)+")
# Formlardaki boş tarih alanları: ../../2024, .../.../20.., …/…/…
_BOS_TARIH_RX = re.compile(r"(?<![\w./])(?:\.{2,8}/\.{2,8}/(?:19|20)[\d.]{0,4}|\.{3,12}/\.{3,12}/\.{3,12})(?![\w./])")
_HEDEF = (r"(?:etc|proc|var|usr|opt|root|home|boot\.ini|win(?:dows|nt)|inetpub|apache\d?|httpd|nginx|logs?|"
          r"web\.config|web-inf|\.env|\.git|\.ssh|\.ht\w+|passwd|shadow)\b")
_GERI_RX = re.compile(
    r"(?:\.{2,8};?/){2}|\.\.;?/" + _HEDEF + r"|"
    r"\.\./(?:[\w.-]{1,40}/){0,6}[\w.-]{0,40}(?:config|settings|passw|database|users|connect|install|credential|secret)[\w-]{0,20}"
    r"\.(?:php\d?|inc|aspx?|asa|config|conf|cnf|ini|js|json|ya?ml|xml|db|sql|py|rb|jsp|properties|bak|old)\b|"
    # yüzde işareti silinmiş / bozuk kodlama: ..2f..2f, ..2fetc2fpasswd, geçersiz UTF-8 (%c0%af)
    r"(?:\.\.%?(?:25){0,3}(?:2f|5c)){2}|\.\.%?(?:25){0,3}(?:2f|5c)(?=etc|var|proc|usr|apache|win(?:dows|nt)|boot\.ini)|"
    r"\.\.\ufffd{1,4}/?(?:\.\.|etc\b|var\b|win(?:dows|nt)|boot\.ini)|(?:\ufffd{2,6}/){2}|(?:\.\.%/){2}|\betc\ufffd{1,4}passwd")
_HASSAS_DOSYA_RX = re.compile(
    r"/etc/(?:passwd|shadow|gshadow|sudoers|master\.passwd|security/passwd)|"
    r"/proc/(?:self|\d{1,7})/(?:environ|cmdline|fd|maps|mem|status|cwd|root|exe)|"
    r"/[a-z]\$/(?:users|win(?:dows|nt)|program|inetpub|documents)|"
    r"/var/run/secrets/|/run/secrets/|win(?:dows|nt)/(?:win\.ini|system\.ini|repair/|system32/(?:config|drivers/etc)/)")
_KOK_YOL_RX = re.compile(
    r"/(?:private/)?(?:etc/[\w.-]|tmp/(?:sess_|php\w{6}$)|root/(?:\.|anaconda|initial-|install\.|[\w-]{1,40}\.(?:txt|log|sh|cfg|sql|conf|key))|boot/(?:grub|vmlinuz|initrd|efi)|volumes/[\w.-]+/(?:private|etc|var|usr|opt|library|system|users|applications|xampp)/|"
    r"proc/(?:self|\d+|version|cpuinfo|meminfo|mounts|net|sys|cmdline|modules|devices|filesystems|interrupts|"
    r"ioports|stat|swaps|partitions|sched_debug|loadavg|uptime|config\.gz|kcore|kallsyms)\b|"
    r"dev/(?:null|zero|u?random|tcp|udp|fd|shm|mem|sd[a-z]|std(?:in|out|err))\b|sys/(?:class|kernel|devices|firmware)/\w|"
    r"var/(?:logs?|run|adm|lib|spool|mail|www|cache|backups?|tmp|db|opt|local|apache\d?|httpd|nginx|cpanel|webmin|"
    r"mysql|postgresql|nm|named|saf|cron|vmail|htmlmail|qmail|lock|crash|ftp|sites)(?:/|$)|"
    r"usr/(?:local|lib(?:32|64|exec)?|share|etc|s?bin|home|ports|pkg|include|src|spool|adm|tmp|pkgsrc|apache\d?)(?:/|$)|"
    r"opt/(?:lampp?|xampp|apache\d?|httpd|nginx|tomcat\d*|jboss|mysql|splunk|bitnami|ibm|oracle|zimbra|coldfusion\d*|local|csw|sfw)/|"
    r"(?:mnt|srv|media|data)/[\w./-]*(?:passwd|shadow|\.conf|\.ini|\.log|\.key|\.pem)$)")
_WIN_YOL_RX = re.compile(
    # Sürücü harfiyle (c:/...): sistem ve sunucu dizinleri. c:/fakepath/ ve c:/users/ali/... serbest
    r"/?[a-z]:/{0,2}(?:win(?:dows|nt)\b|inetpub\b|system32/|program ?files|programdata/|documents and settings/|recycler\b|\$recycle|sysprep|"
    r"(?:xampp|wamp\d*|lampp|appserv|easyphp|netserver|apache\w*|php\d*|mysql|nginx|tomcat\d*|oracle|perl|minint|www|wwwroot|htdocs)(?:/|$)|"
    r"users/[\w. -]{1,40}/(?:ntuser|appdata/|\.ssh/|\.aws/)|unattend(?:ed)?\.(?:xml|txt)$|[\w.-]{1,40}\.(?:ini|sys|bat|log|config)$)|"
    # Harfsiz (/windows/...): "/windows/oyunlar" gibi kategori adresleriyle karışmasın
    r"/(?:win(?:dows|nt)/(?:system(?:32)?/\w|system\.ini|win\.ini|repair/|temp/|debug/|panther/|php\.ini|iis\w*\.log|\w{1,30}\.log$)|"
    r"winnt/|inetpub/(?:wwwroot|logs|ftproot)|(?:boot\.ini|autoexec\.bat|config\.sys|pagefile\.sys)$|system32/|"
    r"program files(?: \(x86\))?/|documents and settings/|system volume information|sysprep(?:/|\.inf)|unattend\.(?:xml|txt)|"
    r"(?:xampp|wamp\d*|lampp|appserv|easyphp|netserver)/(?:apache|php|mysql|bin|htdocs|logs?|phpmyadmin|security|sendmail|etc)\b)")
# Kökten başlayan (ya da ../ ile çıkan) ve bilinen bir ayar/günlük/gizli dosyada biten yollar
_WIN_PROGRAM_RX = re.compile(r"[a-z]:/program ?files(?: \(x86\))?/[\w .()/-]{1,150}\.(?:log|ini|cnf|conf|config|err|xml|dat|sql|sam)$")
_BILINEN_DOSYA_RX = re.compile(
    r"/(?:httpd(?:[.-][\w-]+)?\.conf|apache2?\.conf|nginx\.conf|php[\w.-]{0,8}\.ini|my\.(?:cnf|ini)|win\.ini|boot\.ini|system\.ini|"
    r"web\.config|global\.asax?|machine\.config|metabase\.(?:xml|bin)|web\.xml|server\.xml|tomcat-users\.xml|"
    r"config/sam|ntuser\.dat|wp-config\.php|config\.inc\.php|config\.asp|db\.inc|users\.db(?:\.\w+)?|master\.passwd|passwd(?:\.\w{1,5})?|"
    r"id_(?:rsa|dsa|ecdsa|ed25519)|authorized_keys|known_hosts|"
    r"[\w.-]*(?:access|error|php|ftpd?|mysqld?|auth|mail)[\w-]*[._]logs?(?:\.\d+)?(?:\.gz)?|x?ferlog[\w.]*)$|"
    r"/logs?/[\w./-]*[._]logs?$|/web-inf/\w|/\.git/\w|"
    r"/\.(?:env[\w.]*|pass(?:wd|word)?|htpasswd|htaccess|bash\w*|profile|cshrc|tcshrc|zshrc|zsh_history|forward|login|logout|netrc|rhosts|shosts|"
    r"sh_history|history|mysql_history|psql_history|viminfo|pgpass|my\.cnf|xauthority|ssh(?:/.*)?|aws/.*|docker/.*|kube/.*|gnupg/.*)$")
_GORELI_RX = re.compile(r"(?:etc|private/etc)/(?:passwd|shadow|group|hosts|sudoers|master\.passwd)$|proc/self/|"
                        r"(?:[\w.-]+/){0,8}\.(?:env|htpasswd|htaccess|git/config|ssh/\w+|aws/credentials|bash_history)$")
# Kodlanarak gizlenmiş ../ : %c0%ae%c0%ae%c0%af (uzun UTF-8), %%32%%65, 0x2e0x2e0x5c, %uff0e, .?\\ , ..%01/ , \\.\\./ ...
# HAM metinde aranır; çözüldükten sonra bu baytlar anlamsız işaretlere döner. Tek bir garip bayt değil,
# "nokta nokta ayraç" düzeninin tekrarı (ya da ardından bir sistem dosyası) gerekir.
# Garip yazımlar önce düz . ve / işaretine çevrilir (str.replace; regex'le aramak 5 kat yavaştı), sonra
# basit bir desen aranır. (işaret, [yazımlar]) — işaret metinde yoksa o grup hiç denenmez.
_GECIS_YAZIM = [(isaret, [(y, n) for n, L in ((".", noktalar), ("/", ayraclar)) for y in L.split()]) for isaret, noktalar, ayraclar in (
    ("%c0", "%c0%ae %c0%5e %c0%6e %c0%ee %c0%fe %c0.", "%c0%af %c0%9v %c0%qf %c0/"),
    ("%c1", "", "%c1%1c %c1%9c %c1%af %c1%8s %c1%pc"), ("%bg", "", "%bg%qf"),
    ("%80", "%e0%80%ae %f0%80%80%ae %f8%80%80%80%ae %fc%80%80%80%80%ae", "%e0%80%af %f0%80%80%af %f8%80%80%80%af %fc%80%80%80%80%af"),
    ("%u", "%uff0e %u002e", "%uf025 %uefc8 %u2215 %u2216 %u002f %u005c"), ("0x", "0x2e", "0x2f 0x5c"))]
_KODLU_GECIS_RX = re.compile(r"(?:\.{2,8}/{1,6}){3}|(?:\.{2,8}/{1,6}){1,2}(?:etc\b|etc[^a-z]|boot\.ini|win(?:dows|nt)\b|proc\b|var\b|usr\b|root\b|"
                             r"web-inf|\.env|\.ssh|passwd)")

def kodlu_gecis_mi(ham):
    """ham: çözülmemiş metin. Doğrusal zamanda çalışır. Döner: sebep | None."""
    if "%" not in ham and "0x" not in ham and "?" not in ham and "\\." not in ham:
        return None
    t = ilk = ham.lower()
    if "%" in t:
        if "%%3" in t:                                   # %%32%%65 = %2e
            t = t.replace("%%32%%65", ".").replace("%%32%%66", "/").replace("%%35%%63", "/")
        for _ in range(3):
            if "%25" not in t:
                break
            t = t.replace("%25", "%")
        t = t.replace("%2e", ".").replace("%2f", "/").replace("%5c", "/").replace("%3f", "?")
    for isaret, yazimlar in _GECIS_YAZIM:
        if isaret in t:
            for y, n in yazimlar:
                t = t.replace(y, n)
    if "\\.\\." in t:                                    # \.\./ : kaçışlı noktalar
        t = t.replace("\\.", ".")
    if "\\" in t:
        t = t.replace("\\", "/")
    if "%0" in t:                                        # noktaların arasına ya da sonrasına sıkıştırılan %00, %01
        t = t.replace("%00", "").replace("%01", "")
    if "?" in t:                                         # .?/ ve ?./
        t = t.replace(".?", "..").replace("?.", "..")
    if t != ilk and "../" in t and _KODLU_GECIS_RX.search(_BOS_TARIH_RX.sub(" ", t) if ".../" in t else t):
        return f"{_LFI_AD} (kodlanmış üst dizine çıkma)"
    return None

_YOL_BOSLUKLU = ("program files (x86)", "program files", "apache group", "apache software foundation", "mysql server", "microsoft sql server", "documents and settings", "system volume information")
_LFI_AD = "LFI/RFI/Path Traversal"

_DALLI = {rx: _DalliArama(rx) for rx in [r for _, r in _ONCELIKLI_KATEGORILER] + [r for *_, r in _SQL_YAPI] + [_GERI_RX, _HASSAS_DOSYA_RX]}

def dosya_yolu_saldirisi_mi(low, url=False):
    """low: normalize edilmiş, küçük harfli metin. Doğrusal zamanda çalışır. Döner: sebep | None."""
    if "/" not in low and "\\" not in low and ".." not in low and ".ht" not in low and ".env" not in low and ":" not in low \
            and "\ufffd" not in low:
        return None
    y = low.replace("\\", "/")
    if "//" in y or "/./" in y:
        y = _YOL_SADE_RX.sub("/", y)
    uzun = len(y) > _UZUN_METIN
    if ("../" in y or "..;" in y or "..%" in y or "..2" in y or "..5" in y or "\ufffd" in y) if uzun else (".." in y or "\ufffd" in y):
        g = _BOS_TARIH_RX.sub(" ", y)
        if _DALLI[_GERI_RX].ara(_UzunMetin(g, g)) if uzun else _GERI_RX.search(g):
            return f"{_LFI_AD} (üst dizine çıkma)"
    if _DALLI[_HASSAS_DOSYA_RX].ara(_UzunMetin(y, y)) if uzun else _HASSAS_DOSYA_RX.search(y):
        return f"{_LFI_AD} (hassas sistem dosyası)"
    if url or len(y) > 1024:
        return None
    # --- Değerin tamamı bir dosya yolu mu? ---
    y = y.strip(" '\"`<>|;,\ufffd")
    if y.startswith("file:"):
        y = "/" + y[5:].lstrip("/")
        y = y[1:] if y[2:3] == ":" else y          # file:///c:/...
    if " " in y:
        if _WIN_PROGRAM_RX.match(y):
            return f"{_LFI_AD} (sistem dosyası yolu)"
        z = y
        for b in _YOL_BOSLUKLU:
            z = z.replace(b, "")
        if " " in z:
            return None
    y = y.split("?", 1)[0]
    if y.startswith(("./", "../")):
        y = y.lstrip("./")
        y = "/" + y
    if y[:1] == "/" or y[1:2] == ":":
        if _KOK_YOL_RX.match(y) or _WIN_YOL_RX.match(y) or _BILINEN_DOSYA_RX.search(y):
            return f"{_LFI_AD} (sistem dosyası yolu)"
    elif _GORELI_RX.match(y):
        return f"{_LFI_AD} (sistem dosyası yolu)"
    return None

# ============================================================================
# Gizlenmiş kabuk (shell) komutları. Kabuk; $@, $*, tanımsız ${AB}, '' "" , ters bölü, {a,b} ve $IFS
# parçalarını yok sayar ya da boşluk sayar: c$@at, c''at, c\at, ${X}cat, {cat,/x} hepsi "cat"tir.
# Bunlar kabuğun yapacağı gibi sadeleştirilir ve YALNIZCA komut kuralları yeniden çalıştırılır.
# ============================================================================
_KABUK_AYRAC = (";", "|", "&", "`", "$(", "\n", "$PSV", "process.", "require", "cmd", "<<<", "base64 ", "$0", "$SHELL", ">/", "> /", ">$", "powershell.exe", " >", "^")
_KABUK_IFS_RX = re.compile(r"\$\{IFS[^{}]{0,20}\}|\$IFS(?:\$\d)?(?![A-Za-z])", re.I)
# Her dal sabit bir karakterle başlar ($ ' " \\ ^); regex motoru aradaki düz metni hızla atlar.
_KABUK_BOS_RX = re.compile(
    r"\$[@*]|\$\{[@*\d]{1,2}\}|\$\{!?[A-Za-z_]\w{0,30}\}|\$\d(?:(?<=[A-Za-z/]\$\d)(?=[A-Za-z/\s])|(?=[A-Za-z]{2}))|"
    r"''(?!(?<=\b[iI]'')[dD]\s+[a-zA-Z])|\"\"|\\(?=[A-Za-z/])|\^(?=[A-Za-z])")
_KABUK_TIRNAK_RX = re.compile(
    r"\$(['\"])([\w/.-]{1,30})\1(?=\w)|\$(?<=\w\$)(['\"])([\w/.-]{1,30})\3|\$(['\"])([\w/. -]{1,60})\5|"
    r"(['\"])([\w/.-]{1,30})\7(?=\w)|(['\"])(?<=\w['\"])([\w/.-]{1,30})\9")
_KABUK_SEKIZLI_RX = re.compile(r"\\([0-3][0-7]{2})")
_KABUK_PARANTEZ_RX = re.compile(r"\{([^{},\s]{1,60}(?:,[^{},\s]{1,60}){1,8})\}")
_KABUK_BAS = r"(?:[;|`\n]|&&|\$\(|(?<=[\w'\"])&|^\s?&)\s?"
_KABUK_EK_RX = re.compile(
    _KABUK_BAS + r"(?:"
    # sıradan sözcük de olan komutlar yalnızca komut satırı argümanıyla sayılır
    r"(?:/[\w./-]{0,40}/)?(?:find|head|tail|nl|more|less|sort|strings|e?grep|cp|mv|tee|touch|tar|zip|od|rev|busybox|xargs|socat|"
    r"openssl|ssh|scp|ftp|mkfifo|nohup|kill|mount|df|du|which|type|dir|net|certutil|mshta|bitsadmin|rundll32|reg|wmic|timeout|usleep|exec|eval)"
    r"\s(?:-{1,2}[a-z\d]|/(?:[a-z?*]{1,20}(?:[/?*.]|\s?$)|\s-)|\.\.?/|~/|\*|[a-z]:/|\d{1,8}\s?(?:$|[;|&])|user\b|`|\$[({\w])|"
    # joker karakterli komut yolu: /bin/c?t, /???/??t
    r"/(?=[^\s=&;|`]{0,60}(?:\?\?|\*|\w\?\w))[\w?*\[\]-]{1,20}(?:/[\w?*\[\]-]{1,20}){1,5}(?=\s|$|[;|&])|"
    r"timeout\s\d{1,6}[smh]?\s\w|\.\s/\w|(?:if|while|until)\s\[{1,2}\s|\[\s[^\]\n]{1,80}\s-(?:eq|ne|lt|gt|le|ge)\s)|"
    # parçalı değişken: a=who;b=ami;$a$b
    r";\s?(\w{1,12})=[^;&|\s]{1,60}[;&][^\n]{0,100}?\$\{?\1\b|"
    # yönlendirme: bash<<<..., $0<<<id, $SHELL -c
    r"\b(?:ba|da|z|k)?sh\s?<<<|\$(?:0|SHELL|BASH)\s?(?:<<<|-c\b)|\brev\s?<<<|\bbase64\s-d|"
    # Windows: &&for /f ... in ('cmd /c ...'), |powershell -enc; dil algılama: "+$PSVersionTable..., "+(process.version
    r"[;|&(\"'`]\s?(?:cmd(?:\.exe)?\s/[ck]\b|powershell(?:\.exe)?\s-[a-z]|powershell\.exe\s|for\s/f\s)|"
    # sunucuya dosya yazma: printf x >/var/www/html/a.txt
    r"powershell\.exe\s(?:-|[a-z]{2,10}-[a-z]{3,20}\s|[$(\[{])|(?:printf|echo)\s[^\n;|&]{1,400}?(?:>{1,2}\s?(?:/(?:var|usr|srv|tmp|etc|home|opt|www|dev|root)\b|\$\{)|\s>{1,2}\s?[\w.-]{1,40}\.(?:txt|php\d?|html?|jspx?|aspx?|js|sh|py|bat)\b)|"
    r"['\"]\s?\+?\s?\(?\s?(?:\$psversiontable\b|process\.(?:version|platform|arch|env|mainmodule|binding)\b|require\s?\()", re.I)
_KABUK_AD = "Komut Enjeksiyonu (gizlenmiş)"

def _kabuk_sade(s):
    """Kabuğun yok saydığı işaretleri kaldırır; komutun kabuğun göreceği halini verir."""
    t = _KABUK_IFS_RX.sub(" ", s) if "$" in s else s
    if "$'" in t:                                 # $'\\151\\144' = id
        t = _KABUK_SEKIZLI_RX.sub(lambda m: chr(int(m.group(1), 8)), t)
    t = _KABUK_BOS_RX.sub("", t)
    if "'" in t or '"' in t:
        t = _KABUK_TIRNAK_RX.sub(lambda m: m.group(m.lastindex), t)
    if "{" in t:
        t = _KABUK_PARANTEZ_RX.sub(lambda m: m.group(1).replace(",", " "), t)
    return t

_DALLI[_KABUK_EK_RX] = _DalliArama(_KABUK_EK_RX)

def gizli_komut_mi(s, uzun=None):
    if not any(p in s for p in _KABUK_AYRAC):
        return None
    if _KABUK_EK_RX.search(s) if uzun is None else _DALLI[_KABUK_EK_RX].ara(uzun):
        return _KABUK_AD
    t = _kabuk_sade(s)
    if t == s:
        return None
    if uzun is not None:
        u = _UzunMetin(t)
        return _KABUK_AD if any(_DALLI[rx].ara(u) for rx in (_KABUK_EK_RX, *(ara.__self__ for ara in _KOMUT_KURALLARI))) else None
    if _KABUK_EK_RX.search(t) or any(ara(t) for ara in _KOMUT_KURALLARI):
        return _KABUK_AD
    return None

# Etiket silen filtreleri kandıran bölme: o<x>nfocus=alert<x>(1) → onfocus=alert(1)
_ETIKET_BOL_RX = re.compile(r"(?<=\w)<\w{1,10}/?>(?=[\w(])")

# "al"+"ert" ve "al".concat("ert") → "alert" (form çözümünde + boşluğa dönmüş olabilir)
_DIZGE_EKI_RX = re.compile(r"([\"'`])(?:[\s+]{1,20}|\s?\.\s?concat\s?\(\s?)\1")
_OLAY_RX = re.compile(r"[\s/\"']on[a-z]{3,40}\s?=", re.I)
_ETIKET_BAS_RX = re.compile(r"<[a-z]", re.I)
_ETIKET_ADIM_RX = re.compile(r">|=\s?([\"'])")

def _etikette_olay_mi(s):
    """Etiketi tarayıcı gibi okur: <a title=">" onX=...> içindeki tırnaklı > etiketi KAPATMAZ. Uzun dolgu da işe yaramaz."""
    olaylar = [m.start() for m in _OLAY_RX.finditer(s)]
    i, son = 0, 0
    while i < len(olaylar) and (m := _ETIKET_BAS_RX.search(s, son)):
        j = m.end()
        while True:
            a = _ETIKET_ADIM_RX.search(s, j)
            if a is None or a.group() == ">":
                son = len(s) if a is None else a.end()
                break
            k = s.find(a.group(1), a.end())
            if k < 0:                        # tırnak kapanmıyor: gerisi değerdir
                son = len(s)
                break
            j = k + 1
        while i < len(olaylar) and olaylar[i] < m.start():
            i += 1
        if i < len(olaylar) and olaylar[i] < son:
            return True
    return False

def bolunmus_xss_mi(s, low=None):
    if "<" in s:
        t = _ETIKET_BOL_RX.sub("", s)
        if t != s and any(ara(t) for ara in _XSS_KURALLARI):
            return "XSS (etiketle bölünmüş)"
        if "on" in (low or _kucult(s)) and _etikette_olay_mi(s):
            return "XSS (etiket içinde olay)"
    if "'" in s or '"' in s or "`" in s:
        t = _DIZGE_EKI_RX.sub("", s)
        if t != s and any(ara(t) for ara in _XSS_KURALLARI):
            return "XSS (bölünmüş dizge)"
    return None

# http://2852039166/, http://0xA9FEA9FE/, http://0177.0.0.1/, http://127.1/, http://[::ffff:a9fe:a9fe]/ hepsi iç adrestir:
# regex yerine adres, sunucunun yapacağı gibi hesaplanır. Düz yazılmış iç adresler (http://192.168.1.5) buraya girmez.
_GIZLI_IP_RX = re.compile(r"\b(?:https?|ftp|gopher|dict)://(?:[^/@\s]{0,60}@)?(\[[0-9a-f:.]{2,45}\]|0x[0-9a-f.x]{1,30}|\d[0-9a-fx.]{0,30})(?=[:/?#\s]|$)", re.I)
_IC_ALAN_RX = re.compile(r"\blocaltest\.me\b|\bjar:https?:|\bnetdoc:/", re.I)
_GIZLI_IP_AD = "SSRF / İç Kaynak Erişimi (gizlenmiş adres)"

def gizli_ip_mi(s, low):
    if "://" in low:
        for m in _GIZLI_IP_RX.finditer(s):
            h = m.group(1).lower()
            try:
                if h[0] == "[":
                    a = ipaddress.ip_address(h[1:-1])
                    a = getattr(a, "ipv4_mapped", None) or a
                    if a.is_loopback or a.is_link_local or a.is_unspecified or (a.version == 4 and a.is_private):
                        return _GIZLI_IP_AD
                    continue
                p = h.rstrip(".").split(".")
                sayi = [int(x, 16) if x[:2] == "0x" else int(x, 8) if len(x) > 1 and x[0] == "0" else int(x) for x in p]
                if len(p) > 4 or max(sayi[:-1], default=0) > 255 or sayi[-1] >= 256 ** (5 - len(p)):
                    continue
                n = sayi[-1] + sum(x << (24 - 8 * i) for i, x in enumerate(sayi[:-1]))
                a = ipaddress.IPv4Address(n)
            except ValueError:
                continue
            if str(a) == h.rstrip("."):                # düz yazılmış adres: genel SSRF kuralının işi
                if h == "100.100.100.200":             # Alibaba Cloud sunucu bilgileri
                    return _GIZLI_IP_AD
            elif (len(p) > 1 or n >= 1 << 24 or n == 0) and (a.is_loopback or a.is_link_local or a.is_private or str(a) == "100.100.100.200"):
                return _GIZLI_IP_AD
    if ("localtest" in low or "jar:" in low or "netdoc:" in low) and _IC_ALAN_RX.search(s):
        return _GIZLI_IP_AD
    return None

_JWT_RX = re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,400})\.eyJ")

def imzasiz_jwt_mi(s):
    """Başlığında alg=none yazan giriş belirteci: imzası yoktur, içindeki kullanıcı adı uydurulabilir."""
    if "eyJ" not in s:
        return None
    for m in _JWT_RX.finditer(s):
        try:
            baslik = json.loads(base64.urlsafe_b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)))
            if str(baslik.get("alg", "")).lower() == "none":
                return "Sahte Giriş Belirteci (imzasız JWT)"
        except (ValueError, AttributeError, RecursionError):
            pass
    return None

def _haric_mi(ad, haric):
    """ad SABİT kural adı olmalı; içine istemciden gelen metin (alan/dosya/başlık adı) KATILMAZ.
    Yoksa saldırgan dosyasına 'sql.php' adını vererek sql muafiyetinden yararlanabilirdi."""
    ad = ad.lower()
    return any(k in ad for k in haric)

def _imza_tara(metin, url=False, haric=frozenset()):
    """haric: bu yolda muaf tutulan kural adları. Yalnız ONLAR atlanır, diğer kurallar çalışır."""
    formlar, ek = _formlar_ve_ek(metin)
    for m in (satir_saldirisi_mi(metin), satir_saldirisi_mi(ek, True), kodlu_gecis_mi(metin)):   # normalize satır sonlarını siler; hamda aranır
        if m and not (haric and _haric_mi(m, haric)):
            return m
    for f in formlar:
        low = _kucult(f)
        uzun = _UzunMetin(f, low) if len(f) > _UZUN_METIN else None
        for ad, ara, parcalar, yalniz_url in _KURALLAR:
            if yalniz_url and not url:
                continue
            if parcalar is not None:
                for p in parcalar:
                    if p in low:
                        break
                else:
                    continue
            if (ara(f) if uzun is None else _DALLI[ara.__self__].ara(uzun)) and not (haric and _haric_mi(ad, haric)):
                return ad
        for ad, rx in _OZEL_KURALLAR:   # alıcının özel kuralları
            if rx.search(f) and not (haric and _haric_mi(f"Özel kural: {ad}", haric)):
                return f"Özel kural: {ad}"
        for m in (dosya_yolu_saldirisi_mi(low, url), sqli_tokenize_mi(f, low, uzun), gizli_komut_mi(f, uzun), bolunmus_xss_mi(f, low),
                  gizli_ip_mi(f, low), imzasiz_jwt_mi(f)):
            if m and not (haric and _haric_mi(m, haric)):
                return m
    return None

_imza_onbellek = functools.lru_cache(maxsize=16384)(_imza_tara)

def istek_supheli_mi(istek, url=False, haric=frozenset()):
    """Metni imzalarla karşılaştırır. Kısa metinler (User-Agent, Accept, çerez, sık istenen
    yollar) önbelleğe alınır: tekrar gelişlerinde maliyet O(1)'dir."""
    if len(istek) < 3:
        return None
    return (_imza_onbellek if len(istek) <= 512 else _imza_tara)(istek, url, haric)

_CRLF_BASLIK_RX = re.compile(r"\n(?:set-cookie|location|content-(?:type|length)|refresh|"
                             r"x-[\w-]{1,40}|access-control-[\w-]{1,40}) ?:|\nhttp/1\.", re.I)
_CRLF_KOMUT_RX = re.compile(r"\n(?:/[\w./-]{0,40}/)?(?:" + _KOMUTLAR + r")(?:\s[/$-]|\s?[|;`]|\$|\s?(?:&|$| HTTP/))", re.I)
# Satır başında kabuk komutu. Yazılarda da geçen adlar (id, php, cat) tek başına sayılmaz; argüman, dosyaya
# yönlendirme (\nprintf x >/var/www/a.txt) ya da blok (\ndo ...) aranır.
_SATIR_KOMUT_RX = re.compile(r"\n(?:(?:do|then)\s)?(?:/[\w./-]{0,40}/(?:" + _KOMUTLAR + r")(?=\s|$)|(?:whoami|ifconfig|ipconfig|systeminfo|tasklist)(?=\n|$)|"
                             r"(?:cat|ls|uname|nc|ncat|bash|sh|ping|rm|chmod)\s(?:-[a-z]|/\w)|(?:wget|curl)\s(?:-|https?:)|sleep\s\d{1,4}(?=\n|$)|"
                             r"(?:echo|printf|cat)\b[^\n]{0,400}?\s?(?<![-=<>\w/\"'])>{1,2}\s?(?:[/$~]|[\w-]{1,40}\.\w{2,5}\b)|"
                             r"(?:echo|printf)\s?(?:[\"']?\$\(|`))|[\n;]\s?for\s\w{1,20}\sin\s[^\n;]{1,80}[\n;]\s?do\b|"
                             # ip/sayı/alan adı beklenen alana eklenen çıplak komut: "127.0.0.1\nid"
                             r"\A\s?(?:\d{1,9}|[\w-]{1,60}(?:\.[\w-]{1,60}){1,8})\n(?:id|ls|pwd|env|ps)\s?\Z", re.I)
# SMTP / IMAP komutu enjeksiyonu: "\r\nRCPT TO: x@y", "\r\nV100 CAPABILITY\r\n"
_POSTA_RX = re.compile(r"\n(?i:rcpt\sto|mail\sfrom) ?: ?<?[\w.+-]{1,64}@|\n[A-Z]{1,2}\d{1,5}\s(?:CAPABILITY|LOGOUT|FETCH|LOGIN|SELECT|LIST|EXAMINE|"
                       r"STORE|SEARCH|COPY|APPEND|STATUS|CREATE|DELETE|RENAME|LSUB|EXPUNGE)(?:\n|\s(?:\d|\"|INBOX\b))")
_POSTA_KOMUT = r"\n(?:QUIT|DATA|RSET|NOOP|STARTTLS|(?:HELO|EHLO|VRFY|EXPN)\s[\w.@-]{1,100})\n"
_POSTA_URL_RX, _POSTA_BAS_RX = re.compile(_POSTA_KOMUT), re.compile(r"\s?" + _POSTA_KOMUT)
_POSTA_AD = "E-posta Komutu Enjeksiyonu (SMTP/IMAP)"
_BOSLUK_DIZI_RX = re.compile(r"\s+")

def _satirlari_katla(s):
    """Her boşluk dizisi TEK karaktere iner (içinde satır sonu varsa \n). Böylece satır sonu desenleri
    doğrusal çalışır; eskiden binlerce %0a içeren tek bir adres denetimi dakikalarca kilitliyordu."""
    return _BOSLUK_DIZI_RX.sub(lambda m: "\n" if "\n" in m.group() or "\r" in m.group() else " ", s)

def satir_saldirisi_mi(metin, baslik=False):
    """Form/JSON değerinde (ve base64 çözümünde) satır sonuyla başlayan posta ya da kabuk komutu."""
    if "%0" in metin:                    # çift kodlanmış ya da multipart içinde kodlu gelen satır sonu
        metin = urllib.parse.unquote(metin)
    if "\n" not in metin and "\r" not in metin:
        return None
    s = _satirlari_katla(metin)
    if _POSTA_RX.search(s) or (_POSTA_URL_RX.search(s) if baslik else _POSTA_BAS_RX.match(s)):
        return _POSTA_AD
    if baslik and _CRLF_BASLIK_RX.search(s):
        return "CRLF/Header Enjeksiyonu (HTTP Response Splitting)"
    return "Komut Enjeksiyonu (satır sonu ile)" if _satirda_komut_mu(s) else None

def _satirda_komut_mu(s):
    """s: _satirlari_katla() çıktısı. Kabuk gizlemesi (\\p\\r, $@, '') kaldırılmış hali de denenir."""
    t = _kabuk_sade(s)
    for x in ((s,) if t == s else (s, t)):
        if _SATIR_KOMUT_RX.search(x) or (_KABUK_EK_RX.search(x) if len(x) <= _UZUN_METIN else _DALLI[_KABUK_EK_RX].ara(_UzunMetin(x))):
            return True
    return False

def crlf_enjeksiyonu_mi(url):
    """Normalizasyon satır sonlarını boşluğa çevirdiği için CRLF ham adreste ayrıca aranır."""
    if "%" not in url:
        return None
    s = urllib.parse.unquote(urllib.parse.unquote(url))
    if any(c in s for c in "\u560a\u560d\u2028\u2029"):
        return "CRLF/Header Enjeksiyonu (unicode satır sonu homoglifi)"
    if "\n" not in s and "\r" not in s:
        return None
    s = _satirlari_katla(s)
    if _CRLF_BASLIK_RX.search(s):
        return "CRLF/Header Enjeksiyonu (HTTP Response Splitting)"
    if _POSTA_RX.search(s) or _POSTA_URL_RX.search(s):
        return _POSTA_AD
    return "Komut Enjeksiyonu (satır sonu ile)" if _CRLF_KOMUT_RX.search(s) or _satirda_komut_mu(s) else None

# ============================================================================
# Kayan pencereli oran sınırlayıcı
# ============================================================================
class OranSiniri:
    """İstek başına O(1). deque en fazla 'esik' kayıt tutar: saldırgan milyonlarca istek
    atsa da IP başına bellek ve işlem sabit kalır."""
    def __init__(self, esik, pencere_sn):
        self.esik, self.pencere = esik, pencere_sn
        self.gecmis = {}
        self._kilit = threading.Lock()

    def kontrol_et(self, anahtar, zaman_damgasi):
        with self._kilit:
            d = self.gecmis.get(anahtar)
            if d is None:
                d = self.gecmis[anahtar] = deque(maxlen=max(self.esik, 1))
            d.append(zaman_damgasi)
            while d and zaman_damgasi - d[0] > self.pencere:
                d.popleft()
            return len(d) >= self.esik

    def temizle(self, simdi):
        with self._kilit:
            for k in [k for k, d in self.gecmis.items() if not d or simdi - d[-1] > self.pencere]:
                del self.gecmis[k]

class CesitlilikSiniri:
    """Pencere içindeki BENZERSİZ değer sayısını O(1) izler: (1) bir IP'den çok farklı
    User-Agent, (2) bir IP'den çok farklı yol, (3) bir uca çok farklı IP. Aynı değer
    tekrar gelirse yalnızca zamanı güncellenir; anahtar başına en çok MAKS değer tutulur."""
    MAKS = 5000

    def __init__(self, esik, pencere_sn):
        self.esik, self.pencere = esik, pencere_sn
        self.gecmis = {}
        self._kilit = threading.Lock()

    def benzersiz_sayi(self, anahtar, deger, zaman_damgasi):
        with self._kilit:
            d = self.gecmis.get(anahtar)
            if d is None:
                d = self.gecmis[anahtar] = OrderedDict()
            d[deger] = zaman_damgasi
            d.move_to_end(deger)
            while d:
                ilk = next(iter(d))
                if zaman_damgasi - d[ilk] <= self.pencere and len(d) <= self.MAKS:
                    break
                del d[ilk]
            return len(d)

    def kontrol_et(self, anahtar, deger, zaman_damgasi):
        return self.benzersiz_sayi(anahtar, deger, zaman_damgasi) >= self.esik

    def temizle(self, simdi):
        with self._kilit:
            for k in [k for k, d in self.gecmis.items()
                      if not d or simdi - next(reversed(d.values())) > self.pencere]:
                del self.gecmis[k]

# ============================================================================
# Giriş (login) koruması. Bir deneme, sunucu "başarılı" diyene kadar BAŞARISIZ sayılır; böylece
# aynı anda yüzlerce deneme göndermek sınırı aşamaz, doğru şifreyle giren kullanıcı ise
# sayacı doldurmaz. İki ayrı sayaç: (1) IP başına, (2) HESAP başına (deneme farklı IP'lerden gelse de).
# ============================================================================
GIRIS_OTO_RX = re.compile(
    r"/(?:log-?in|log_in|logon|sign-?in|sign_in|giri[sş](?:[-_]?yap)?|(?:uye|üye|kullanici|kullanıcı|musteri|müşteri|bayi|admin|panel)[-_]?giri[sş]i?|"
    r"oturum(?:[-_]?a[cç])?|auth|authenticate|authentication|sessions?|token)(?:\.\w{2,5})?$")
_SIFRE_ALANI_RX = re.compile(r"(?:^|[_\-.\[])(?:user_?|login_?|kullanici_?)?(?:pass(?:word|wd|wort)?|pwd|psw|sifre(?:si|niz)?|şifre(?:si|niz)?|parola(?:niz)?|pin)\]?$", re.I)
_HESAP_ALANI_RX = re.compile(r"^user\[name\]$|(?:^|[_\-.\[])(?:user(?:_?name|_?id|_?login|_?email)?|login|log|uname|e?-?mail(?:_?address)?|e-?posta|kullan[iı]c[iı](?:_?ad[iı])?|"
                             r"identifier|account|hesap|uye(?:_?no)?|musteri_?no|tc(?:kn|_?no|_?kimlik(?:_?no)?)?|telefon|phone|gsm|cep)\]?$", re.I)
# Giriş yanıtında BAŞARI kanıtı. "Şifre hatalı" mesajını 200 koduyla döndüren siteler çok olduğu için
# kanıt yoksa deneme başarısız sayılır.
_GIRIS_OLUMLU_RX = re.compile(r'"(?:\w{0,20}token|jwt|bearer|session(?:_?id|_?key)?|expires?(?:_?in|_?at)?|user_?id|id|uid|roles?|permissions?|redirect(?:_?(?:to|url))?)"\s*:\s*(?:"[^"]|[1-9{\[]|true)|'
                              r'"(?:success|ok|authenticated|logged_?in|basarili|başarılı|status)"\s*:\s*(?:true|1\b|200\b|"(?:ok|success|true|basarili|başarılı)")', re.I)
_GIRIS_OLUMSUZ_RX = re.compile(r'"(?:success|ok|authenticated|valid|basarili|başarılı|status)"\s*:\s*(?:false|0\b|"(?:error|fail\w*|false|hata|unauthorized)")|'
                               r'"(?:error|errors|hata)"\s*:\s*(?:"[^"]|\{\s*"|\[\s*[{"]|true)', re.I)

def giris_yollari_derle(yollar):
    out = []
    for y in yollar or ():
        try:
            out.append(re.compile("^(?:" + y.strip().rstrip("/") + ")$", re.I))
        except re.error as e:
            print(f"UYARI: --giris-yolu geçersiz, atlandı: {y} ({e})")
    return out

GIRIS_MAKS_GOVDE = 1 << 20

def giris_alanlari(govde, content_type, sorgu=(), hesap_alanlari=frozenset()):
    """Giriş isteğindeki (hesaplar, şifre_var_mı). Şifrenin KENDİSİ saklanmaz.
    Aynı istekte birden çok hesap değeri varsa HEPSİ döner: 'user=rastgele&user=kurban'
    gönderen saldırgan, sunucunun hangisini okuduğundan bağımsız olarak kurbanın sayacına yazılır.
    Okunamayan/aşırı büyük gövde de deneme sayılır (sayaçtan kaçma yolu olmasın)."""
    ct, ciftler, sifre = (content_type or "").lower(), list(sorgu), False
    if govde and len(govde) > GIRIS_MAKS_GOVDE:
        sifre = True
    elif "multipart/form-data" in ct:
        ciftler += multipart_alanlari_adli(govde, content_type)
    elif govde and ("json" in ct or govde.lstrip()[:1] in (b"{", b"[")):
        def cift(kv):
            for k, v in kv:
                if isinstance(v, (str, int, float)):
                    ciftler.append((str(k), str(v)))
                elif isinstance(v, list):
                    ciftler.extend((str(k), str(x)) for x in v[:20] if isinstance(x, (str, int)))
            return None
        try:
            json.loads(govde, object_pairs_hook=cift)
        except (ValueError, RecursionError):
            sifre = True
    elif govde:
        ciftler += urllib.parse.parse_qsl(govde.decode("utf-8", "ignore"), keep_blank_values=True)
    hesaplar = {}
    for ad, deger in ciftler:
        if len(ad) > 80:
            continue
        if _SIFRE_ALANI_RX.search(ad):
            sifre = True
        elif deger.strip() and (ad.lower() in hesap_alanlari or _HESAP_ALANI_RX.search(ad)):
            hesaplar[unicodedata.normalize("NFKC", deger[:400]).strip().casefold()[:200]] = 1
    return tuple(hesaplar), sifre

def giris_basarili_mi(durum, konum, icerik_turu, govde_metni, giris_yolu):
    """Sunucunun yanıtından sonucu çıkarır. True/False; None = sunucu hatası (sayılmaz)."""
    if durum >= 500:
        return None
    if durum >= 400:
        return False
    if 300 <= durum < 400:                       # başarılı giriş başka sayfaya, hata yine girişe yönlendirir
        hedef = yol_normalize(urlparse(konum or "").path or "/")
        return hedef != giris_yolu and not GIRIS_OTO_RX.search(hedef) and not re.search(r"error|hata|fail|invalid", konum or "", re.I)
    if "html" in (icerik_turu or "").lower():    # form yeniden gösterildi
        return False
    if durum == 204:
        return True
    g = govde_metni or ""
    return bool(_GIRIS_OLUMLU_RX.search(g)) and not _GIRIS_OLUMSUZ_RX.search(g)

def hesap_gizle(hesap):
    """Kayıtlara kişisel veri yazmamak için: ali@ornek.com -> al***om"""
    return "***" if len(hesap) < 6 else f"{hesap[:2]}***{hesap[-2:]}"

class GirisKoruma:
    MAKS_TANINAN, TANINAN_SURE, MAKS_HESAP = 200_000, 30 * 86400, 5

    def __init__(self, ip_esik=6, ip_pencere=120, hesap_esik=20, hesap_pencere=900):
        self.ip_esik, self.ip_pencere = max(ip_esik, 1), ip_pencere
        self.hesap_esik, self.hesap_pencere = max(hesap_esik, 1), hesap_pencere
        self._ip, self._hesap, self._taninan = {}, {}, OrderedDict()
        self._kilit = threading.Lock()

    @staticmethod
    def ip_anahtari(ip):
        """IPv6'da tek kişiye en az /64 verilir: adres değiştirerek sınır aşılmasın."""
        if ":" not in ip:
            return ip
        try:
            return str(ipaddress.ip_network(ip + "/64", strict=False))
        except ValueError:
            return ip

    @staticmethod
    def _taze(tablo, anahtar, simdi, pencere, maks):
        d = tablo.get(anahtar)
        if d is None:
            d = tablo[anahtar] = deque(maxlen=maks)
        while d and simdi - d[0] > pencere:
            d.popleft()
        return d

    def dene(self, ip, hesaplar, simdi, ip_say=True):
        """Döner: (karar, anahtarlar). karar: None (izin) | "ip" (girişe ara ver) |
        "yasak" (ısrar: IP'yi yasakla) | "hesap" (bu hesap için yeni IP'lere ara ver)."""
        ip = self.ip_anahtari(ip)
        with self._kilit:
            if ip_say:
                d = self._taze(self._ip, ip, simdi, self.ip_pencere, 3 * self.ip_esik)
                d.append(simdi)
                if len(d) >= 3 * self.ip_esik:
                    return "yasak", ()
                if len(d) > self.ip_esik:
                    return "ip", ()
            if len(hesaplar) > self.MAKS_HESAP:       # normal bir giriş formu bunu yapmaz
                return "hesap", ()
            # Hesap sahibinin daha önce girdiği IP'nin sayacı AYRIDIR: saldırgan başka IP'lerden
            # deneyerek onu kilitleyemez.
            anahtarlar = [(h, ip) if (h, ip) in self._taninan else h for h in hesaplar]
            sayaclar = [self._taze(self._hesap, a, simdi, self.hesap_pencere, self.hesap_esik) for a in anahtarlar]
            if any(len(d) >= self.hesap_esik for d in sayaclar):
                return "hesap", ()
            for d in sayaclar:
                d.append(simdi)
        return None, tuple(anahtarlar)

    def sonuc(self, ip, hesaplar, anahtarlar, simdi, basarili):
        """basarili: True → deneme sayaçtan düşülür ve IP tanınır; None → yalnızca düşülür."""
        if basarili is False:
            return
        ip = self.ip_anahtari(ip)
        with self._kilit:
            for tablo, a in [(self._ip, ip)] + [(self._hesap, a) for a in anahtarlar]:
                d = tablo.get(a)
                if d and simdi in d:
                    d.remove(simdi)
            if basarili and len(hesaplar) == 1:       # birden çok hesap varsa hangisi girdi bilinmez
                self._taninan[(hesaplar[0], ip)] = simdi
                self._taninan.move_to_end((hesaplar[0], ip))
                if len(self._taninan) > self.MAKS_TANINAN:
                    self._taninan.popitem(last=False)

    def temizle(self, simdi):
        with self._kilit:
            for tablo, pencere in ((self._ip, self.ip_pencere), (self._hesap, self.hesap_pencere)):
                for k in [k for k, d in tablo.items() if not d or simdi - d[-1] > pencere]:
                    del tablo[k]
            while self._taninan and simdi - next(iter(self._taninan.values())) > self.TANINAN_SURE:
                self._taninan.popitem(last=False)

# ============================================================================
# Arama motoru botu taklit tespiti: UA "Googlebot" diyor ama GERÇEKTEN Google'a mı ait?
# Çift yönlü DNS doğrulaması: önce ters-DNS (PTR), sonra o hostname'in ileri DNS'i (A kaydı)
# GERÇEKTEN aynı IP'ye dönüyor mu kontrol edilir (yalnızca PTR'a güvenmek sahteye açıktır).
# ============================================================================
IDDIA_EDEN_BOT_LISTESI = [
    ("Googlebot", "googlebot", (".googlebot.com", ".google.com")),
    ("Bingbot", "bingbot", (".search.msn.com",)),
    ("Yandex", "yandexbot", (".yandex.com", ".yandex.ru", ".yandex.net")),
]

class BotDogrulayici:
    """Sonuçlar süreli önbelleğe alınır. DNS'in GEÇİCİ hatası 'sahte bot' sayılmaz: yoksa kısa
    bir DNS kesintisi gerçek Googlebot'u yasaklatıp siteyi arama sonuçlarından düşürebilir."""
    def __init__(self, dogru_sn=86400, yanlis_sn=600, belirsiz_sn=30):
        self._sure = {True: dogru_sn, False: yanlis_sn, None: belirsiz_sn}
        self._onbellek = {}  # (ip, sonekler) -> (sonuç, bitiş)

    def iddia_edilen_bot(self, ua):
        ua_kucuk = ua.lower()
        for ad, desen, sonekler in IDDIA_EDEN_BOT_LISTESI:
            if desen in ua_kucuk:
                return ad, sonekler
        return None, None

    def dogrula(self, ip, izinli_sonekler):
        """True: gerçek, False: sahte, None: DNS yanıt vermedi (belirsiz)."""
        anahtar = (ip, izinli_sonekler)
        v = self._onbellek.get(anahtar)
        if v and v[1] > time.time():
            return v[0]
        try:
            hostname = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
            if hostname.endswith(izinli_sonekler):
                adresler = {x[4][0] for x in socket.getaddrinfo(hostname, None)}
                sonuc = ip in adresler
            else:
                sonuc = False
        except socket.herror as e:
            sonuc = False if e.errno in (1, 4) else None   # HOST_NOT_FOUND / NO_DATA kesindir
        except Exception:
            sonuc = None
        self._onbellek[anahtar] = (sonuc, time.time() + self._sure[sonuc])
        return sonuc

    def temizle(self, simdi):
        for k in [k for k, v in list(self._onbellek.items()) if v[1] <= simdi]:
            self._onbellek.pop(k, None)

    def kontrol_et(self, ip, ua):
        """Döner: ('guvenilir', ad) | ('sahte', ad) | (None, None)"""
        ad, sonekler = self.iddia_edilen_bot(ua)
        if not ad:
            return None, None
        sonuc = self.dogrula(ip, sonekler)
        if sonuc is None:
            return None, None
        return ("guvenilir" if sonuc else "sahte"), ad

# ============================================================================
# Tehdit istihbaratı: herkese açık kötü-IP listelerini periyodik indirir.
# Ağ hatasında ÇÖKMEZ, eski listeyi korur; ana döngüyü bloklamaması için
# güncelleme ayrı bir arka plan thread'inde çalıştırılır.
# ============================================================================
def _ip_satir_ayristir(satir):
    """Tek satırdan 0+ ip_network çıkarır: CIDR, düz IP veya 'a.b.c.d-a.b.c.e' aralığı.
       Yorum (# ;), sekme/boşlukla ayrılmış ek alanlar temizlenir. Hatalı satır atlanır."""
    satir = satir.strip()
    if not satir or satir[0] in "#;":
        return []
    for ayr in (";", "#", "\t", " ", ","):
        if ayr in satir:
            satir = satir.split(ayr, 1)[0].strip()
    if not satir:
        return []
    try:
        if "-" in satir and "/" not in satir and satir.count(".") >= 2:
            a, b = satir.split("-", 1)
            return list(ipaddress.summarize_address_range(
                ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip())))
        return [ipaddress.ip_network(satir, strict=False)]
    except Exception:
        return []

def _liste_ayristir(metin):
    aglar = []
    for satir in metin.splitlines():
        aglar.extend(_ip_satir_ayristir(satir))
    return aglar

# Geriye dönük uyumluluk için eski adlar
_spamhaus_ayristir = _liste_ayristir
_duz_ip_ayristir = _liste_ayristir

# Herkese açık, köklü tehdit beslemeleri. Hepsi IP/CIDR listesidir; tek ayrıştırıcı
# (_liste_ayristir) hepsini işler. DÜRÜST NOT: beslemelerin kalitesi değişir — çok
# agresif bir liste yanlış-pozitif üretebilir; bu yüzden --istihbarat-kaynak-yok ve
# --istihbarat-dosyasi ile besleme kümesi tamamen özelleştirilebilir.
TEHDIT_KAYNAKLARI = [
    ("Spamhaus DROP",     "https://www.spamhaus.org/drop/drop.txt",                _liste_ayristir),
    ("Spamhaus EDROP",    "https://www.spamhaus.org/drop/edrop.txt",               _liste_ayristir),
    ("blocklist.de",      "https://lists.blocklist.de/lists/all.txt",              _liste_ayristir),
    ("FireHOL level1",    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", _liste_ayristir),
    ("Tor çıkış düğümleri","https://check.torproject.org/torbulkexitlist",          _liste_ayristir),
    ("abuse.ch Feodo C2", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", _liste_ayristir),
    ("CINS Army",         "https://cinsscore.com/list/ci-badguys.txt",             _liste_ayristir),
    ("ET compromised",    "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", _liste_ayristir),
]

class _IPEslestirici:
    """Hızlı IP eşleştirme. CIDR blokları önek-uzunluğuna göre set'lere gruplanır;
       bir IP, yalnızca MEVCUT önek uzunlukları için maskelenip set'te aranır. Böylece
       eşleştirme O(binlerce blok) yerine O(farklı önek uzunluğu sayısı ~birkaç on)
       olur. Tek-host IP'ler /32 (ya da /128) kovasında, yani zaten O(1). Bellek-dostu
       memoizasyon tekrarlı (saldırgan) IP'leri hızlandırır."""
    __slots__ = ("v4", "v6", "v4_plen", "v6_plen", "_memo")
    def __init__(self):
        self.v4 = {}; self.v6 = {}            # önek_uzunlugu -> set(ağ_adresi_int)
        self.v4_plen = (); self.v6_plen = ()  # mevcut önek uzunlukları (sıralı)
        self._memo = {}
    def ekle(self, ag):
        d = self.v4 if ag.version == 4 else self.v6
        d.setdefault(ag.prefixlen, set()).add(int(ag.network_address))
    def hazirla(self):
        self.v4_plen = tuple(sorted(self.v4)); self.v6_plen = tuple(sorted(self.v6))
    def icinde(self, ip_str):
        m = self._memo.get(ip_str)
        if m is not None:
            return m
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        ai = int(addr); hit = False
        if addr.version == 4:
            v4 = self.v4
            for p in self.v4_plen:
                if (ai & ((0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF)) in v4[p]:
                    hit = True; break
        else:
            v6 = self.v6; tam = (1 << 128) - 1
            for p in self.v6_plen:
                if (ai & ((tam << (128 - p)) & tam)) in v6[p]:
                    hit = True; break
        if len(self._memo) < 100_000:
            self._memo[ip_str] = hit
        return hit
    def sayi(self):
        return sum(len(s) for s in self.v4.values()) + sum(len(s) for s in self.v6.values())
    def ozet(self):
        host = len(self.v4.get(32, ())) + len(self.v6.get(128, ()))
        return host, self.sayi() - host

class TehditIstihbarati:
    def __init__(self, kaynaklar=TEHDIT_KAYNAKLARI, log_fn=print, yerel_dosyalar=None):
        self.kaynaklar = list(kaynaklar)
        self.log = log_fn
        self.yerel_dosyalar = list(yerel_dosyalar or [])
        self.eslestirici = _IPEslestirici()
        self.degisti = None          # çok süreçte yeni listeyi diğerlerine duyurur

    def guncelle(self):
        yeni = _IPEslestirici()
        toplam = 0
        # 1) Yerel dosyalar (ağ gerektirmez — offline/özel listeler; her zaman yüklenir)
        for yol in self.yerel_dosyalar:
            try:
                with open(yol, encoding="utf-8", errors="ignore") as f:
                    parcalar = _liste_ayristir(f.read())
                for ag in parcalar:
                    yeni.ekle(ag)
                toplam += len(parcalar)
                self.log(f"[İstihbarat] yerel {yol}: {len(parcalar)} ağ yüklendi")
            except Exception as e:
                self.log(f"[İstihbarat] yerel {yol} okunamadı: {e}")
        # 2) Ağ beslemeleri (hata halinde o besleme atlanır, diğerleri yüklenir)
        for ad, url, ayristirici in self.kaynaklar:
            try:
                with urllib.request.urlopen(url, timeout=20) as r:
                    metin = r.read().decode("utf-8", "ignore")
                parcalar = ayristirici(metin)
                for ag in parcalar:
                    yeni.ekle(ag)
                toplam += len(parcalar)
                self.log(f"[İstihbarat] {ad}: {len(parcalar)} ağ yüklendi")
            except Exception as e:
                self.log(f"[İstihbarat] {ad} indirilemedi, atlanıyor: {e}")
        # Atomik takas: en az bir kayıt varsa yeni listeyi yayına al
        if yeni.sayi() > 0:
            yeni.hazirla()
            self.eslestirici = yeni
            if self.degisti is not None:
                self.degisti(yeni)
            host, cidr = yeni.ozet()
            self.log(f"[İstihbarat] toplam {yeni.sayi()} benzersiz ağ aktif "
                     f"(tek-host={host}, cidr-blok={cidr})")

    def periyodik_baslat(self, aralik_sn, durdur_kontrolu):
        def dongu():
            while not durdur_kontrolu():
                self.guncelle()
                for _ in range(int(aralik_sn)):
                    if durdur_kontrolu():
                        return
                    time.sleep(1)
        threading.Thread(target=dongu, daemon=True).start()

    def kotu_mu(self, ip):
        return self.eslestirici.icinde(ip)

def istihbarat_kur(a, log_fn=print):
    """CLI argümanlarından TehditIstihbarati kurar (yerleşik + özel beslemeler + yerel dosyalar)."""
    kaynaklar = [] if a.istihbarat_kaynak_yok else list(TEHDIT_KAYNAKLARI)
    for url in (x.strip() for x in a.istihbarat_kaynak.split(",") if x.strip()):
        kaynaklar.append((url.split("//")[-1][:40], url, _liste_ayristir))
    yerel = [x.strip() for x in a.istihbarat_dosyasi.split(",") if x.strip()]
    return TehditIstihbarati(kaynaklar=kaynaklar, log_fn=log_fn, yerel_dosyalar=yerel)

# ============================================================================
# Telegram bildirimi: yapılandırılmamışsa sessizce atlanır; ağ hatası ana akışı etkilemez
# (arka plan thread'inde, hatası yutularak gönderilir).
# ============================================================================
def telegram_bildir(token, chat_id, mesaj, log_fn=print):
    if not token or not chat_id:
        return
    def _gonder():
        try:
            veri = urllib.parse.urlencode({"chat_id": chat_id, "text": mesaj}).encode()
            url = f"https://api.telegram.org/bot{token}/sendMessage"
            urllib.request.urlopen(urllib.request.Request(url, data=veri, method="POST"), timeout=8)
        except Exception as e:
            log_fn(f"[Telegram] Bildirim gönderilemedi (engelleme işlemi etkilenmedi): {e}")
    threading.Thread(target=_gonder, daemon=True).start()

# ============================================================================
# Aktif bağlantı izleme (Slowloris/bağlantı-tüketme tarzı DoS göstergesi):
# log dosyasından değil, `ss -ant` çıktısından okunur — tek bir IP'nin aşırı sayıda
# EŞZAMANLI bağlantı tuttuğu durumları yakalar (bu, log'a yazılmadan önce olur).
# ============================================================================
_SS_PEER_RX = re.compile(r"^(ESTAB|SYN-RECV)\s+\S+\s+\S+\s+\S+\s+(\S+):(\d+)\s*$", re.M)

def baglanti_sayilarini_oku():
    try:
        r = subprocess.run(["ss", "-ant"], capture_output=True, text=True, timeout=5)
    except FileNotFoundError:
        return None  # 'ss' kurulu değil (bazı Termux/minimal kurulumlarda olabilir), zarifçe atla
    except Exception:
        return None
    sayac = Counter()
    for _, ip, _port in _SS_PEER_RX.findall(r.stdout):
        sayac[ip] += 1
    return sayac

def baglanti_izleyici_baslat(esik, aralik_sn, geri_cagri, durdur_kontrolu):
    def dongu():
        ss_yok_uyarisi_verildi = False
        while not durdur_kontrolu():
            sayac = baglanti_sayilarini_oku()
            if sayac is None:
                if not ss_yok_uyarisi_verildi:
                    geri_cagri(None, None)  # 'ss' yok uyarısı bir kez verilsin
                    ss_yok_uyarisi_verildi = True
                return
            for ip, n in sayac.items():
                if n >= esik:
                    geri_cagri(ip, n)
            for _ in range(int(aralik_sn)):
                if durdur_kontrolu():
                    return
                time.sleep(1)
    threading.Thread(target=dongu, daemon=True).start()

# ============================================================================
# Engelleme yöneticisi: KURU ÇALIŞTIRMA varsayılan, beyaz liste + özel IP koruması,
# süreli (geçici) engelleme, JSON'a kalıcı kayıt, ARTAN CEZA SÜRESİ (tekrar eden
# ihlallerde süre katlanarak artar), Telegram bildirimi.
# ============================================================================
OZEL_AGLAR = [ipaddress.ip_network(a) for a in
              ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]

class YasakYoneticisi:
    def __init__(self, durum_dosyasi, beyaz_liste=None, sure_sn=3600, gercek_uygula=False, log_fn=print,
                 artan_ceza=True, maks_sure_sn=7 * 24 * 3600, carpan=3,
                 telegram_token=None, telegram_chat=None, korunan_aglar=()):
        self.korunan_aglar = list(korunan_aglar)   # CDN adresleri: yasaklamak herkesi keser
        self._duvar_kuyruk, self._duvar_isci = queue.Queue(), None
        self._kirli, self._sonraki_yazim, self._yazim_kilidi = False, 0.0, threading.Lock()
        self.durum_dosyasi = durum_dosyasi
        self.beyaz_liste = set(beyaz_liste or [])
        self.sure_sn = sure_sn
        self.gercek_uygula = gercek_uygula
        self.log = log_fn
        self.artan_ceza = artan_ceza
        self.maks_sure_sn = maks_sure_sn
        self.carpan = carpan
        self.telegram_token = telegram_token
        self.telegram_chat = telegram_chat
        self.yasakli = {}
        self.ihlal_sayisi = {}  # IP -> kaç kez engellendi (engel kalkса BİLE kalıcı kalır)
        self._kilit = threading.Lock()
        self.oku()

    def oku(self):
        if os.path.exists(self.durum_dosyasi):
            try:
                with open(self.durum_dosyasi) as f:
                    veri = json.load(f)
                    self.yasakli = veri.get("yasakli", veri)  # eski format (v1) ile de uyumlu
                    self.ihlal_sayisi = veri.get("ihlal_sayisi", {})
            except Exception:
                self.yasakli, self.ihlal_sayisi = {}, {}

    def _kaydet(self):
        """Listeyi 'yazılacak' olarak işaretler (_kilit altında çağrılır). Diske arka plan işçisi yazar: çok IP'li
        saldırıda her yasakta tüm listeyi yazmak, kilidi bekleyen bütün ziyaretçileri yavaşlatıyordu."""
        self._kirli = self.gercek_uygula   # deneme sırasındaki 'engellenirdi' kayıtları gerçek yasağa dönüşmesin

    def _diske_yaz(self):
        with self._yazim_kilidi:         # kapanırken yarım kalmış yazma varsa bitmesi beklenir
            self._yaz()

    def _yaz(self):
        with self._kilit:
            if not self._kirli:
                return
            self._kirli = False
            veri = {"yasakli": dict(self.yasakli), "ihlal_sayisi": dict(self.ihlal_sayisi)}
        t = time.monotonic()
        try:
            gecici = self.durum_dosyasi + ".tmp"
            with open(gecici, "w") as f:
                json.dump(veri, f)
            os.replace(gecici, self.durum_dosyasi)   # yarım yazılmış dosya kalmasın
        except Exception as e:
            self.log(f"[HATA] Durum dosyası kaydedilemedi: {e}")
        simdi = time.monotonic()
        self._sonraki_yazim = simdi + max(1.0, 20 * (simdi - t))    # yazma, sürenin en çok ~%5'ini alsın

    # ---- Güvenlik duvarı: komutlar tek bir arka plan işçisinde SIRAYLA çalışır; istek
    # iptables'ı beklemez. IPv6 adresleri için ip6tables kullanılır. ----
    def _duvar_iste(self, eylem, ip):
        with self._kilit:
            if self._duvar_isci is None:
                self._duvar_isci = threading.Thread(target=self._duvar_dongu, daemon=True)
                self._duvar_isci.start()
        self._duvar_kuyruk.put((eylem, ip))

    def _duvar_calistir(self, ip, *arg):
        prog = "ip6tables" if ":" in ip else "iptables"
        return subprocess.run([prog, "-w", *arg, "INPUT", "-s", ip, "-j", "DROP"],
                              check=False, capture_output=True, text=True, timeout=10)

    def _duvar_dongu(self):
        while True:
            isler = [self._duvar_kuyruk.get()]
            if self._kirli and (bekle := self._sonraki_yazim - time.monotonic()) > 0:
                time.sleep(min(bekle, 10))    # bu arada WAF'ın kendisi zaten engelliyor (engelli_mi)
            while not self._duvar_kuyruk.empty():
                isler.append(self._duvar_kuyruk.get())
            self._diske_yaz()                 # önce kayıt, sonra kural: çökmede sahipsiz kural kalmasın
            for eylem, ip in isler:
                self._duvar_uygula(eylem, ip)

    def _duvar_uygula(self, eylem, ip):
        try:
            if eylem == "ekle":
                if self._duvar_calistir(ip, "-C").returncode != 0:   # kural zaten varsa çoğaltma
                    r = self._duvar_calistir(ip, "-I")
                    if r.returncode != 0:
                        self.log(f"[HATA] Güvenlik duvarı kuralı EKLENEMEDİ ({ip}): {(r.stderr or '').strip()[:200]}")
            else:
                for _ in range(20):   # eski sürümden kalmış yinelenen kurallar dahil
                    if self._duvar_calistir(ip, "-D").returncode != 0:
                        break
        except Exception as e:
            self.log(f"[HATA] Güvenlik duvarı komutu çalıştırılamadı ({ip}): {e}")
        finally:
            self._duvar_kuyruk.task_done()

    def duvari_geri_yukle(self):
        """Yeniden başlatmada süresi dolmamış yasakları güvenlik duvarına tekrar uygular."""
        if self.gercek_uygula:
            for ip, v in list(self.yasakli.items()):
                if v["bitis"] > time.time() and not self.guvenli_mi(ip):
                    self._duvar_iste("ekle", ip)

    def _sure_hesapla(self, ip):
        if not self.artan_ceza:
            return self.sure_sn, self.ihlal_sayisi.get(ip, 0) + 1
        n = self.ihlal_sayisi.get(ip, 0)
        sure = min(self.sure_sn * (self.carpan ** n), self.maks_sure_sn)
        return sure, n + 1

    def guvenli_mi(self, ip):
        if ip in self.beyaz_liste:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return any(addr in ag for ag in OZEL_AGLAR) or any(addr in ag for ag in self.korunan_aglar)

    def engelli_mi(self, ip):
        with self._kilit:
            v = self.yasakli.get(ip)
            return bool(v and v["bitis"] > time.time())

    def yasakla(self, ip, sebep):
        if self.guvenli_mi(ip):
            return False
        with self._kilit:
            if ip in self.yasakli and self.yasakli[ip]["bitis"] > time.time():
                return False
            sure, ihlal_no = self._sure_hesapla(ip)
            self.ihlal_sayisi[ip] = ihlal_no
            bitis = time.time() + sure
            self.yasakli[ip] = {"sebep": sebep, "bitis": bitis, "sure": sure, "ihlal_no": ihlal_no,
                                 "zaman": datetime.datetime.now().isoformat(timespec="seconds")}
            self._kaydet()
        saat = sure / 3600
        if self.gercek_uygula:
            self._duvar_iste("ekle", ip)
            mesaj = f"[ENGELLENDİ] {ip} — {sebep} ({ihlal_no}. ihlal, {saat:.1f} saat)"
        else:
            mesaj = (f"[KURU-ÇALIŞTIRMA] {ip} engellenirdi — {sebep} "
                     f"({ihlal_no}. ihlal, {saat:.1f} saat)  (gerçek uygulamak için --gercek-uygula)")
        self.log(mesaj)
        telegram_bildir(self.telegram_token, self.telegram_chat,
                         f"🛡 HYDROGENWAF\n{ip} — {sebep}\n{ihlal_no}. ihlal, {saat:.1f} saat"
                         f"{'' if self.gercek_uygula else ' (KURU ÇALIŞTIRMA)'}", log_fn=self.log)
        return True

    def suresi_dolanlari_kaldir(self):
        simdi = time.time()
        with self._kilit:
            kaldirilan = [ip for ip, v in self.yasakli.items() if v["bitis"] <= simdi]
            for ip in kaldirilan:
                del self.yasakli[ip]
            if len(self.ihlal_sayisi) > 200_000:   # bellek sınırı: yalnızca tekrar edenleri tut
                self.ihlal_sayisi = {k: n for k, n in self.ihlal_sayisi.items() if n > 1 or k in self.yasakli}
            if kaldirilan:
                self._kaydet()
        for ip in kaldirilan:
            if self.gercek_uygula:
                self._duvar_iste("sil", ip)
            self.log(f"[SÜRE DOLDU] {ip} için engel kaldırıldı")
        return kaldirilan

# ============================================================================
# PROXY MODU: tail -f yerine satır-içi (inline) ters vekil sunucu olarak çalışma.
# ModSecurity'nin yaptığı gibi: istek sunucuya ulaşmadan ÖNCE incelenir.
# DÜRÜST SINIR: Burada TLS çözülmez (düz HTTP dinler). CDN'iniz orijine HTTPS ile
# bağlanıyorsa (Cloudflare "Full/Full Strict"), önüne stunnel/nginx gibi olgun bir
# TLS sonlandırıcı koymanız gerekir — bunu kendimiz yazmak, fail-closed bir araçta
# az-test-edilmiş TLS kodunun siteyi tamamen düşürme riskini göze almak demektir.
# ============================================================================
VARSAYILAN_GUVENILIR_AGLAR = [
    # Cloudflare'in yayınladığı IPv4 aralıkları (https://www.cloudflare.com/ips/).
    # Başka bir CDN kullanıyorsanız --guvenilir-ag ile kendi aralıklarınızı EKLEYİN.
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
GERCEK_IP_BASLIKLARI = ["CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Forwarded-For"]

class GuvenilirAglar:
    def __init__(self, ekstra_cidrler=None, sadece=False):
        # sadece=True: varsayılan Cloudflare listesini ATLA, yalnızca verilen aralıklara güven
        temel = [] if sadece else list(VARSAYILAN_GUVENILIR_AGLAR)
        aglar = temel + list(ekstra_cidrler or [])
        self.aglar = []
        for a in aglar:
            try:
                self.aglar.append(ipaddress.ip_network(a.strip()))
            except ValueError:
                pass

    def guvenilir_mi(self, peer_ip):
        try:
            addr = ipaddress.ip_address(peer_ip)
        except ValueError:
            return False
        return any(addr in ag for ag in self.aglar)

def _ip_gecerli(deger):
    try:
        a = ipaddress.ip_address((deger or "").strip())
    except ValueError:
        return None
    return str(getattr(a, "ipv4_mapped", None) or a)

def gercek_ip_belirle(peer_ip, headers, guvenilir_aglar, ip_basligi=""):
    """Başlık yalnızca GERÇEK TCP bağlantısı güvenilir bir CDN IP'sindense dikkate alınır.
    Geçersiz (IP olmayan) değerler atlanır. ip_basligi verilirse YALNIZCA o başlığa bakılır:
    önünüzdeki sunucu Cloudflare değilse istemci CF-Connecting-IP'yi kendisi uydurabilir."""
    if not guvenilir_aglar.guvenilir_mi(peer_ip):
        return peer_ip
    for ad in ([ip_basligi] if ip_basligi else GERCEK_IP_BASLIKLARI):
        deger = headers.get(ad)
        if not deger:
            continue
        if ad.lower() == "x-forwarded-for":
            # Sağdan sola: kendi vekillerimizi atla, ilk yabancı adres gerçek istemcidir
            for parca in reversed(",".join(headers.get_all(ad)).split(",")):
                ip = _ip_gecerli(parca)
                if ip is None:
                    break
                if not guvenilir_aglar.guvenilir_mi(ip):
                    return ip
        elif (ip := _ip_gecerli(deger)):
            return ip
    return peer_ip

def json_alanlari(govde_bytes):
    """JSON'daki TÜM anahtarları ve metin değerlerini toplar. Yinelenen anahtarlar da görülür
    ({"a":"saldırı","a":"x"} ile gizleme yapılamaz). Geçersizse istisna fırlatır."""
    out = []
    def gez(v):
        yigin = [v]
        while yigin:
            x = yigin.pop()
            if isinstance(x, str):
                out.append(x)
            elif isinstance(x, list):
                yigin.extend(x)
    def cift(ciftler):
        for k, v in ciftler:
            out.append(k)
            if k in ("@type", "$type") and isinstance(v, str):   # sınıf adı yalnızca bu anahtarla birlikte anlamlı
                out.append(f'"{k}":"{v}"')
            gez(v)
        return None
    gez(json.loads(govde_bytes, object_pairs_hook=cift))
    return out

def smuggling_supheli_mi(headers):
    """HTTP Request Smuggling klasik göstergesi: Content-Length VE Transfer-Encoding
    aynı anda varsa (CL.TE/TE.CL atlatma tekniği), ya da Host başlığı tekrarlanmışsa
    (önbellek zehirleme/atlatma göstergesi). Proxy'ler için özellikle önemlidir."""
    anahtarlar = [k.lower() for k, _ in (headers.items() if hasattr(headers, "items") else headers)]
    if "content-length" in anahtarlar and "transfer-encoding" in anahtarlar:
        return "Content-Length VE Transfer-Encoding birlikte (HTTP Request Smuggling göstergesi)"
    if anahtarlar.count("host") > 1:
        return "Birden fazla Host başlığı (istek kaçakçılığı/önbellek zehirleme göstergesi)"
    return None

def null_byte_var_mi(metin):
    return "\x00" in metin or "%00" in metin.lower()

# ---- (Yalnızca proxy modu) Anlık eşzamanlı bağlantı sayacı ----
# DÜRÜST FARK: log modundaki `ss -ant` tabanlı izleme PERİYODİKTİR (her birkaç saniyede
# bir); bu ise proxy'nin KENDİ tuttuğu bağlantıları ANLIK sayar — tespit gecikmesi yoktur,
# ama yalnızca BU ARACA gelen bağlantıları görür (sunucudaki başka servisleri görmez).
class AnlikBaglantiSayaci:
    def __init__(self, esik):
        self.esik = esik
        self.sayac = defaultdict(int)
        self._kilit = threading.Lock()

    def baglanti_ac(self, ip):
        with self._kilit:
            self.sayac[ip] += 1
            return self.sayac[ip]

    def baglanti_kapat(self, ip):
        with self._kilit:
            n = self.sayac.get(ip, 0) - 1
            if n > 0:
                self.sayac[ip] = n
            else:
                self.sayac.pop(ip, None)

    def esik_asildi_mi(self, ip):
        with self._kilit:
            return self.sayac.get(ip, 0) >= self.esik

# ---- (Yalnızca proxy modu) Giden yanıta eksik güvenlik başlıklarını ekleme ----
VARSAYILAN_GUVENLIK_BASLIKLARI = {
    "Strict-Transport-Security": "max-age=31536000",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}

# ---- (Yalnızca proxy modu) Güçlü CSP: XSS'e karşı ikinci katman ----
# İmza taramasını atlatan bir XSS sayfaya girse bile tarayıcı onu ÇALIŞTIRMAZ: satır içi <script>,
# onerror= gibi olay kodları, javascript: bağlantıları, eval ve izinsiz sitelerden gelen betikler kapalıdır.
# DÜRÜST SINIRLAR: Sitenin KENDİ alanına yüklenmiş zararlı bir .js dosyasını ya da izin verilen bir CDN'deki
# kötüye kullanılabilir kütüphaneyi durdurmaz; betiksiz HTML enjeksiyonunu (sahte form/metin) önlemez.
# WAF sayfadaki betiklere otomatik nonce EKLEMEZ: hangi betiğin siteye, hangisinin saldırgana ait olduğunu
# bilemez, saldırganın betiğini de onaylamış olurdu. Satır içi betikler yöneticinin verdiği özetle açılır.
CSP_GUCLU = {
    "default-src": ("'self'",), "script-src": ("'self'",), "script-src-attr": ("'none'",),
    "style-src": ("'self'", "'unsafe-inline'"),          # satır içi stil betik çalıştırmaz; kapatmak siteleri bozar
    "img-src": ("'self'", "data:", "https:"), "font-src": ("'self'", "data:", "https:"),
    "object-src": ("'none'",), "base-uri": ("'self'",), "form-action": ("'self'",), "frame-ancestors": ("'self'",),
}
_CSP_EK_DIREKTIFLER = ("connect-src", "frame-src", "worker-src", "media-src", "manifest-src")   # verilmezse default/script-src geçerli
_CSP_ADRES_RX = re.compile(r"(?:(https?|wss?)://)?((?:\*\.)?(?:[a-z0-9_-]+\.)+[a-z0-9-]*[a-z][a-z0-9-]*|localhost|\d{1,3}(?:\.\d{1,3}){3})"
                           r"(:\d{1,5})?(/[^\s;,'\"?#]*)?\Z", re.I)
_CSP_OZET_RX = re.compile(r"sha(?:256-[A-Za-z0-9+/_-]{43}=|384-[A-Za-z0-9+/_-]{64}|512-[A-Za-z0-9+/_-]{86}==)\Z")
# Herkesin dosya yayımlayabildiği ya da JSONP/eski kütüphane barındıran adresler: tamamına izin vermek CSP'yi deler
_CSP_GENEL_CDN = ("cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "ajax.googleapis.com", "www.google.com", "accounts.google.com",
                  "raw.githack.com", "cdn.statically.io", "esm.sh", "s3.amazonaws.com", "storage.googleapis.com")

def csp_guclu_kur(izinler=()):
    """'direktif=kaynak' izinlerini güçlü politikaya ekler. Döner: (direktif sözlüğü, uyarılar).
    Korumayı anlamsızlaştıran değerde ValueError verir (sessizce zayıflamak yerine başlamaz)."""
    politika, uyarilar = {k: list(v) for k, v in CSP_GUCLU.items()}, []
    for izin in izinler:
        ad, _, kaynak = izin.partition("=")
        ad, kaynak = ad.strip().lower(), kaynak.strip().strip("'\"")
        ad = ad if ad in CSP_GUCLU or ad in _CSP_EK_DIREKTIFLER else ad + "-src"
        if not kaynak or (ad not in CSP_GUCLU and ad not in _CSP_EK_DIREKTIFLER):
            raise ValueError(f"'{izin}' anlaşılmadı. Örnek: script-src=https://cdn.site.com/a.js")
        if ad in ("default-src", "object-src", "base-uri"):
            raise ValueError(f"'{izin}': {ad} gevşetilemez (korumayı bozar); connect-src, frame-src gibi dar bir direktif kullanın")
        betik, k = ad in ("script-src", "script-src-attr", "worker-src"), kaynak.lower()
        if _CSP_OZET_RX.match(kaynak):
            if ad not in ("script-src", "script-src-attr"):
                raise ValueError(f"'{izin}': özet yalnızca script-src ve script-src-attr için kullanılır")
            yeni = (["'unsafe-hashes'"] if ad == "script-src-attr" else []) + [f"'{kaynak}'"]
        elif ad == "script-src-attr":
            raise ValueError(f"'{izin}': script-src-attr yalnızca özet (sha256-...) kabul eder")
        elif k in ("unsafe-eval", "wasm-unsafe-eval") and ad == "script-src":
            yeni = [f"'{k}'"]
            if k == "unsafe-eval":
                uyarilar.append("unsafe-eval açıldı: eval() kullanan kod üzerinden XSS mümkün olur, gerekmiyorsa kaldırın")
        elif k == "blob:" and ad != "script-src" or k in ("data:", "https:") and not betik and ad not in ("form-action", "frame-ancestors"):
            yeni = [k]
        elif m := _CSP_ADRES_RX.match(kaynak):
            sema, sunucu, port, yol = m.groups()
            sunucu = sunucu.lower()
            if betik and sema and sema.lower() != "https":
                raise ValueError(f"'{izin}': betik yalnızca https:// adresten yüklenebilir")
            if sunucu.startswith("*.") and sunucu.count(".") < 2:
                raise ValueError(f"'{izin}': bu kadar geniş bir adrese izin verilemez")
            if ad == "script-src" and (yol or "/").endswith("/") and (sunucu.startswith("*.") or sunucu in _CSP_GENEL_CDN):
                uyarilar.append(f"{sunucu} adresinin tamamına betik izni verildi; saldırgan oradaki başka bir dosyayı "
                                "kullanabilir. Dosyanın tam adresini yazın (…/kutuphane@1.2.3/a.min.js)")
            yeni = [f"{(sema or 'https').lower()}://{sunucu}{port or ''}{yol or ''}"]
        else:
            raise ValueError(f"'{izin}' kabul edilmedi (güçlü CSP'yi etkisiz kılar ya da geçersiz). "
                             "Tam adres ya da satır içi betiğin sha256-... özetini verin")
        liste = politika.setdefault(ad, ["'self'"])
        if "'none'" in liste:
            liste.remove("'none'")
        liste.extend(x for x in yeni if x not in liste)
    return politika, uyarilar

def csp_guclu_metni(politika, yanit_basliklari, durum=200, yol="/", rapor_uri=""):
    """Bu yanıta eklenecek politika metni; eklenmeyecekse None. Sitenin kendi CSP'si betikleri zaten
    sınırlıyorsa dokunulmaz (kendi nonce'ları bozulmasın). Sınırlamıyorsa (ör. yalnızca
    'upgrade-insecure-requests') bizimki yanına eklenir, ama sitenin belirlediği direktifler çıkarılır."""
    ct = csp = xfo = ""
    for k, v in yanit_basliklari:
        k = k.lower()
        if k == "content-type": ct = v.lower()
        elif k == "content-security-policy": csp += ";" + v.lower()
        elif k == "x-frame-options": xfo = v.strip().upper()
    if ct:
        if "html" not in ct and "xml" not in ct:         # svg/xml de betik çalıştırabilir; resim, JSON, JS, PDF'e eklenmez
            return None
    elif durum == 304 and re.search(r"\.(?!html?$|php$|aspx?$|jsp$|svg$|xml$)\w{1,5}$", yol.split("?", 1)[0], re.I):
        return None                                      # önbellekteki .js/.pdf: worker betiklerini bozmasın
    sitede = {p.split()[0] for p in re.split("[;,]", csp) if p.strip()}
    if sitede & {"script-src", "script-src-elem", "default-src"}:
        return None
    parcalar = []
    for ad, kaynaklar in politika.items():
        if ad in sitede:
            continue
        if ad == "frame-ancestors" and xfo and xfo != "SAMEORIGIN":
            if xfo != "DENY":                            # ALLOW-FROM vb.: sitenin çerçeve kararına karışma
                continue
            kaynaklar = ["'none'"]                       # tarayıcı CSP'yi XFO'dan üstün tutar; DENY zayıflamasın
        parcalar.append(f"{ad} {' '.join(kaynaklar)}")
    if rapor_uri and "report-uri" not in sitede:
        parcalar.append(f"report-uri {rapor_uri}")
    return "; ".join(parcalar)

def eksik_guvenlik_basliklarini_ekle(yanit_basliklari, ekstra_csp=None, csp_adi="Content-Security-Policy"):
    """Sunucunun ZATEN gönderdiği başlıklara dokunmaz, yalnızca EKSİK olanları ekler."""
    mevcut_kucuk = {k.lower() for k, _ in yanit_basliklari}
    eklenen = list(yanit_basliklari)
    for ad, deger in VARSAYILAN_GUVENLIK_BASLIKLARI.items():
        if ad.lower() not in mevcut_kucuk:
            eklenen.append((ad, deger))
    if ekstra_csp and "content-security-policy" not in mevcut_kucuk:
        eklenen.append((csp_adi, ekstra_csp))
    return eklenen

# ---- (Yalnızca proxy modu) Giden yanıtta veri sızıntısı taraması (DLP tarzı) ----
# DÜRÜST SINIR: Yalnızca YÜKSEK GÜVENİLİRLİKLİ, gerçek anahtar/hata biçimlerini arar
# (genel kelimeler değil) — yanlış pozitifle sitenizin kendi normal içeriğini bloklama
# riskini en aza indirmek için. Yalnızca metin tabanlı içerik, ilk N bayt taranır
# (performans için sınırlı).
YUKSEK_GUVEN_SIZINTI_RX = re.compile(
    # AIza (Google Maps/Firebase) anahtarları tasarım gereği sayfada herkese açıktır; AKIA kimliği de
    # imzalı S3 bağlantılarında (Credential=...) meşru olarak görünür.
    r"(?<!Credential=)\bAKIA[0-9A-Z]{16}\b|\b[sr]k_live_[0-9a-zA-Z]{20,}|"
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
# Yanıtta SQL hata mesajları (saldırı İŞE YARADI sinyali — SQLi denemesi DB hatası ürettiyse)
SQL_HATA_RX = re.compile(
    r"You have an error in your SQL syntax|Warning: mysqli?_|supplied argument is not a valid MySQL|"
    r"ORA-\d{5}|PostgreSQL.{0,20}ERROR|PG::\w+Error|SQLite3?::|SQLiteException|"
    r"Microsoft OLE DB Provider for (ODBC Drivers|SQL Server)|Unclosed quotation mark after|"
    r"SQLSTATE\[|org\.hibernate\.|System\.Data\.SqlClient\.SqlException|"
    r"Incorrect syntax near|Conversion failed when converting", re.I)
# Stack-trace / çerçeve hata sayfaları (iç yapı sızıntısı)
STACK_HATA_RX = re.compile(
    r"Fatal error\b|Traceback \(most recent call last\)|Unhandled exception at|"
    r"Whoops.{0,30}went wrong|Symfony\\Component|Laravel.{0,10}Ignition|"
    r"at [\w.$]+\([\w.]+\.java:\d+\)|\.php on line \d+|Stack trace:|"
    r"Exception in thread|goroutine \d+ \[", re.I)
# Dizin listesi (directory listing açık — tarama başarılı)
DIZIN_LISTESI_RX = re.compile(
    r"<title>Index of /|<h1>Index of /|Directory Listing For|"
    r"\[To Parent Directory\]|<pre><a href=\"\?C=", re.I)

def yanit_sizinti_tarama(govde_metin, maks_bayt=200_000):
    """Döner: (sebep, engellensin_mi) | None. Yalnızca gerçek gizli anahtarlar engellenir.
    Hata metni/dizin listesi kaydedilir ama engellenmez: 'Stack trace:' geçen bir teknik
    yazı ya da herkese açık bir Google Maps anahtarı sayfayı çökertmemeli."""
    parca = govde_metin[:maks_bayt]
    if YUKSEK_GUVEN_SIZINTI_RX.search(parca):
        return "Yanıtta gerçek bir API anahtarı/özel anahtar formatı tespit edildi", True
    if SQL_HATA_RX.search(parca):
        return "Yanıtta SQL hata mesajı (SQLi denemesi veritabanı hatası üretmiş olabilir)", False
    if DIZIN_LISTESI_RX.search(parca):
        return "Yanıtta dizin listesi (directory listing açık — bilgi sızıntısı)", False
    if STACK_HATA_RX.search(parca):
        return "Yanıtta sunucu hata/stack-trace sızıntısı tespit edildi", False
    return None

def yanit_metni_coz(govde, kodlama, maks=200_000):
    """Sıkıştırılmış yanıtın yalnızca ilk 'maks' baytını açar (sıkıştırma bombasına dayanıklı)."""
    kodlama = (kodlama or "").strip().lower()
    if kodlama in ("gzip", "x-gzip", "deflate"):
        try:
            govde = zlib.decompressobj(47).decompress(govde, maks)
        except zlib.error:
            try:
                govde = zlib.decompressobj(-15).decompress(govde, maks)
            except zlib.error:
                return ""
    return govde[:maks].decode("utf-8", "ignore")

# ============================================================================
# Katman-7 (uygulama) bot koruması — hepsi BELLEK-İÇİ, O(1) işlemdir, ağ çağrısı
# YOKTUR (CAPTCHA doğrulaması hariç, o da yalnızca CAPTCHA SAYFASINI ÇÖZEN ender
# isteklerde tetiklenir, normal trafiğin %99.9'unu etkilemez). Bu yüzden saniyede
# binlerce istekte performans kaybı OLMAZ.
#
# TASARIM İLKESİ: Zayıf sinyaller (başlık eksikliği, zamanlama düzenliliği) TEK
# BAŞINA asla banlamaz — daha önce "Mozilla yok" kuralının curl/API/webhook gibi
# meşru trafiği yanlışlıkla banladığını gördük. Bu yüzden zayıf sinyaller bir
# PUANA toplanır; yalnızca puan yeterince yüksekse (birden fazla sinyal bir aradaysa)
# işlem yapılır (CAPTCHA'ya yönlendirme ya da ban).
# ============================================================================
from urllib.parse import urlparse

# ---- 3/6) Tarayıcı-benzeri başlık seti (zayıf sinyal, puana katkı sağlar) ----
def tarayici_baslik_eksikleri(headers):
    """DÜRÜST NOT: Sec-Fetch-Mode/Sec-CH-UA yalnızca modern Chromium tabanlı tarayıcılarda
    var; Safari/eski Firefox bunları göndermez. Bu yüzden eksikliği TEK BAŞINA değil,
    yalnızca puanlama sisteminin bir parçası olarak kullanıyoruz (ağırlığı düşük tutulur)."""
    h = {k.lower() for k, _ in (headers.items() if hasattr(headers, "items") else headers)}
    eksikler = []
    for ad in ("accept-language", "accept-encoding", "accept"):
        if ad not in h:
            eksikler.append(ad)
    if "sec-fetch-mode" not in h and "sec-ch-ua" not in h:
        eksikler.append("sec-fetch/sec-ch-ua (modern tarayıcı ipucu başlıkları)")
    return eksikler

# ---- 4) Zamanlama (davranışsal) analiz: robotik düzenlilik ----
class ZamanlamaAnalizi:
    def __init__(self, min_ornek=5, varyasyon_esigi=0.05):
        self.min_ornek, self.esik = min_ornek, varyasyon_esigi
        self.gecmis = {}
        self._kilit = threading.Lock()

    def robotik_mi(self, ip, zaman):
        with self._kilit:
            d = self.gecmis.get(ip)
            if d is None:
                d = self.gecmis[ip] = deque(maxlen=10)
            d.append(zaman)
            if len(d) < self.min_ornek:
                return False
            x = sorted(d)            # çok süreçte kayıtlar birkaç ms sırasız gelebilir
        araliklar = [b - a for a, b in zip(x, x[1:])]
        ort = (x[-1] - x[0]) / len(araliklar)
        if ort < 0.05:          # tarayıcının aynı anda yüklediği dosyalar 'robotik' sayılmaz
            return False
        return math.sqrt(sum((a - ort) ** 2 for a in araliklar) / len(araliklar)) / ort < self.esik

    def temizle(self, simdi):
        with self._kilit:
            for k in [k for k, d in self.gecmis.items() if simdi - d[-1] > 3600]:
                del self.gecmis[k]

# ---- 5) Hassas uçlarda Referer/Origin zorunluluğu ----
def referer_origin_tutarsiz_mi(host, headers, path, hassas_rx):
    if not hassas_rx.search(path):
        return False
    get = headers.get if hasattr(headers, "get") else (lambda k, d=None: dict(headers).get(k, d))
    referer = get("Referer", "") or get("Origin", "")
    if not referer:
        return True
    try:
        ref_host = urlparse(referer).netloc.split(":")[0]
        return bool(ref_host) and ref_host != host.split(":")[0]
    except Exception:
        return False

# ---- 1) Canary çerez tutarlılığı (yalnızca proxy modu — çerez yazma/okuma gerektirir) ----
CANARY_CEREZ_ADI = "hwaf_c"

class CanaryTakibi:
    MAKS = 200_000

    def __init__(self, esik_gorulme=3):
        self.esik = esik_gorulme
        self.gorulme = {}
        self.dogrulandi = set()
        self._kilit = threading.Lock()

    def kontrol_et(self, ip, cerez_var_mi):
        with self._kilit:
            if cerez_var_mi:
                self.dogrulandi.add(ip)
                self.gorulme.pop(ip, None)
                return False
            if ip in self.dogrulandi:
                return False
            n = self.gorulme[ip] = self.gorulme.get(ip, 0) + 1
            return n >= self.esik

    def temizle(self, simdi):
        with self._kilit:
            if len(self.gorulme) > self.MAKS:
                self.gorulme.clear()
            if len(self.dogrulandi) > self.MAKS:
                self.dogrulandi.clear()

# ---- 2) JS bulmacası (Cloudflare "tarayıcınız kontrol ediliyor" tarzı, hafif sürüm) ----
# DÜRÜST SINIR: Bu gerçek bir "proof-of-work" değildir — yalnızca istemcinin GERÇEK bir
# JS motoru (crypto.subtle) çalıştırıp çalıştırmadığını test eder. Kararlı bir saldırgan
# bu JS mantığını kopyalayıp taklit edebilir; amaç basit/orta seviye bot kütüphanelerini
# (requests/Scrapy/vb., JS çalıştırmaz) eleyip gerçek tarayıcıları sorunsuz geçirmektir.
JS_DOGRULAMA_TUZU = secrets.token_hex(16)  # süreç başına sabit, yeniden başlatınca değişir
JS_CEREZ_ADI = "hwaf_js"

JS_IMZA_ANAHTARI = secrets.token_bytes(32)   # sayfaya ASLA yazılmaz
JS_GECERLILIK_SN = 3600

def _js_imza(govde, ua):
    return hmac.new(JS_IMZA_ANAHTARI, f"{govde}|{ua}".encode("utf-8", "ignore"), hashlib.sha256).hexdigest()[:24]

def js_nonce_uret(ua=""):
    """Sunucunun imzaladığı, süreli ve User-Agent'a bağlı nonce: istemci kendisi uyduramaz."""
    govde = f"{int(time.time()):x}.{secrets.token_hex(8)}"
    return f"{govde}.{_js_imza(govde, ua)}"

def js_nonce_gecerli_mi(nonce, ua=""):
    govde, _, imza = nonce.rpartition(".")
    if not govde or not hmac.compare_digest(imza.encode("utf-8", "ignore"), _js_imza(govde, ua).encode()):
        return False
    try:
        return 0 <= time.time() - int(govde.split(".")[0], 16) + 5 <= JS_GECERLILIK_SN + 5
    except ValueError:
        return False

def js_beklenen_token(nonce):
    return hashlib.sha256((nonce + JS_DOGRULAMA_TUZU).encode()).hexdigest()[:24]

def js_pow_gecerli_mi(nonce, counter, zorluk):
    if zorluk <= 0:
        return True
    try:
        return hashlib.sha256((nonce + str(counter)).encode()).hexdigest().startswith("0" * zorluk)
    except Exception:
        return False

def js_dogrulamasi_gecerli_mi(nonce, token, zorluk=0, ua=""):
    """token format: hash:hb:counter
       - hash: SHA-256(nonce+tuz)[:24] — 'gerçekten JS çalıştı' kanıtı
       - hb: headless bayrağı (1 ise otomasyon tarayıcısı → reddet)
       - counter: proof-of-work çözümü (zorluk>0 ise doğrulanır)
       Döner: (gecerli_mi, sebep)."""
    if not nonce or not token:
        return False, "token yok"
    p = token.split(":")
    if len(p) != 3 or len(p[2]) > 20:
        return False, "token formatı geçersiz"
    if not js_nonce_gecerli_mi(nonce, ua):
        return False, "nonce sunucu imzalı değil ya da süresi dolmuş"
    h, hb, counter = p
    if h != js_beklenen_token(nonce):
        return False, "JS çalışmadı (hash yanlış)"
    if hb == "1":
        return False, "headless/otomasyon tarayıcısı tespit edildi"
    if not js_pow_gecerli_mi(nonce, counter, zorluk):
        return False, "proof-of-work geçersiz"
    return True, "ok"

def _js_metni(s):
    """Değeri <script> içine güvenle yazılabilir JS dizgesine çevirir."""
    return (json.dumps(s).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))

def yerel_yol(yol):
    """Yalnızca bu siteye ait yola izin verir (açık yönlendirme ve başlık bölme önlenir)."""
    if not yol.startswith("/") or yol[1:2] in ("/", "\\") or re.search(r"[\x00-\x20\x7f]", yol):
        return "/"
    return yol

# SHA-256 sayfaya gömülüdür: tarayıcının crypto.subtle'ı düz HTTP sitelerde YOKTUR ve ona
# güvenen eski sürüm bu sitelerde ziyaretçiyi "bekleyin" ekranında bırakıyordu.
_SHA256_JS = """
const K=[%s];
function sha(m){
  const b=[];for(let i=0;i<m.length;i++)b.push(m.charCodeAt(i)&255);
  const n=b.length;b.push(128);while(b.length%%64!==56)b.push(0);
  for(let i=7;i>=0;i--)b.push(i>3?0:(n*8>>>(i*8))&255);
  const H=[%s],w=new Array(64),r=(x,k)=>(x>>>k)|(x<<(32-k));
  for(let o=0;o<b.length;o+=64){
    for(let i=0;i<16;i++)w[i]=(b[o+4*i]<<24)|(b[o+4*i+1]<<16)|(b[o+4*i+2]<<8)|b[o+4*i+3];
    for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];
      w[i]=(w[i-16]+(r(x,7)^r(x,18)^(x>>>3))+w[i-7]+(r(y,17)^r(y,19)^(y>>>10)))|0;}
    let [a,c,d,e,f,g,h,k]=H;
    for(let i=0;i<64;i++){
      const t=(k+(r(f,6)^r(f,11)^r(f,25))+((f&g)^(~f&h))+K[i]+w[i])|0;
      const u=((r(a,2)^r(a,13)^r(a,22))+((a&c)^(a&d)^(c&d)))|0;
      k=h;h=g;g=f;f=(e+t)|0;e=d;d=c;c=a;a=(t+u)|0;}
    [a,c,d,e,f,g,h,k].forEach((v,i)=>{H[i]=(H[i]+v)|0;});
  }
  return H.map(v=>(v>>>0).toString(16).padStart(8,"0")).join("");
}"""

def _sha256_sabitleri():
    def kok(n, us):   # floor(n ** (1/us)), tam sayı aritmetiği
        a, b = 0, 1 << (n.bit_length() // us + 1)
        while a < b:
            o = (a + b + 1) // 2
            a, b = (o, b) if o ** us <= n else (a, o - 1)
        return a
    asal = [p for p in range(2, 312) if all(p % q for q in range(2, int(p ** .5) + 1))][:64]
    m = (1 << 32) - 1
    return (",".join(str(kok(p << 96, 3) & m) for p in asal),
            ",".join(str(kok(p << 64, 2) & m) for p in asal[:8]))

_SHA256_JS = _SHA256_JS % _sha256_sabitleri()

def js_bulmaca_sayfasi(nonce, hedef_yol, zorluk=0):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Kontrol ediliyor...</title></head>
<body><p>Tarayıcınız kontrol ediliyor, lütfen bekleyin...</p>
<noscript>Devam etmek için JavaScript'i açın.</noscript>
<script>{_SHA256_JS}
(() => {{
  const nonce = {_js_metni(nonce)};
  const tuz = "{JS_DOGRULAMA_TUZU}";
  const zorluk = {int(zorluk)};
  const hex = sha(nonce + tuz).slice(0, 24);
  // YALNIZCA neredeyse-sıfır-yanlış-pozitif otomasyon sinyalleri (hb=1 doğrudan yasaktır).
  let hb = "0";
  try {{
    if (navigator.webdriver === true || /HeadlessChrome/.test(navigator.userAgent)) hb = "1";
  }} catch (e) {{}}
  let counter = 0;
  const hedef = "0".repeat(zorluk);
  const coz = () => {{
    for (let i = 0; i < 2000; i++, counter++) if (sha(nonce + counter).startsWith(hedef)) return bitir();
    setTimeout(coz, 0);
  }};
  const bitir = () => {{
    document.cookie = "{JS_CEREZ_ADI}=" + nonce + ":" + hex + ":" + hb + ":" + counter + "; path=/; max-age={JS_GECERLILIK_SN}; SameSite=Lax";
    if (document.cookie.indexOf("{JS_CEREZ_ADI}=") < 0) {{
      document.body.textContent = "Devam etmek için çerezlere izin verin.";
      return;
    }}
    location.replace({_js_metni(yerel_yol(hedef_yol))});
  }};
  coz();
}})();
</script></body></html>"""

def js_cerezini_coz(cookie_header):
    if not cookie_header:
        return None, None
    for parca in cookie_header.split(";"):
        if "=" in parca:
            ad, deger = parca.strip().split("=", 1)
            if ad == JS_CEREZ_ADI and ":" in deger:
                nonce, token = deger.split(":", 1)
                return nonce, token
    return None, None

# ---- 7) CAPTCHA yönlendirmesi (hCaptcha/Cloudflare Turnstile uyumlu doğrulama API'si) ----
def captcha_dogrula(gizli_anahtar, yanit_tokeni, dogrulama_url, http_cagiri=None):
    """DÜRÜST NOT: tek ağ çağrısı içerir, ama YALNIZCA CAPTCHA sayfasını çözüp geri dönen
    ender istekte çalışır — normal trafiğin neredeyse tamamını etkilemez."""
    try:
        cagir = http_cagiri or _captcha_http_cagiri_gercek
        sonuc = cagir(dogrulama_url, {"secret": gizli_anahtar, "response": yanit_tokeni})
        return bool(sonuc.get("success"))
    except Exception:
        return False  # doğrulama servisine ulaşılamazsa fail-closed: geçirme

def _captcha_http_cagiri_gercek(url, veri):
    gov = urllib.parse.urlencode(veri).encode()
    with urllib.request.urlopen(urllib.request.Request(url, data=gov, method="POST"), timeout=8) as r:
        return json.loads(r.read().decode())

CAPTCHA_SAYFA_SABLONU = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Doğrulama</title>
<script src="https://js.hcaptcha.com/1/api.js" async defer></script></head>
<body><form action="/__hydrogenwaf_captcha_dogrula" method="POST">
<div class="h-captcha" data-sitekey="{site_anahtari}"></div>
<input type="hidden" name="hwaf_hedef" value="{hedef_yol}">
<button type="submit">Doğrula</button></form></body></html>"""

class CaptchaGecenler:
    """CAPTCHA'yı başarıyla çözmüş IP'leri bir süre (varsayılan 1 saat) hatırlar,
    böylece aynı ziyaretçiye her istekte tekrar CAPTCHA gösterilmez."""
    def __init__(self, sure_sn=3600):
        self.sure = sure_sn
        self.gecenler = {}
        self._kilit = threading.Lock()

    def gecti_say(self, ip):
        with self._kilit:
            self.gecenler[ip] = time.time() + self.sure

    def gecti_mi(self, ip):
        with self._kilit:
            bitis = self.gecenler.get(ip)
            return bool(bitis and bitis > time.time())

    def temizle(self, simdi):
        with self._kilit:
            for k in [k for k, b in self.gecenler.items() if b <= simdi]:
                del self.gecenler[k]

# ---- Puanlama: zayıf sinyaller birlikte anlam kazanır ----
def l7_bot_supheli_puani(tarayici_eksikleri, zamanlama_robotik_mi, tarayici_iddiasi):
    """Eksik tarayıcı başlıkları yalnızca istemci TARAYICI OLDUĞUNU iddia ediyorsa (Mozilla)
    çelişkidir. Kendini açıkça tanıtan webhook/mobil uygulama/API istemcisi cezalandırılmaz."""
    puan = len(tarayici_eksikleri) if tarayici_iddiasi else 0
    return puan + (2 if zamanlama_robotik_mi else 0)

# ---- Gemini'nin önerdiği ek sertleştirmeler (dosya yükleme, zincirleme çalıştırma, entropi) ----
# Sunucu-taraflı kod etiketleri (PHP/ASP/.NET/JSP) — polyglot için TÜM içerikte aranır
# Kısa etiketlerden (<?= , <%) sonra okunabilir metin aranır: 3 baytlık bir dizi, 1 MB'lık her iki
# resim/PDF'ten birinde RASTGELE geçer ve tek başına kanıt sayılamaz.
SUNUCU_KOD_RX = re.compile(
    rb"<\?php[\s(/]|<\?(?:=|\s)[\t\r\n\x20-\x7e]{8}|<%[@!=\s][\t\r\n\x20-\x7e]{8}|"
    rb"<script\s+(?:language|runat)\s*=\s*[\"']?(?:php|vbscript|jscript|server)",
    re.I)
CALISTIRILABILIR_MAGIC = (b"\x7fELF", b"MZ", b"#!/", b"\xca\xfe\xba\xbe", b"PK\x03\x04")  # ELF/EXE/shebang/Mach-O/zip(jar,apk)
CIFT_UZANTI_RX = re.compile(r"\.(php\d?|phtml|pht|phar|asp|aspx|jsp|jspx|cgi|pl|py|sh|exe|dll|htaccess)\.", re.I)
# Yüklemede tehlikeli (çalıştırılabilir/script/config/XSS-taşıyan) uzantılar
TEHLIKELI_YUKLEME_UZANTILARI = {
    "php","php2","php3","php4","php5","php7","php8","phtml","pht","phar","phps","inc","ctp",
    "asp","aspx","ascx","ashx","asmx","asa","cer","asax","config",
    "jsp","jspx","jspf","jsw","jsv","jhtml",
    "cgi","pl","py","rb","sh","bash","ksh","csh","lua",
    "exe","dll","so","dylib","bat","cmd","com","msi","scr","vbs","vbe","ps1","wsf","jar","war",
    "htaccess","htpasswd","svg","svgz","xhtml","shtml","phtm","html","htm",
}
# Beyan edilen (zararsız) uzantı -> beklenen magic baytlar. İçerik uymuyorsa gizlenmiş/polyglot şüphesi.
BEKLENEN_MAGIC = {
    "jpg": (b"\xff\xd8\xff",), "jpeg": (b"\xff\xd8\xff",),
    "png": (b"\x89PNG\r\n\x1a\n",), "gif": (b"GIF87a", b"GIF89a"),
    "bmp": (b"BM",), "pdf": (b"%PDF",), "ico": (b"\x00\x00\x01\x00",),
}
YUKLEME_UZANTI_DENETIMI = True   # --yukleme-uzanti-denetimi-yok ile kapatılır

def _son_uzanti(ad):
    a = ad.lower().strip()
    return a.rsplit(".", 1)[-1] if "." in a else ""

# Adın ORTASINDA da tehlikeli olanlar (Apache shell.php.jpg'yi çalıştırabilir). 'com', 'so',
# 'config' gibi parçalar yalnızca SON uzantıysa tehlikelidir: "fatura.site.com.pdf" meşrudur.
_ORTADA_TEHLIKELI = {"php", "php2", "php3", "php4", "php5", "php7", "php8", "phtml", "pht", "phar",
                     "asp", "aspx", "ashx", "asmx", "jsp", "jspx", "cgi", "shtml"}

def dosya_adi_supheli_mi(dosya_adi):
    d = dosya_adi.lower().rstrip(" .")      # Windows "shell.php." ve "shell.php " adlarını kırpar
    if "\x00" in dosya_adi or "%00" in d:
        return "Dosya adında null-byte (uzantı atlatma denemesi)"
    if "/" in dosya_adi or "\\" in dosya_adi or dosya_adi.startswith(".."):
        return f"Dosya adında yol ayracı/traversal: {dosya_adi[:60]}"
    if CIFT_UZANTI_RX.search(dosya_adi):
        return f"Çift uzantı deseni (uzantı atlatma denemesi): {dosya_adi[:60]}"
    if YUKLEME_UZANTI_DENETIMI:
        d = d.split("::", 1)[0].split(";", 1)[0]     # shell.php::$DATA, shell.asp;.jpg
        parcalar = [p.strip() for p in d.split(".") if p.strip()]
        for i, u in enumerate(parcalar[1:], 2):
            if u in (TEHLIKELI_YUKLEME_UZANTILARI if i == len(parcalar) else _ORTADA_TEHLIKELI):
                return f"Tehlikeli yükleme uzantısı '.{u}': {dosya_adi[:60]}"
        if d.startswith(".ht") or d in ("web.config", ".user.ini"):
            return f"Sunucu yapılandırma dosyası yükleme denemesi: {dosya_adi[:60]}"
    return None

ZIP_TABANLI_BELGELER = {"zip", "docx", "xlsx", "pptx", "dotx", "xltx", "potx", "ppsx", "odt", "ods",
                        "odp", "epub", "kmz"}
_SVG_ETKIN_RX = re.compile(rb"<script|\son\w{3,25}\s*=|javascript:|<foreignobject|<handler", re.I)

def dosya_icerigi_supheli_mi(icerik_bytes, beyan_edilen_ad):
    bas = icerik_bytes[:8192]
    u = _son_uzanti(beyan_edilen_ad)
    # 1) Çalıştırılabilir dosya imzası (Office/ZIP belgeleri doğal olarak PK ile başlar)
    for magic in CALISTIRILABILIR_MAGIC:
        if bas.startswith(magic) and not (magic == b"PK\x03\x04" and u in ZIP_TABANLI_BELGELER):
            return f"'{beyan_edilen_ad}' çalıştırılabilir/arşiv dosya imzası taşıyor (uzantı yanıltıcı)"
    # 2) Sunucu-taraflı kod etiketi (PHP/ASP/JSP) — tüm içerikte (polyglot)
    if SUNUCU_KOD_RX.search(icerik_bytes):
        return f"'{beyan_edilen_ad}' içinde sunucu-taraflı kod etiketi (<?php / <% / JSP) — web-shell şüphesi"
    # 3) SVG içinde script/olay işleyici (depolanmış XSS)
    if b"<svg" in bas.lower() and _SVG_ETKIN_RX.search(icerik_bytes):
        return f"'{beyan_edilen_ad}' SVG içinde script/olay işleyici — depolanmış XSS şüphesi"
    # 4) Beyan edilen uzantı ile içerik uyuşuyor mu?
    if YUKLEME_UZANTI_DENETIMI:
        if u == "webp":
            if not (bas[:4] == b"RIFF" and b"WEBP" in bas[:16]):
                return f"'{beyan_edilen_ad}': .webp uzantısı ama içerik WEBP imzası taşımıyor (gizlenmiş dosya)"
        elif u in BEKLENEN_MAGIC and not bas.startswith(BEKLENEN_MAGIC[u]):
            return f"'{beyan_edilen_ad}': uzantı .{u} ama içerik o türün imzasını taşımıyor (gizlenmiş/polyglot dosya)"
    # 5) ImageMagick / Ghostscript'e komut çalıştıran sahte resim
    if b"push graphic-context" in icerik_bytes[:65536] or (b"%pipe%" in icerik_bytes and icerik_bytes[:4096].lstrip()[:2] in (b"%!", b"\xff\xd8")):
        return f"'{beyan_edilen_ad}' içinde resim işleyici komutu (ImageMagick/Ghostscript)"
    return None

_MP_SINIR_RX = re.compile(r'boundary\s*=\s*(?:"([^"]+)"|([^\s;,"]+))', re.I)
_MP_CD_RX = re.compile(rb'(?im)^content-disposition:(.*)$')
_MP_NAME_RX = re.compile(rb'^\s*name\s*(\*?)\s*=\s*(.*)$', re.I | re.S)
_MP_FN_RX = re.compile(rb'^\s*filename\s*(\*?)\s*=\s*(.*)$', re.I | re.S)

def _mp_deger(v):
    """Multipart parametre değerini kırpar ve çift tırnaklıysa tırnağı/kaçışı çözer."""
    v = v.strip()
    if len(v) >= 2 and v[:1] == b'"' and v[-1:] == b'"':
        v = re.sub(rb'\\(.)', rb'\1', v[1:-1])
    return v

def _mp_ham(v):
    """PHP/Flask/Django'nun okuduğu hal: yalnızca \\" ve \\\\ çözülür, 'a\\users\\b' içindeki ters bölüler KALIR."""
    v = v.strip()
    if len(v) >= 2 and v[:1] == b'"' and v[-1:] == b'"':
        v = re.sub(rb'\\(["\\])', rb'\1', v[1:-1])
    return v

def _mp_noktalivirgul_bol(s):
    """';' ile böler ama çift tırnak içindeki ';' ayırmaz (filename'in tırnaklı name değerine
    gizlenmesini — name="x; filename=a.txt" — gerçek sunucular gibi görmezden gelmek için).
    Kaçışlı tırnağı (\\") tırnak saymaz, böylece a="b\\"; filename="c" hilesi de doğru ayrışır."""
    parcalar, buf, tirnak, kacis = [], bytearray(), False, False
    for c in s:
        if kacis:
            buf.append(c); kacis = False
        elif c == 0x5c:                     # \  (kaçış)
            buf.append(c); kacis = True
        elif c == 0x22:                     # "
            tirnak = not tirnak; buf.append(c)
        elif c == 0x3b and not tirnak:       # ;
            parcalar.append(bytes(buf)); buf = bytearray()
        else:
            buf.append(c)
    parcalar.append(bytes(buf))
    return parcalar

def _mp_php_bol(s):
    """PHP'nin php_ap_getword bölmesi: hem " hem ' tırnak açar; ters bölü yalnız AYNI tırnağın önünde kaçıştır."""
    out, bas, i, n = [], 0, 0, len(s)
    while i < n:
        c = s[i]
        if c == 0x3b:
            out.append(s[bas:i]); i += 1; bas = i
        elif c in (0x22, 0x27):
            i += 1
            while i < n and s[i] != c:
                i += 2 if s[i] == 0x5c and i + 1 < n and s[i + 1] == c else 1
            i += 1
        else:
            i += 1
    out.append(s[bas:])
    return out

def multipart_ayristir(govde, content_type):
    """multipart gövdesini [(alan_adı, [dosya_adları], içerik)] olarak ayırır; ayrıştırılamıyorsa
    None. Bir parça YALNIZCA kendi (tek) Content-Disposition satırında, tırnak dışında, gerçek bir
    'filename=' parametresi taşıyorsa DOSYA sayılır — içeriği alan-değeri olarak taranmaz. Aksi
    hâlde (ikinci bir disposition satırı, katlanmış başlığa taşınmış filename, yalnız filename*=,
    tırnaklı name içine gizlenmiş filename, yinelenen name, filename benzeri 'xfilename') gerçek
    PHP/Flask/Django gibi ALAN kabul edilir ve içeriği taranır. Böylece WAF'ın gördüğü ile arka
    sunucunun okuduğu arasındaki ayrıştırma-farkı (denetim atlatma) kapanır."""
    sinirlar = _MP_SINIR_RX.findall(content_type or "")
    if len(sinirlar) != 1:
        return None
    sinir = (sinirlar[0][0] or sinirlar[0][1]).encode("latin1", "ignore")
    ham = govde.split(b"--" + sinir)
    if len(ham) < 2:
        return None
    out = []
    for p in ham[1:]:
        if p[:2] == b"--":                   # kapanış/epilog parçası: atla ama DEVAM et
            continue                         #   (öndeki parçayı sahte terminatörle gizleme hilesi)
        p = p.lstrip(b" \t")
        p = p[2:] if p.startswith(b"\r\n") else p[1:] if p.startswith(b"\n") else p
        m = re.search(rb"\r?\n\r?\n", p)
        bas, icerik = (p[:m.start()], p[m.end():]) if m else (p, b"")
        if icerik.endswith(b"\r\n"):
            icerik = icerik[:-2]
        cd_satirlari = _MP_CD_RX.findall(bas)
        cd = cd_satirlari[0] if cd_satirlari else b""
        ad = "_"; dosyalar = []; ad_say = 0; duz_say = 0; duz_dolu = False
        segmentler = _mp_noktalivirgul_bol(cd)
        for seg in segmentler:                  # her segment tırnak-duyarlı ayrılmıştır
            nm = _MP_NAME_RX.match(seg)
            fm = _MP_FN_RX.match(seg)
            if nm and not nm.group(1):
                ad = _mp_deger(nm.group(2)).decode("utf-8", "ignore"); ad_say += 1
                ham = _mp_ham(nm.group(2)).decode("utf-8", "ignore")
                if ham != ad:                          # sunucunun gördüğü ad da taranır (içeriksiz ek parça)
                    out.append((ham, [], b"", True))
            elif fm:
                # UZANTI denetimi için ESNEK: 'filename = a.php' / FILENAME / filename*= hepsi dosya adı verir
                d = _mp_deger(fm.group(2)).decode("utf-8", "ignore")
                if fm.group(1):                            # filename*= (RFC5987)
                    d = urllib.parse.unquote(d.split("''", 1)[-1])
                ham = _mp_ham(fm.group(2)).decode("utf-8", "ignore")
                if ham != d and ".." in ham:           # ters bölüyle üst dizine çıkma: ..\\..\\x.txt
                    dosyalar.append(ham)
                dosyalar.append(d)
                # 'İÇERİĞİ TARAMA' kararı için KATI: yalnız boşluksuz DÜZ ve DOLU 'filename=...'
                if not fm.group(1) and seg.lstrip()[:9].lower() == b"filename=":
                    duz_say += 1
                    if _mp_deger(fm.group(2)):             # boş filename (="" / =) dosya DEĞİL → alan
                        duz_dolu = True
        # TEMİZ dosya = tek C-D satırı, tek name, tam BİR dolu DÜZ filename=, ve CD'de belirsizlik
        # işareti yok: null bayt yok ve PHP de satırı aynı yerlerden bölüyor (PHP tek tırnağı da tırnak
        # sayar, ters bölüyü farklı okur; "Ahmet'in raporu.jpg" gibi adlarda ikisi aynıdır).
        # Yalnız bunda içerik alan gibi TARANMAZ; diğer her biçimde (boş filename, filename*= tek başına, xfilename, tırnağa/katlanmış başlığa gizli
        # filename, yinelenen name/filename, kaçışlı tırnak) gerçek sunucular gibi ALAN sayılıp taranır.
        temiz_dosya = (duz_dolu and duz_say == 1 and ad_say == 1 and len(cd_satirlari) == 1
                       and b"\x00" not in cd
                       and ((b"'" not in cd and b"\\" not in cd) or _mp_php_bol(cd) == segmentler))
        out.append((ad, dosyalar, icerik, temiz_dosya))
    return out

def multipart_govde_supheli_mi(govde_bytes, content_type, haric=frozenset()):
    parcalar = multipart_ayristir(govde_bytes, content_type)
    if parcalar is None:
        return "multipart gövdesi ayrıştırılamadı (bozuk/yinelenen boundary — denetim atlatma şüphesi)"
    for _, dosyalar, icerik, _temiz in parcalar:
        # (bulgu, kural adı): kural adı dosya adını İÇERMEZ
        bulgular = [(m, m.split(": ", 1)[0]) for ad in dosyalar if ad and (m := dosya_adi_supheli_mi(ad))]
        if dosyalar and icerik and (m := dosya_icerigi_supheli_mi(icerik, dosyalar[-1])):
            bulgular.append((m, m[len(str(dosyalar[-1])) + 2:]))
        for m, tur in bulgular:
            if not (haric and _haric_mi("Dosya yükleme " + tur, haric)):
                return m
    return None

GIZLEME_FONK_RX = re.compile(r"base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|gzuncompress\s*\(", re.I)
CALISTIRMA_FONK_RX = re.compile(
    r"\beval\s*\(|\bassert\s*\(|\bsystem\s*\(|\bpassthru\s*\(|\bshell_exec\s*\(|"
    r"preg_replace\s*\([^)]{0,60}[\"']/[^\"']{0,60}e[\"']", re.I)
DEGISKEN_FONK_CAGRISI_RX = re.compile(r"\$_(POST|GET|REQUEST)\[[^\]$]{1,100}\]\s*\(", re.I)

def zincirleme_saldiri_mi(metin):
    """Tek başına 'eval(' aramak yanlış-pozitife açıktır (meşru kodda/yorumda geçebilir);
    bunun yerine GİZLEME + ÇALIŞTIRMA fonksiyonlarının BİRLİKTE görülmesini arıyoruz —
    bu kombinasyon web-shell'lerin neredeyse imzasıdır."""
    if "(" not in metin:
        return None
    if GIZLEME_FONK_RX.search(metin) and CALISTIRMA_FONK_RX.search(metin):
        return "Gizleme (base64/gzinflate) + çalıştırma fonksiyonu birlikte (web-shell imzası)"
    if DEGISKEN_FONK_CAGRISI_RX.search(metin):
        return "Değişken fonksiyon çağrısı ($_POST['x']($_POST['y']) tarzı dinamik RCE deseni)"
    return None

def shannon_entropi(veri):
    if not veri:
        return 0.0
    sayac = Counter(veri)
    uzunluk = len(veri)
    return -sum((n / uzunluk) * math.log2(n / uzunluk) for n in sayac.values())

# ============================================================================
# İSTATİSTİKSEL ANOMALİ TESPİTİ (yapay zeka/derin öğrenme DEĞİLDİR)
# Sitenin temiz trafiğindeki değerlerin yapısını (uzunluk, özel karakter, en uzun
# kesintisiz parça, kod benzeri kelime) öğrenir, belirgin sapmayı puanlar.
# Yol, sorgu ve gövde için ayrı istatistik tutulur. Yalnızca imzalara takılmamış,
# başarılı (<400) ve anormal bulunmamış istekler öğrenilir (zehirlenmeye karşı).
# ============================================================================
_ANOMALI_OZEL = frozenset("'\"`;()<>=|&${}[]*\\^~-/")
_ANOMALI_KELIME_RX = re.compile(
    r"\b(?:select|union|from|where|having|insert|update|delete|drop|exec|system|passthru|eval|"
    r"script|alert|fetch|cookie|constructor|substring|substr|ascii|bash|wget|curl|passwd|"
    r"or|and|sleep|benchmark|waitfor|information_schema|concat|char|hex|onerror|onload|onmouseover|"
    r"javascript|svg|iframe|img|document|location|atob|chmod|whoami|nc|nmap|base64_decode|"
    r"gzinflate|str_rot13|etc|bin|proc)\b", re.I)
_ANOMALI_PARCA_RX = re.compile(r"[A-Za-z0-9+/=_-]+")
ANOMALI_MAKS_DEGER = 4096
ANOMALI_MAKS_KANAL = 20000  # ad bazlı keying'de rastgele parametre adıyla bellek şişirmeyi önler
ANOMALI_MAKS_ADET = 60

def anomali_ozellikleri(metin):
    m = metin[:ANOMALI_MAKS_DEGER]
    n = max(len(m), 8)
    ozel = sum(1 for c in m if c in _ANOMALI_OZEL)
    parca = max((len(x) for x in _ANOMALI_PARCA_RX.findall(m)), default=0)
    alpha = sum(1 for c in m if c.isalpha())
    bosluk = sum(1 for c in m if c.isspace())
    return (math.log1p(len(m)), math.log1p(ozel), ozel / n,
            math.log1p(parca), float(len(_ANOMALI_KELIME_RX.findall(m))),
            alpha / n, float(bosluk))

class AnomaliDedektoru:
    # "harf oranı" ve "boşluk": yapısal alanlarda (id, sayısal) enjeksiyonu keskinleştirir;
    # sayısal bir alana gelen harf/boşluk, o alanın öğrenilmiş normalinden çok sapar.
    ADLAR = ("uzunluk", "özel karakter sayısı", "özel karakter oranı", "kesintisiz uzun parça",
             "kod kelimesi", "harf oranı", "boşluk")
    # Sapma tabanı: normal trafikte hep aynı kalan bir özellikte std=0 olur; taban
    # olmazsa ya hiç tetiklenmez ya da en ufak farkta patlar.
    TABAN = (0.5, 0.4, 0.05, 0.5, 0.30, 0.08, 0.5)

    def __init__(self, isinma=500, esik=6.0, dosya=None):
        self.isinma, self.esik, self.dosya = isinma, esik, dosya
        self.model = {}   # kanal -> [n, [ortalama], [M2]]
        self._kilit = threading.Lock()
        self._sayac = 0
        self.yeni = None  # çok süreçte: son bildirimden beri öğrenilenler
        if dosya and os.path.exists(dosya):
            try:
                with open(dosya, encoding="utf-8") as f:
                    v = json.load(f)
                self.model = {k: [int(n), [float(x) for x in o], [float(x) for x in m2]]
                              for k, (n, o, m2) in v.items() if len(o) == len(m2) == len(self.ADLAR)}
            except Exception:
                self.model = {}

    def puanla(self, degerler):
        """(en_yüksek_puan, açıklama). Isınması bitmemiş kanal puan üretmez."""
        en, neden = 0.0, ""
        for kanal, metin in degerler:
            with self._kilit:
                k = self.model.get(kanal)
                if not k or k[0] < self.isinma:
                    continue
                n, ort, m2 = k[0], list(k[1]), list(k[2])
            puan, asan = 0.0, []
            for i, x in enumerate(anomali_ozellikleri(metin)):
                z = (x - ort[i]) / max(math.sqrt(m2[i] / n), self.TABAN[i])
                if z > 3:
                    puan += min(z - 2, 5)
                    asan.append(f"{self.ADLAR[i]} z={z:.1f}")
            # Tek özellik yetmez: uzun bir yorum ya da tek bir kelime saldırı değildir.
            if len(asan) >= 2 and puan > en:
                en, neden = puan, f"{kanal}: " + ", ".join(asan)
        return en, neden

    def ogren(self, degerler):
        with self._kilit:
            for kanal, metin in degerler:
                # Kanal sayısı tavana ulaştıysa YENİ kanal açma (rastgele parametre adıyla
                # bellek şişirme saldırısına karşı); mevcut kanalları öğrenmeye devam et.
                if kanal not in self.model and len(self.model) >= ANOMALI_MAKS_KANAL:
                    continue
                oz = anomali_ozellikleri(metin)
                for m in (self.model,) if self.yeni is None else (self.model, self.yeni):
                    k = m.setdefault(kanal, [0, [0.0] * len(oz), [0.0] * len(oz)])
                    k[0] += 1
                    for i, x in enumerate(oz):
                        d = x - k[1][i]
                        k[1][i] += d / k[0]
                        k[2][i] += d * (x - k[1][i])
            self._sayac += 1
            if self.dosya and self._sayac % 200 == 0:
                try:
                    with open(self.dosya + ".tmp", "w", encoding="utf-8") as f:
                        json.dump(self.model, f)
                    os.replace(self.dosya + ".tmp", self.dosya)
                except OSError:
                    pass

    def yenileri_al(self):
        """Son çağrıdan beri öğrenilenler, küçük parçalar hâlinde (diğer süreçlere yollanır)."""
        with self._kilit:
            v, self.yeni = [(k[:2000], *d) for k, d in self.yeni.items()], {}
        return [v[i:i + 20] for i in range(0, len(v), 20)]

    def birlestir(self, parca):
        """Başka süreçte öğrenilen istatistikleri ekler: hepsini tek süreç görmüş gibi (Chan yöntemi)."""
        with self._kilit:
            for kanal, n2, o2, v2 in parca:
                k = self.model.get(kanal)
                if k is None:
                    if len(self.model) < ANOMALI_MAKS_KANAL:
                        self.model[kanal] = [n2, list(o2), list(v2)]
                    continue
                n = k[0] + n2
                for i, (o, m) in enumerate(zip(o2, v2)):
                    d = o - k[1][i]
                    k[2][i] += m + d * d * k[0] * n2 / n
                    k[1][i] += d * n2 / n
                k[0] = n

def _json_duzlestir_adli(veri, onek=""):
    """(anahtar_yolu, değer) çiftleri üretir — anomali için alan adı bazlı öğrenme sağlar."""
    out = []
    if isinstance(veri, dict):
        for k, v in veri.items():
            out += _json_duzlestir_adli(v, f"{onek}.{k}" if onek else str(k))
    elif isinstance(veri, list):
        for v in veri:
            out += _json_duzlestir_adli(v, onek)  # liste elemanları aynı ada toplanır
    else:
        out.append((onek or "_", veri))
    return out

def multipart_alanlari_adli(govde, content_type):
    """(alan_adı, değer) çiftleri — dosya alanları hariç."""
    return [(ad, icerik.decode("utf-8", "ignore"))
            for ad, _dosyalar, icerik, temiz_dosya in multipart_ayristir(govde, content_type) or [] if not temiz_dosya]

def anomali_degerleri(yol, govde=b"", content_type=""):
    """Her değeri KENDİ parametre adıyla ayrı bir kanala yazar (yol / q:<ad> / b:<ad>).
    Böylece normalde hep sayısal olan bir 'id' alanına gelen küçük bir enjeksiyon bile,
    o alanın öğrenilmiş normalinden keskin biçimde sapar."""
    p, _, q = yol.partition("?")
    d = [("yol", _cozul(p))]
    d += [(f"q:{ad}", _cozul(v)) for ad, v in urllib.parse.parse_qsl(q, keep_blank_values=False)]
    ct = (content_type or "").lower()
    if govde:
        ciftler = []
        if "multipart/form-data" in ct:
            ciftler = multipart_alanlari_adli(govde, content_type)
        else:
            metin = govde.decode("utf-8", "ignore")
            try:
                if "json" in ct:
                    ciftler = [(k, str(v)) for k, v in _json_duzlestir_adli(json.loads(metin))]
                elif "x-www-form-urlencoded" in ct:
                    ciftler = list(urllib.parse.parse_qsl(metin))
                else:
                    ciftler = [("_", metin)]
            except (ValueError, RecursionError):
                ciftler = [("_", metin)]
        d += [(f"b:{ad}", _cozul(v)) for ad, v in ciftler]
    return d[:ANOMALI_MAKS_ADET]

def govde_kodlamasini_ac(govde, kodlama, maks):
    """Sıkıştırılmış İSTEK gövdesini denetim için açar. Döner: (gövde, hata)."""
    kodlama = (kodlama or "").strip().lower()
    if not govde or kodlama in ("", "identity"):
        return govde, None
    if kodlama in ("gzip", "x-gzip", "deflate"):
        for wbits in (47, -15):
            try:
                o = zlib.decompressobj(wbits)
                acik = o.decompress(govde, maks + 1)
                if len(acik) > maks:
                    return None, "sıkıştırılmış gövde açılınca sınırı aşıyor (sıkıştırma bombası)"
                if not o.eof or o.unused_data:
                    return None, "sıkıştırılmış gövde eksik ya da sonuna veri eklenmiş"
                return acik, None
            except zlib.error:
                continue
    return None, f"denetlenemeyen gövde kodlaması: {kodlama[:30]}"

_CEREZ_OKTAL_RX = re.compile(r'\\([0-3][0-7][0-7])')

def _cerez_coz(deger):
    """Çerez değerini gerçek sunucular (Python http.cookies, PHP, ...) gibi çözer: dıştaki
    çift tırnağı kaldırır, '\\ooo' oktal ve '\\c' kaçışlarını çözer. Kaçışla gizlenmiş
    saldırı (ör. \\047\\157\\162...) ham hâlde imzaya uymaz ama sunucu çözüp çalıştırır."""
    if "\\" not in deger:
        return deger
    s = deger
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    s = _CEREZ_OKTAL_RX.sub(lambda m: chr(int(m.group(1), 8)), s)
    return re.sub(r'\\(.)', r'\1', s)

def _cerez_ciftleri(cookie_basligi):
    """'Cookie: a=1; b=2' başlığını (ad, değer) çiftlerine ayırır. Değer kaçış içeriyorsa,
    sunucunun gerçekte okuyacağı ÇÖZÜLMÜŞ biçimi de ayrı bir çift olarak ekler (her ikisi de
    taranır) — çerez-kaçış atlatması kapanır."""
    ciftler = []
    for parca in (cookie_basligi or "").split(";"):
        ad, ayrac, deger = parca.strip().partition("=")
        if ayrac:
            ad = ad.strip(); deger = deger.strip()
            ciftler.append((ad, deger))
            cozulmus = _cerez_coz(deger)
            if cozulmus != deger:
                ciftler.append((ad, cozulmus))
    return ciftler

def _sorgu_ciftleri(istek_satiri):
    """İstek satırından ('GET /yol?a=1&b=2 HTTP/1.1') sorgu (ad, değer) çiftlerini çıkarır."""
    parcalar = istek_satiri.split(" ")
    yol = parcalar[1] if len(parcalar) > 1 else ""
    _, _, sorgu = yol.partition("?")
    if not sorgu:
        return []
    try:
        return urllib.parse.parse_qsl(sorgu, keep_blank_values=True)
    except Exception:
        return []

_KOMUT_PARAM_RX = dict(_ONCELIKLI_KATEGORILER)["Webshell Komut Parametresi"]

_TUHAF_AD_RX = re.compile(r"[<>\"'`();|\\]")

def form_bolunmus_mu(ciftler, haric=frozenset()):
    """Kodlanmamış & ya da = saldırıyı alan adlarına böler ("<img src=x&#x41;..."). Alan adında kod
    işareti varsa gövde birleştirilip bir kez de bütün olarak taranır."""
    if any(_TUHAF_AD_RX.search(ad) for ad, _ in ciftler):
        if (m := metin_supheli_mi("&".join(f"{a}={d}" if d else a for a, d in ciftler), False, haric)):
            return f"Form gövdesi: {m}"
    return None

def arguman_bazli_denetim(ciftler, konum, maks_arg=0, maks_uzunluk=0, haric=frozenset()):
    """Her (ad, değer) çiftini AYRI AYRI imza motorundan geçirir. Parametre sayısı/boyutu
    limitlerini uygular (HPP + aşırı-alan DoS). ADLAR da incelenir. Aynı adla yinelenen
    parametreler ayrıca birleştirilip taranır (bölünmüş saldırı). Döner: sebep | None."""
    if haric and _haric_mi(konum, haric):
        return None
    if maks_arg and len(ciftler) > maks_arg and not _haric_mi("aşırı parametre sayısı hpp", haric):
        return f"{konum}: aşırı parametre sayısı ({len(ciftler)} > {maks_arg}) — HPP/DoS şüphesi"
    gruplar = {}
    for ad, deger in ciftler:
        if maks_uzunluk and len(deger) > maks_uzunluk and not _haric_mi("aşırı uzun değer", haric):
            return f"{konum} '{ad}': aşırı uzun değer ({len(deger)} > {maks_uzunluk} bayt)"
        for hedef in (deger, ad):
            if (m := metin_supheli_mi(hedef, False, haric)):
                return f"{konum} '{ad[:60]}': {m}"
        if len(ad) <= 8 and _KOMUT_PARAM_RX.search(f"?{ad}={deger[:200]}") and not _haric_mi("Webshell Komut Parametresi", haric):
            return f"{konum} '{ad}': Webshell Komut Parametresi"
        gruplar.setdefault(ad, []).append(deger)
    if konum == "Form alanı" and (m := form_bolunmus_mu(ciftler, haric)):
        return m
    if len(gruplar) != len(ciftler):
        for ad, d in gruplar.items():
            if len(d) > 1 and (m := istek_supheli_mi(",".join(d), False, haric)):
                return f"{konum} '{ad[:60]}' (yinelenen): {m}"
    return None

def metin_supheli_mi(metin, url=False, haric=frozenset()):
    if (m := istek_supheli_mi(metin, url, haric)):
        return m
    m = zincirleme_saldiri_mi(metin)
    return None if m and haric and _haric_mi(m, haric) else m

JSON_TEK_TEK_MAKS = 5000

def govde_metinleri(govde_bytes, content_type):
    """Gövdeyi türüne göre denetlenecek (konum, metin) listesine ayırır (form hariç)."""
    ct = (content_type or "").lower()
    if "multipart/form-data" in ct:
        out = []
        for ad, _dosyalar, icerik, temiz_dosya in multipart_ayristir(govde_bytes, content_type) or []:
            out.append(("Form alanı (multipart)", ad))
            if not temiz_dosya:                    # belirsiz/dosya-değil → içeriği alan gibi tara
                out.append(("Form alanı (multipart)", icerik.decode("utf-8", "ignore")))
        return out
    if "json" in ct:
        try:
            degerler = dict.fromkeys(json_alanlari(govde_bytes))
        except Exception:
            return [("Gövde (ham)", govde_bytes.decode("utf-8", "ignore"))]
        if len(degerler) > JSON_TEK_TEK_MAKS:      # yüz binlerce küçük değerle CPU tüketmeye karşı
            yollar = [v for v in degerler if v[:1] in ("/", "\\", ".", "%") or v[1:2] == ":" or v[:5].lower() == "file:"]
            return [("JSON gövde", "\n".join(degerler))] + [("JSON gövde", v) for v in yollar[:20000]]
        return [("JSON gövde", v) for v in degerler]
    return [("Gövde", govde_bytes.decode("utf-8", "ignore"))]

def muafiyet_ayristir(satir):
    """'yol=kategori1,kategori2' | 'yol=*' | 'yol' (tüm kurallar). yol bir regex'tir; '/' ile
       başlıyorsa adresin BAŞINDAN eşleşir ('/admin/rapor' kuralı '/x/admin/rapor'a uymaz).
       Döner: (derlenmiş_regex, kategori_kümesi | None) ya da None (geçersiz/yorum)."""
    satir = satir.strip()
    if not satir or satir.startswith("#"):
        return None
    if "=" in satir:
        yol, kat = satir.split("=", 1)
        kat = kat.strip()
        kats = {k.strip().lower() for k in kat.split(",") if k.strip() and k.strip() != "*"}
        if not kats and kat != "*":
            return None              # "yol=" yazım hatası her şeyi muaf tutmasın
        kategoriler = kats or None
    else:
        yol, kategoriler = satir, None
    yol = yol.strip()
    if not yol:
        return None
    try:
        return (re.compile(("^(?:" + yol + ")") if yol.startswith("/") else yol, re.I), kategoriler)
    except re.error:
        return None

def muafiyetleri_yukle(dosya, satirlar=None):
    sonuc = []
    for s in (satirlar or []):
        m = muafiyet_ayristir(s)
        if m:
            sonuc.append(m)
    if dosya:
        try:
            with open(dosya, encoding="utf-8") as f:
                for satir in f:
                    m = muafiyet_ayristir(satir)
                    if m:
                        sonuc.append(m)
        except OSError:
            pass
    return sonuc

def muaf_kategoriler(yol, muafiyetler):
    """Bu yolda muaf kural adları: None = muafiyet yok, "*" = tüm imza kuralları, aksi halde küme.
    YALNIZCA sadeleştirilmiş yola bakılır; '?x=/muaf-yol' ya da '/muaf/../baska' işe yaramaz."""
    p, bulunan = yol_normalize(yol), set()
    for rx, kategoriler in muafiyetler or ():
        if rx.search(p):
            if kategoriler is None:
                return "*"
            bulunan |= kategoriler
    return frozenset(bulunan) or None

def muaf_mi(yol, sebep, muafiyetler):
    k = muaf_kategoriler(yol, muafiyetler)
    return bool(k) and (k == "*" or _haric_mi(sebep or "", k))

# ============================================================================
# İSTEĞE BAĞLI DENETİMLER (varsayılan KAPALI): her siteye uymaz, müşteriye göre açılır.
# Bulgu isteği 403 ile durdurur ama IP'yi YASAKLAMAZ; çünkü normal bir kullanıcı ya da yazılımcı da yapabilir.
# ============================================================================
GRAPHQL_MAKS_DERINLIK, GRAPHQL_MAKS_TOPLU, GRAPHQL_MAKS_TAKMA_AD = 15, 10, 30
_GRAPHQL_YOL_RX = re.compile(r"graphql|/gql\b", re.I)
# Kapanış tırnağı isteğe bağlı: kapanmayan metinde aynı yer tekrar tekrar taranmasın (doğrusal zaman)
_GRAPHQL_METIN_RX = re.compile(r'"""(?:[^"\\]|\\.|"(?!""))*(?:""")?|"(?:[^"\\\n]|\\.)*"?|#[^\n]*', re.S)
_DAHILI_BASLIKLAR = frozenset(("x-original-url", "x-rewrite-url", "x-override-url", "x-custom-ip-authorization", "x-middleware-subrequest"))
_WP_KULLANICI_RX = re.compile(r"[?&]author=\d|/wp-json/wp/v2/users(?!/me\b)|[?&]rest_route=/+wp/v2/users(?!/me\b)", re.I)
_YETKI_BAYRAK = frozenset(("isadmin", "isstaff", "issuperuser", "issuperadmin", "isroot", "admin", "superadmin", "superuser"))
_YETKI_ROL = frozenset(("role", "roles", "userrole", "usertype", "rol", "yetki", "accesslevel"))
_YETKI_DEGER = frozenset(("admin", "administrator", "superadmin", "superuser", "root", "yonetici", "yönetici", "owner"))

def graphql_asiri_mi(sorgu):
    """Şema keşfi, aşırı derin sorgu ya da tek istekte onlarca işlem (takma adla şifre deneme)."""
    s = _GRAPHQL_METIN_RX.sub('""', sorgu)
    if "__schema" in s or re.search(r"\b__type\s*\(", s):
        return "GraphQL şema keşfi (introspection)"
    derin = enderin = parantez = takma = 0
    for c in s:
        if c == "(":
            parantez += 1
        elif c == ")":
            parantez = max(parantez - 1, 0)
        elif not parantez:                      # argümanların içindeki { } ve : sayılmaz
            if c == "{":
                derin += 1
                enderin = max(enderin, derin)
            elif c == "}":
                derin -= 1
            elif c == ":":
                takma += 1
    if enderin > GRAPHQL_MAKS_DERINLIK:
        return f"GraphQL aşırı derin sorgu ({enderin} > {GRAPHQL_MAKS_DERINLIK})"
    if takma > GRAPHQL_MAKS_TAKMA_AD:
        return f"GraphQL tek istekte çok sayıda işlem ({takma} > {GRAPHQL_MAKS_TAKMA_AD})"
    return None

def _yetki_alani_mi(ad, deger):
    son = [x for x in re.split(r"[.\[\]]+", str(ad)) if x][-1:]
    son = son[0].lower().replace("_", "").replace("-", "") if son else ""
    deger = str(deger).strip().lower()
    return (son in _YETKI_BAYRAK and deger in ("1", "true", "yes", "on", "evet")) or (son in _YETKI_ROL and deger in _YETKI_DEGER)

def istege_bagli_denetim(komut, yol, headers, govde, content_type, acik):
    """acik: {'graphql','baslik','wp','yetki'} içinden açılmış olanlar. Döner: sebep | None."""
    if "baslik" in acik:
        for ad in headers.keys():
            if ad.lower() in _DAHILI_BASLIKLAR:
                return f"Dahili yönlendirme başlığı dışarıdan geldi: {ad}"
    if "wp" in acik and _WP_KULLANICI_RX.search(urllib.parse.unquote(yol)) and "wordpress_logged_in_" not in (headers.get("Cookie") or ""):
        return "WordPress kullanıcı listesi keşfi"
    if not acik & {"graphql", "yetki"}:
        return None
    ct = (content_type or "").lower()
    veri = None
    if govde and "json" in ct:
        try:
            veri = json.loads(govde)
        except (ValueError, RecursionError):
            return None
    if "graphql" in acik and _GRAPHQL_YOL_RX.search(yol.split("?", 1)[0]):
        if isinstance(veri, list) and len(veri) > GRAPHQL_MAKS_TOPLU:
            return f"GraphQL toplu istek ({len(veri)} > {GRAPHQL_MAKS_TOPLU})"
        sorgular = [x.get("query") for x in (veri if isinstance(veri, list) else [veri]) if isinstance(x, dict)]
        sorgular += [d for a, d in _sorgu_ciftleri(f"{komut} {yol} HTTP/1.1") if a == "query"]
        if govde and "application/graphql" in ct:
            sorgular.append(govde.decode("utf-8", "ignore"))
        for q in sorgular:
            if isinstance(q, str) and (m := graphql_asiri_mi(q)):
                return m
    if "yetki" in acik:
        ciftler = _sorgu_ciftleri(f"{komut} {yol} HTTP/1.1")
        if govde and "x-www-form-urlencoded" in ct:
            ciftler += urllib.parse.parse_qsl(govde.decode("utf-8", "ignore"), keep_blank_values=True)
        elif govde and "multipart/form-data" in ct:
            ciftler += multipart_alanlari_adli(govde, content_type)
        elif veri is not None:
            try:
                ciftler += _json_duzlestir_adli(veri)
            except RecursionError:
                return None
        for ad, deger in ciftler:
            if _yetki_alani_mi(ad, deger):
                return f"Yetki yükseltme alanı: {str(ad)[:40]}"
    return None

def tam_paket_denetimi(istek_satiri, headers, govde_bytes, content_type, maks_arg=0, maks_uzunluk=0, haric=frozenset()):
    """ModSecurity tarzı tam kapsamlı denetim: URL + sorgu parametreleri + TÜM header değerleri
    + Cookie + POST/JSON/multipart gövdesi (alan-bazlı). haric: bu yolda muaf tutulan kurallar."""
    def say(m, onek=""):      # muaf tutulmuş bulguyu yok say, denetime DEVAM et
        return f"{onek}{m}" if m and not (haric and _haric_mi(m, haric)) else None
    if (m := say(smuggling_supheli_mi(headers))):
        return m
    if null_byte_var_mi(istek_satiri) and (m := say("İstek içinde null-byte (\\x00/%00) — enjeksiyon/filtre atlatma denemesi olabilir")):
        return m
    if (m := say(crlf_enjeksiyonu_mi(istek_satiri), "URL: ") or say(metin_supheli_mi(istek_satiri, True, haric), "URL: ")
            or say(ekstra_kontroller(istek_satiri, istek_satiri.split(" ")[0] if istek_satiri else ""), "URL: ")):
        return m
    if (m := arguman_bazli_denetim(_sorgu_ciftleri(istek_satiri), "Sorgu parametresi", maks_arg, maks_uzunluk, haric)):
        return m
    basliklar = list(headers.items() if hasattr(headers, "items") else headers)
    site = next((d.strip().lower() for a, d in basliklar if a.lower() == "host"), None)
    for ad, deger in basliklar:
        la = ad.lower()
        if site and la in ("referer", "origin") and deger.split("://", 1)[-1].split("/", 1)[0].lower() == site:
            # Sitenin kendi adresi (ör. yerelde denenen http://127.0.0.1:8080) SSRF değildir; diğer kurallar çalışır
            if (m := metin_supheli_mi(deger, False, haric | {"ssrf"})):
                return f"Header '{ad}': {m}"
            continue
        if la == "user-agent" and (m := say(ua_supheli_mi(deger), "Şüpheli User-Agent: ")) and not _haric_mi("user-agent", haric):
            return f"{m} (UA='{deger[:60]}')"
        if la == "cookie":
            if (m := arguman_bazli_denetim(_cerez_ciftleri(deger), "Çerez", maks_arg, maks_uzunluk, haric)):
                return m
        elif (m := metin_supheli_mi(deger, False, haric)):
            return f"Header '{ad}': {m}"
    if not govde_bytes:
        return None
    ct = (content_type or "").lower()
    if "multipart/form-data" in ct and (m := multipart_govde_supheli_mi(govde_bytes, content_type, haric)):
        return f"Dosya yükleme: {m}"
    if "x-www-form-urlencoded" in ct:
        ham = govde_bytes.decode("utf-8", "ignore")
        if (m := say(kodlu_gecis_mi(ham), "Form alanı: ")):
            return m
        ciftler = urllib.parse.parse_qsl(ham, keep_blank_values=True)
        if ciftler:
            return arguman_bazli_denetim(ciftler, "Form alanı", maks_arg, maks_uzunluk, haric)
    for konum, metin in govde_metinleri(govde_bytes, content_type):
        if (m := metin_supheli_mi(metin, False, haric)):
            return f"{konum}: {m}"
    return None

# ============================================================================
# ANOMALİ-SKOR MODELİ + PARANOYA SEVİYELERİ (OWASP CRS tarzı)
# İlk-eşleşme→blok yerine her sinyali PUAN olarak biriktirir, eşik aşılınca bloklar.
# Böylece yüksek kapsam DÜŞÜK yanlış-pozitifle birleşir: tek güçlü imza (ağırlık 5)
# eşiği (varsayılan 5) tek başına aşar; zayıf sinyaller (2-3) BİRLEŞMEDEN bloklamaz.
# Paranoya seviyesi (PL1-4) hangi kural katmanlarının aktif olduğunu belirler:
# PL1 yalnızca yüksek-güven imzaları; üst PL'ler daha agresif/deneysel kuralları ekler
# (daha fazla kapsam, daha fazla olası FP). Varsayılan OPT-IN: --paranoya 0 = kapalı
# (klasik ilk-eşleşme davranışı korunur, geriye dönük uyumlu).
# ============================================================================
_KATEGORI_PUAN = {
    # kategori: (ağırlık, asgari_paranoya)
    "Log4Shell (JNDI enjeksiyonu)": (5, 1),
    "SQL Enjeksiyonu": (5, 1),
    "Komut Enjeksiyonu": (5, 1),
    "Web-Shell / Bilinen RCE Yolu": (5, 1),
    "XXE (XML Dış Varlık)": (5, 1),
    "XSS (Siteler Arası Betik)": (5, 1),
    "SSI (Server-Side Include)": (5, 1),
    "LFI/RFI/Path Traversal": (5, 1),
    "Açıkta Hassas Dosya Erişim Denemesi": (3, 2),
    "Yedek/Yapılandırma Dosyasına Erişim Denemesi": (3, 2),
    "CRLF/Header Enjeksiyonu (HTTP Response Splitting)": (3, 2),
    "Webshell Komut Parametresi": (3, 2),
}

def imza_skorla(metin, paranoya, url=False, haric=frozenset()):
    """Eşleşen her kategorinin ağırlığını toplar (kategori başına bir kez)."""
    formlar, ek = _formlar_ve_ek(metin)
    formlar = [(f, _kucult(f)) for f in formlar]
    puan = 0; vurus = []
    for ad, ara, parcalar, yalniz_url in _KURALLAR:
        w, pl = _KATEGORI_PUAN.get(ad, (5, 1))
        if pl > paranoya or (yalniz_url and not url) or (haric and _haric_mi(ad, haric)):
            continue
        for f, low in formlar:
            if (parcalar is None or any(p in low for p in parcalar)) and ara(f):
                puan += w; vurus.append((ad, w)); break
    for ad, rx in _OZEL_KURALLAR:                 # alıcının özel kuralları: ağırlık 4
        if any(rx.search(f) for f, _ in formlar) and not (haric and _haric_mi(f"Özel kural: {ad}", haric)):
            puan += 4; vurus.append((f"Özel kural: {ad}", 4))
    for f, low in formlar:
        if (m := dosya_yolu_saldirisi_mi(low, url)) and not (haric and _haric_mi(m, haric)):
            if not any(v[0] == _LFI_AD for v in vurus):
                puan += 5; vurus.append((m, 5))
            break
    for f, low in formlar:                        # yapısal SQL denetimi: tek başına yeterli
        if (m := sqli_tokenize_mi(f, low)) and not (haric and _haric_mi(m, haric)):
            puan += 5; vurus.append((m, 5)); break
    ekler = [satir_saldirisi_mi(metin), satir_saldirisi_mi(ek, True)] + [
        x for f, low in formlar for x in (gizli_komut_mi(f), bolunmus_xss_mi(f, low), gizli_ip_mi(f, low), imzasiz_jwt_mi(f))]
    for m in dict.fromkeys(filter(None, ekler)):  # aynı türden bulgu zaten sayıldıysa puan şişmesin
        if not (haric and _haric_mi(m, haric)) and not any(v[0].split(" ")[0] == m.split(" ")[0] for v in vurus):
            puan += 5; vurus.append((m, 5))
    return puan, vurus

def _denetim_yuzeyleri(istek_satiri, headers, govde_bytes, content_type):
    """Denetlenecek (konum, metin) yüzeyleri: URL, header, çerez, gövde alanları."""
    # Sorgu değerleri URL içinde zaten taranır; tekrar sayılıp puanı şişirmesin diye
    # parametreler yalnızca URL taraması temizse ayrıca sayılır (paket_skorla).
    _p = istek_satiri.split(" ")
    yz = [("URL", _p[1] if len(_p) > 1 else istek_satiri)]
    for ad, deger in (headers.items() if hasattr(headers, "items") else headers):
        if ad.lower() == "cookie":
            yz += [(f"Çerez:{ck}", x) for ck, cv in _cerez_ciftleri(deger) for x in (cv, ck)]
        else:
            yz.append((f"Header:{ad}", deger))
    if govde_bytes:
        if "x-www-form-urlencoded" in (content_type or "").lower():
            ciftler = urllib.parse.parse_qsl(govde_bytes.decode("utf-8", "ignore"), keep_blank_values=True)
            if ciftler:
                return yz + [(f"Form:{a[:60]}", x) for a, v in ciftler for x in (v, a)]
        yz += govde_metinleri(govde_bytes, content_type)
    return yz

def paket_skorla(istek_satiri, headers, govde_bytes, content_type, paranoya, maks_arg=0, maks_uzunluk=0, haric=frozenset()):
    """Tüm yüzeyleri skorlar, puanları toplar. Döner: (toplam_puan, [(sebep, ağırlık)])."""
    toplam = 0; nedenler = []
    def ekle(sebep, w):
        nonlocal toplam
        toplam += w; nedenler.append((sebep, w))
    def muaf(tur):
        return bool(haric) and _haric_mi(tur, haric)
    for m in (smuggling_supheli_mi(headers), "İstek içinde null-byte" if null_byte_var_mi(istek_satiri) else None,
              crlf_enjeksiyonu_mi(istek_satiri)):
        if m and not muaf(m):
            ekle(m, 5)
    sorgu = _sorgu_ciftleri(istek_satiri)
    hpp = maks_arg and not muaf("aşırı parametre sayısı hpp")
    if hpp and len(sorgu) > maks_arg:
        ekle(f"HPP: {len(sorgu)} sorgu parametresi > {maks_arg}", 5)
        return toplam, nedenler
    yuzeyler = _denetim_yuzeyleri(istek_satiri, headers, govde_bytes, content_type)
    if hpp and sum(k.startswith("Form:") for k, _ in yuzeyler) > 2 * maks_arg:
        ekle(f"HPP: form parametresi > {maks_arg}", 5)
        return toplam, nedenler
    url_puani = 0
    for konum, metin in yuzeyler:
        if maks_uzunluk and konum != "URL" and len(metin) > maks_uzunluk and not muaf("aşırı uzun değer"):
            ekle(f"{konum}: aşırı uzun değer", 5)
        p, vurus = imza_skorla(metin, paranoya, konum == "URL", haric) if metin else (0, [])
        if konum == "URL":
            url_puani = p
        for ad, w in vurus:
            ekle(f"{konum}: {ad}", w)
        if metin and (z := zincirleme_saldiri_mi(metin)) and not muaf(z):
            ekle(f"{konum}: {z}", 5)
    if not url_puani:
        for ad, v in sorgu:
            for ad2, w in imza_skorla(v, paranoya, False, haric)[1]:
                ekle(f"Sorgu:{ad[:60]}: {ad2}", w)
    for m in (kodlu_gecis_mi(istek_satiri), kodlu_gecis_mi(govde_bytes.decode("utf-8", "ignore"))
              if govde_bytes and "multipart/" not in (content_type or "").lower() else None):
        if m and not muaf(m) and not any(_LFI_AD in n for n, _ in nedenler):
            ekle(m, 5)
    if not toplam and govde_bytes and "x-www-form-urlencoded" in (content_type or "").lower():
        if (m := form_bolunmus_mu(urllib.parse.parse_qsl(govde_bytes.decode("utf-8", "ignore"), keep_blank_values=True), haric)):
            ekle(m, 5)
    if govde_bytes and "multipart/form-data" in (content_type or "").lower():
        if (m := multipart_govde_supheli_mi(govde_bytes, content_type, haric)):
            ekle(f"Dosya yükleme: {m}", 5)
    return toplam, nedenler

# ============================================================================
# Canlı log izleme (tail -f + logrotate desteği)
# ============================================================================
def canli_izle(yol, satir_islemci, durdur_kontrolu):
    f = open(yol, "r", errors="replace")
    f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    while not durdur_kontrolu():
        satir = f.readline()
        if satir:
            satir_islemci(satir.rstrip("\n"))
            continue
        try:
            guncel_inode = os.stat(yol).st_ino
        except FileNotFoundError:
            guncel_inode = None
        if guncel_inode is not None and guncel_inode != inode:
            try:
                f.close()
            except Exception:
                pass
            time.sleep(0.1)
            try:
                f = open(yol, "r", errors="replace")
                inode = os.fstat(f.fileno()).st_ino
            except FileNotFoundError:
                time.sleep(0.5)
        else:
            time.sleep(0.2)

# ============================================================================
# Ana olay günlüğü (JSON satırları - sonradan analiz için)
# ============================================================================
_olay_kilit = threading.Lock()
OLAY_MAKS_BAYT = 50 * 1024 * 1024

def olay_yaz(olay_dosyasi, kayit):
    try:
        satir = json.dumps(kayit, ensure_ascii=False) + "\n"
        with _olay_kilit:
            with open(olay_dosyasi, "a", encoding="utf-8", errors="replace") as f:
                if fcntl is not None:
                    fcntl.flock(f, fcntl.LOCK_EX)      # başka süreç de yazıyor olabilir (dosya kapanınca açılır)
                f.write(satir)
                f.flush()
                if f.tell() > OLAY_MAKS_BAYT and os.path.getsize(olay_dosyasi) > OLAY_MAKS_BAYT:
                    os.replace(olay_dosyasi, olay_dosyasi + ".1")      # diski doldurmasın: tek yedek tut
    except Exception:
        pass

import http.client, http.server, socketserver, ssl, struct

_BASLIK_ADI_RX = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_HOST_RX = re.compile(r"(?:[\w.-]+|\[[0-9a-fA-F:.]+\])(?::\d{1,5})?\Z", re.A)

class Istatistik:
    """Thread-güvenli WAF istatistikleri (gözlemlenebilirlik): toplam istek, engellenen,
    kategoriye göre dağılım, en çok engellenen IP'ler, çalışma süresi. Bellek sınırlı."""
    _KATEGORILER = ("giriş", "SQL", "XSS", "Komut", "LFI", "SSTI", "NoSQL", "SSRF", "XXE", "XPath",
                    "LDAP", "Webshell", "honeypot", "exploit yolu", "metod", "override",
                    "HPP", "aşırı parametre", "aşırı uzun", "bot", "anomali", "istihbarat",
                    "GeoIP", "JS challenge", "parmak izi", "Referer", "smuggling",
                    "null-byte", "Host", "bağlantı", "WebSocket")
    def __init__(self):
        self.k = threading.Lock(); self.baslangic = time.time()
        self.toplam = 0; self.engellenen = 0
        self.kategori = {}; self.ip_sayac = {}
    def istek(self):
        with self.k:
            self.toplam += 1
    def _kat(self, s):
        sl = (s or "").lower()
        for key in self._KATEGORILER:
            if key.lower() in sl:
                return key
        return "diğer"
    def engel(self, ip, sebep):
        kat = self._kat(sebep)
        with self.k:
            self.engellenen += 1
            self.kategori[kat] = self.kategori.get(kat, 0) + 1
        self.ip_ekle(ip)
    def ip_ekle(self, ip):
        with self.k:
            self.ip_sayac[ip] = self.ip_sayac.get(ip, 0) + 1
            if len(self.ip_sayac) > 20000:   # bellek sınırı: en çok engelleneni tut
                self.ip_sayac = dict(sorted(self.ip_sayac.items(), key=lambda x: -x[1])[:2000])
    def ozet(self):
        with self.k:
            top = sorted(self.ip_sayac.items(), key=lambda x: -x[1])[:10]
            return {"uptime_sn": int(time.time() - self.baslangic),
                    "toplam_istek": self.toplam, "engellenen": self.engellenen,
                    "engelleme_orani": round(self.engellenen / self.toplam, 4) if self.toplam else 0,
                    "kategoriler": dict(sorted(self.kategori.items(), key=lambda x: -x[1])),
                    "en_cok_engellenen_ip": [{"ip": i, "sayi": c} for i, c in top]}


_GOVDE_KUSURLARI = frozenset(("StartBoundaryNotFoundDefect", "MultipartInvariantViolationDefect", "CloseBoundaryNotFoundDefect",
                              "NoBoundaryInMultipartDefect", "InvalidMultipartContentTransferEncodingDefect"))

class _ProxyIsleyici(http.server.BaseHTTPRequestHandler):
    # Bu sınıf düzeyindeki alanlar main()'de proxy_ana_dongu tarafından doldurulur.
    # DÜRÜST NOT: Bunların hepsi BELLEK-İÇİ işlemdir (dict/deque sorgusu), ağ çağrısı
    # YOKTUR — bu yüzden istek başına eklenen gecikme ölçülemeyecek kadar küçüktür.
    ic_host = "127.0.0.1"
    ic_port = 8000
    guvenilir_aglar = None
    yasak = None
    govde_maks_boyut = 2 * 1024 * 1024
    fail_kapali = True
    olay_dosyasi = "hydrogenwaf_olaylar.log"
    protocol_version = "HTTP/1.1"
    istihbarat = None
    bot_dogrulayici = None
    genel_oran = None
    statik_oran = None
    ip_basligi = ""              # verilirse gerçek istemci IP'si YALNIZCA bu başlıktan okunur
    ic_zaman_asimi = 60          # origin yanıt zaman aşımı (sn)
    YANIT_TAMPON = 2 * 1024 * 1024
    tarama_oran = None
    brute_oran = None
    ua_rotasyon = None
    yol_patlama = None
    referrer_spam_kontrol = True
    tarama_esik_metin = ""
    brute_esik_metin = ""
    genel_esik_metin = ""
    honeypot_yolu = None
    honeypot_enjekte = True
    izinli_hostlar = None
    geoip_araliklar = []
    geoip_engelli_ulkeler = None
    geoip_izinli_ulkeler = None
    dagitik_takip = None
    giris_koruma = None
    giris_hesap_alanlari = frozenset()
    giris_yollari = []           # müşterinin --giris-yolu ile verdiği adresler
    _giris = None
    dagitik_esik = 50
    maks_baslik_sayisi = 60
    baglanti_sayaci = None
    guvenlik_basligi_ekle = True
    csp_degeri = None
    csp_adi = "Content-Security-Policy"   # rapor modunda ...-Report-Only
    csp_guclu = None             # --csp-guclu: csp_guclu_kur() sonucu
    csp_rapor_uri = ""
    sizinti_tarama_ac = True
    sizinti_hepsini_engelle = False
    ek_kotu_yollar = frozenset()
    js_dogrulama_ac = True
    js_pow_zorluk = 0
    ja_engelli = None            # engellenecek JA3/JA4 parmak izleri (frozenset)
    ja_tutarsizlik_engelle = False  # tarayıcı-UA + TLS'te GREASE yok -> sert engel mi
    ja_logla = False             # JA parmak izlerini kayda yaz (CDN başlığı dahil)
    cf_ja_header = ""            # CDN'in gerçek-istemci JA3/JA4 ilettiği başlık adı
    cf_bot_header = ""           # CDN'in bot skorunu ilettiği başlık adı
    cf_bot_esik = 30             # bu skorun altı (≤) bot-benzeri sayılır (CF: 1-99, düşük=bot)
    cf_bot_engelle = False       # düşük bot skorunda sert engel mi (varsayılan: puana katkı)
    ws_ac = True                 # WebSocket tünelleme açık mı
    ws_denetim = True            # client->origin WS metin karelerini imza taramasından geçir
    ws_maks_mesaj = 1_048_576    # yeniden birleştirilen tek mesaj üst sınırı (bayt)
    ws_maks_cerceve = 10_485_760 # tek çerçeve payload üst sınırı (bayt) — bellek-tüketme DoS'a karşı
    ws_bosta_zaman_asimi = 300   # tünelde boşta kalma zaman aşımı (sn)
    maks_arg_sayisi = 512        # tek istekteki azami parametre sayısı (HPP/DoS; 0=kapalı)
    maks_arg_uzunluk = 0         # tek parametre değeri azami uzunluğu (bayt; 0=kapalı, FP riski)
    paranoya = 0                 # 0=klasik ilk-eşleşme; 1-4=anomali-skor modu (paranoya seviyesi)
    skor_esik = 5                # anomali-skor modunda blok eşiği (tek güçlü imza=5)
    izinli_metodlar = frozenset({"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"})
    istege_bagli = frozenset()     # açılan isteğe bağlı denetimler (bkz. istege_bagli_denetim)
    metod_override_engelle = True  # X-HTTP-Method-Override ile metod gizleme atlatmasını engelle
    muafiyetler = None           # yanlış-pozitif istisnaları: [(yol_regex, kategori_kümesi|None)]
    ic_ssl_ctx = None            # origin'e HTTPS için SSL bağlamı (None = düz HTTP)
    timeout = 20                 # Slowloris: istemci soketi okuma zaman aşımı (sn); setup()'ta uygulanır
    istatistik = None            # Istatistik örneği (gözlemlenebilirlik)
    saglik_yolu = "/healthz"     # LB sağlık ucu (origin'e gitmez)
    istatistik_yolu = ""         # istatistik/metrik ucu (boş = kapalı)
    istatistik_token = ""        # istatistik ucu için X-HydrogenWAF-Token (boş = yalnız localhost)
    canary_takibi = None
    zamanlama_analizi = None
    referer_zorunlu_ac = True
    l7_ban_esik = 4
    l7_captcha_esik = 2
    captcha_site_anahtari = None
    captcha_gizli_anahtar = None
    captcha_dogrulama_url = None
    captcha_gecenler = None
    paylasim = None                  # çok süreçte CokSurec: sayaçları diğer süreçlere bildirir
    anomali = None
    anomali_engelle = False
    _temiz, _loglandi = True, False

    def _captcha_gecti_mi(self, ip):
        if self.captcha_gecenler is None:
            return False
        return self.captcha_gecenler.gecti_mi(ip)

    def _sayfa_gonder(self, sayfa):
        sayfa = sayfa.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(sayfa)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(sayfa)

    def _captcha_sayfasini_goster(self, hedef=None):
        self._sayfa_gonder(CAPTCHA_SAYFA_SABLONU.format(
            site_anahtari=_html.escape(self.captcha_site_anahtari or ""),
            hedef_yol=_html.escape(yerel_yol(hedef or self.path))))

    def _captcha_geri_donus_isle(self, ip):
        govde, hata = self._govdeyi_oku()
        if hata or not self.captcha_gizli_anahtar:
            self._reddet(404 if not hata else 413, "Bulunamadı." if not hata else "İstek gövdesi çok büyük.")
            return
        alanlar = urllib.parse.parse_qs((govde or b"").decode("utf-8", "ignore"))
        yanit_tokeni = (alanlar.get("h-captcha-response") or alanlar.get("cf-turnstile-response") or [""])[0]
        hedef = yerel_yol((alanlar.get("hwaf_hedef") or ["/"])[0])
        if (yanit_tokeni and self.captcha_gecenler is not None
                and captcha_dogrula(self.captcha_gizli_anahtar, yanit_tokeni, self.captcha_dogrulama_url)):
            self.captcha_gecenler.gecti_say(ip)
            self.send_response(302)
            self.send_header("Location", urllib.parse.quote(hedef, safe="/?&=%#:;,+@!$'()*~[]"))
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._captcha_sayfasini_goster(hedef)

    def log_message(self, *a):
        pass  # kendi olay günlüğümüzü tutuyoruz, http.server'ın varsayılan stderr loguna gerek yok

    disable_nagle_algorithm = True   # başlık+gövde ayrı yazıldığında ~40 ms gecikmeyi önler
    _govde_bekliyor = False          # okunmamış istek gövdesi var mı
    _yanit_basladi = False

    def version_string(self):
        return "HydrogenWAF"         # Python sürümünü dışarı sızdırma

    def setup(self):
        super().setup()
        self._baglanti_ip = self.client_address[0]
        if self.baglanti_sayaci is not None:
            self.baglanti_sayaci.baglanti_ac(self._baglanti_ip)

    def parse_request(self):
        self._govde_bekliyor = self._yanit_basladi = False
        return super().parse_request()

    def handle_expect_100(self):
        # Çerçevesi bozuk isteğe "devam et" deme; _isle reddedecek
        if not self._cerceve_hatasi():
            self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        return True

    def end_headers(self):
        # Gövdesi OKUNMADAN yanıtlanan isteğin baytları bağlantıda kalır ve sonraki istek
        # sanılırdı (request smuggling). Böyle bağlantı daima kapatılır.
        if self._govde_bekliyor and not self.close_connection:
            self.send_header("Connection", "close")
        self._yanit_basladi = True
        super().end_headers()

    def finish(self):
        if self.baglanti_sayaci is not None:
            self.baglanti_sayaci.baglanti_kapat(self._baglanti_ip)
        try:
            if self._govde_bekliyor:   # okunmamış gövdeyi kısa süre boşalt ki istemci yanıtı alabilsin
                self.connection.shutdown(socket.SHUT_WR)
                self.connection.settimeout(0.5)
                son = time.monotonic() + 1.5
                while time.monotonic() < son and self.connection.recv(65536):
                    pass
        except Exception:
            pass
        try:
            super().finish()
        except Exception:
            pass

    def _gercek_ip(self):
        peer_ip = _ip_gecerli(self.client_address[0]) or self.client_address[0]
        return gercek_ip_belirle(peer_ip, self.headers, self.guvenilir_aglar, self.ip_basligi)

    def _cerceve_hatasi(self):
        """İsteğin sınırları TEK anlamlı mı? WAF ile arka sunucunun farklı yorumlayabileceği
        her biçim (kaçakçılık) 400 ile reddedilir. Hata yoksa None döner."""
        h = self.headers
        # Ayrıştırıcı, gövdeyi görmediği için HER multipart isteğe "gövde hatası" yazar; bunlar başlık
        # hatası değildir. Tanınmayan her başka hata reddedilir (güvenli taraf).
        if any(type(d).__name__ not in _GOVDE_KUSURLARI for d in getattr(h, "defects", ())):
            return "Bozuk başlık yapısı"
        for ad, deger in h.items():
            if not _BASLIK_ADI_RX.match(ad):
                return "Geçersiz başlık adı"
            if "\r" in deger or "\n" in deger or "\x00" in deger:
                return "Başlık değerinde satır sonu"
        cl = h.get_all("Content-Length") or []
        te = h.get_all("Transfer-Encoding") or []
        if te and (cl or len(te) > 1 or te[0].strip().lower() != "chunked" or self.request_version != "HTTP/1.1"):
            return "Belirsiz Transfer-Encoding (HTTP Request Smuggling göstergesi)"
        if len(cl) > 1 or (cl and not re.match(r"[0-9]{1,18}\Z", cl[0].strip())):
            return "Geçersiz Content-Length (HTTP Request Smuggling göstergesi)"
        host = h.get_all("Host") or []
        if len(host) > 1 or (host and not _HOST_RX.match(host[0].strip())):
            return "Geçersiz Host başlığı"
        if not (self.path.startswith("/") or (self.path == "*" and self.command == "OPTIONS")):
            return "Geçersiz istek hedefi"
        self._govde_bekliyor = bool(te) or bool(cl and int(cl[0]))
        return None

    def _govdeyi_oku(self):
        """Gövdeyi (Content-Length ya da chunked) tamamen okur. Döner: (gövde, hata)."""
        if not self._govde_bekliyor:
            return b"", None
        if self.headers.get("Transfer-Encoding"):
            parcalar, toplam = [], 0
            while True:
                satir = self.rfile.readline(1026)
                m = re.match(rb"([0-9a-fA-F]{1,8})[ \t]*(?:;[^\r\n]*)?\r\n\Z", satir)
                if not m:
                    return None, "BOZUK"
                n = int(m.group(1), 16)
                if n == 0:
                    break
                toplam += n
                if toplam > self.govde_maks_boyut:
                    return None, "COK_BUYUK"
                veri = self.rfile.read(n)
                if len(veri) != n or self.rfile.read(2) != b"\r\n":
                    return None, "BOZUK"
                parcalar.append(veri)
            for _ in range(32):                    # trailer satırları: oku ve at
                if (satir := self.rfile.readline(8194)) == b"\r\n":
                    self._govde_bekliyor = False
                    return b"".join(parcalar), None
                if not satir.endswith(b"\n"):
                    break
            return None, "BOZUK"
        uzunluk = int(self.headers["Content-Length"])
        if uzunluk > self.govde_maks_boyut:
            return None, "COK_BUYUK"
        govde = self.rfile.read(uzunluk)
        if len(govde) != uzunluk:
            return None, "BOZUK"
        self._govde_bekliyor = False
        return govde, None

    def _reddet(self, kod, mesaj, basliklar=()):
        if self._yanit_basladi:          # yanıtın ortasında ikinci bir yanıt yazma
            self.close_connection = True
            return
        govde = mesaj.encode("utf-8")
        try:
            self.send_response(kod)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(govde)))
            for k, v in basliklar:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(govde)
        except OSError:
            self.close_connection = True

    def _isle(self):
        """Tek IP'nin EŞZAMANLI isteklerini gerçek istemci IP'siyle sayar (CDN arkasında ham
        bağlantı IP'si CDN'e aittir), ardından denetimi çalıştırır."""
        if not self.path.isascii():
            self.path = urllib.parse.quote(self.path.encode("latin1", "ignore"), safe="/?&=%#:;,+@!$'()*~[]<>\"{}|\\^`")
        try:
            hata = self._cerceve_hatasi()
            ip = self._gercek_ip()
        except Exception:
            hata, ip = "Bozuk istek", self.client_address[0]
        if hata:
            self._govde_bekliyor = True      # sınırı bilinmeyen bağlantı yeniden kullanılmaz
            olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                          "ip": ip, "sebep": hata, "yol": self.path[:500], "kaynak": "proxy-protokol"})
            self._reddet(400, "Geçersiz istek.")
            return
        say = self.baglanti_sayaci is not None and ip != self._baglanti_ip
        if say:
            self.baglanti_sayaci.baglanti_ac(ip)
        try:
            self._denetle(ip)
        finally:
            if self.paylasim is not None:
                self.paylasim.gonder()
            if say:
                self.baglanti_sayaci.baglanti_kapat(ip)

    def _denetle(self, ip):
        simdi = time.time()
        self._temiz, self._loglandi, self._giris = True, False, None
        try:
            yol_temiz = self.path.split("?", 1)[0]
            # Sağlık ucu: LB için — tüm kontrolleri atlar, origin'e gitmez, ban'dan etkilenmez
            if self.saglik_yolu and yol_temiz == self.saglik_yolu:
                self._reddet(200, "OK")
                return
            # İstatistik ucu: erişim-kontrollü (token varsa token; yoksa yalnız localhost)
            if self.istatistik_yolu and yol_temiz == self.istatistik_yolu and self.istatistik is not None:
                peer = self.client_address[0] if self.client_address else ""
                if self.istatistik_token:
                    yetkili = hmac.compare_digest(self.headers.get("X-HydrogenWAF-Token", "").encode("utf-8", "ignore"),
                                                  self.istatistik_token.encode())
                else:
                    yetkili = peer in ("127.0.0.1", "::1") and ip == peer
                if not yetkili:
                    self._reddet(403, "Yetkisiz.")
                    return
                self._reddet(200, json.dumps(self.istatistik.ozet(), ensure_ascii=False))
                return
            if self.istatistik is not None:
                self.istatistik.istek()

            if self.yasak.gercek_uygula and self.yasak.engelli_mi(ip):
                self._reddet(403, "Erişim engellendi.")
                return

            # Aşırı uzun adres reddedilir ama kişi YASAKLANMAZ (kuru çalıştırmada aşağıdaki denetim kaydeder)
            if self.yasak.gercek_uygula and len(self.path) > MAKS_ISTEK_UZUNLUGU and not _haric_mi(
                    "aşırı uzun istek", muaf_kategoriler(self.path, self.muafiyetler) or ()):
                self._temiz = False
                olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "ip": ip,
                                              "sebep": f"Aşırı uzun adres ({len(self.path)} karakter)", "yol": self.path[:500], "kaynak": "proxy"})
                self._reddet(414, "Adres çok uzun.")
                return

            # ---- HTTP metod/protokol sertleştirmesi (O(1), zaman-aşımsız) ----
            # Beyaz-liste dışı metod (TRACE/TRACK/CONNECT/DEBUG/çöp) → engelle (XST, proxy
            # kötüye kullanımı, keşif). Meşru hiçbir tarayıcı/istemci bunları kullanmaz.
            if self.izinli_metodlar and self.command not in self.izinli_metodlar:
                if self._reddet_ve_yasakla(ip, f"İzin verilmeyen HTTP metodu: {self.command} (XST/proxy kötüye kullanımı/keşif şüphesi)"):
                    return
            # Metod-override: WAF/kural atlatma için gerçek metodu gizleme tekniği. Override
            # değeri de beyaz-listeye tabidir; değilse engellenir (varsayılan açık).
            if self.metod_override_engelle:
                for h in ("X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"):
                    ov = (self.headers.get(h, "") or "").strip().upper()
                    if ov and self.izinli_metodlar and ov not in self.izinli_metodlar:
                        if self._reddet_ve_yasakla(ip, f"Metod-override atlatması: {h}: {ov} (WAF/kural bypass şüphesi)"):
                            return

            # HTTP protokol doğrulama: Host beyaz-liste (cache-poisoning/host-header injection),
            # başlık sayısı sınırı (header-flood). Erken ve ucuz kontroller.
            if self.izinli_hostlar:
                host = (self.headers.get("Host", "") or "").split(":")[0].lower()
                if host and host not in self.izinli_hostlar:
                    if self._reddet_ve_yasakla(ip, f"İzin verilmeyen Host başlığı: '{host}' (cache-poisoning/host-header injection şüphesi)"):
                        return
            if len(self.headers) > self.maks_baslik_sayisi:
                if self._reddet_ve_yasakla(ip, f"Aşırı başlık sayısı ({len(self.headers)} > {self.maks_baslik_sayisi}) — protokol anomalisi"):
                    return
            if self.geoip_araliklar:
                _u = geoip_ulke(ip, self.geoip_araliklar)
                if _u and ((self.geoip_engelli_ulkeler and _u in self.geoip_engelli_ulkeler) or
                           (self.geoip_izinli_ulkeler and _u not in self.geoip_izinli_ulkeler)):
                    if self._reddet_ve_yasakla(ip, f"GeoIP ülke engeli: {_u}"):
                        return

            # EN YÜKSEK ÖNCELİK: bal küpü tuzağı. Meşru hiç kimse buraya girmez.
            if self.honeypot_yolu and honeypot_tetiklendi_mi(self.path, self.honeypot_yolu) and not self._gercek_bot_mu(ip):
                if self._reddet_ve_yasakla(ip, f"Bal küpü (honeypot) tuzağına girdi: {self.path}"):
                    return

            # Bilinen kötü yol (O(1) set araması) — gizli dosya/exploit/tarayıcı probu
            if kotu_yol_mu(self.path, self.ek_kotu_yollar) and not (
                    self.muafiyetler and muaf_mi(self.path, "Bilinen kötü/exploit yolu", self.muafiyetler)):
                if self._reddet_ve_yasakla(ip, f"Bilinen kötü/exploit yolu: {self.path[:120]}"):
                    return

            # Anlık eşzamanlı bağlantı sınırı (Slowloris/bağlantı-tüketme DoS'a karşı)
            if self.baglanti_sayaci is not None and self.baglanti_sayaci.esik_asildi_mi(ip):
                if self._reddet_ve_yasakla(ip, "Tek IP'den aşırı sayıda eşzamanlı bağlantı (Slowloris/DoS şüphesi)"):
                    return

            ua = self.headers.get("User-Agent", "")

            # ---- TLS parmak izi (JA3/JA4) — yalnızca doğrudan-TLS modunda dolu olur ----
            ja = getattr(self.connection, "_ja", None)
            ja_tutarsiz = False
            if ja:
                # 1) Açıkça engellenen parmak izi (bilinen bot/araç imzası) -> sert engel
                if self.ja_engelli and (ja["ja4"] in self.ja_engelli or ja["ja3"] in self.ja_engelli):
                    if self._reddet_ve_yasakla(ip, f"Engellenen TLS parmak izi (ja4={ja['ja4']})"):
                        return
                # 2) Tutarlılık: UA 'tarayıcı' diyor ama TLS'te GREASE yok (modern tarayıcılar
                #    her zaman GREASE gönderir; python/go/curl göndermez) -> UA sahteciliği şüphesi
                ja_tutarsiz = (not ja["grease"]) and bool(_TARAYICI_UA_RX.search(ua))
                if ja_tutarsiz and self.ja_tutarsizlik_engelle:
                    if self._reddet_ve_yasakla(
                        ip, f"TLS/UA tutarsızlığı: UA tarayıcı iddiasında ama TLS parmak izi "
                            f"tarayıcı değil (ja4={ja['ja4']}, GREASE yok) — UA sahteciliği şüphesi"):
                        return

            # ---- CDN (Cloudflare vb.) tarafından iletilen JA / bot-skoru başlıkları ----
            # CF arkasında hydrogenwaf gerçek istemcinin TLS'ini GÖREMEZ; CF kendi edge'inde
            # hesaplayıp başlıkla geçirir. Bu başlıklara YALNIZCA bağlantı güvenilir bir
            # CDN IP'sinden geldiyse güvenilir (yoksa doğrudan bağlanan biri uydurabilir).
            cf_bot_supheli = False
            if (self.cf_ja_header or self.cf_bot_header):
                peer = self.client_address[0] if self.client_address else ""
                if self.guvenilir_aglar is not None and self.guvenilir_aglar.guvenilir_mi(peer):
                    if self.cf_ja_header:
                        cf_ja = self.headers.get(self.cf_ja_header, "").strip()
                        if cf_ja:
                            if self.ja_logla:
                                self.log(f"[JA/CDN] {ip} {self.cf_ja_header}={cf_ja}")
                            if self.ja_engelli and cf_ja in self.ja_engelli:
                                if self._reddet_ve_yasakla(ip, f"Engellenen TLS parmak izi (CDN başlığı: {cf_ja})"):
                                    return
                    if self.cf_bot_header:
                        try:
                            skor = int((self.headers.get(self.cf_bot_header, "") or "").strip())
                        except ValueError:
                            skor = -1
                        # CF bot skoru 1-99 (düşük = bot-benzeri). Eşik altı → şüpheli.
                        if 0 <= skor <= self.cf_bot_esik:
                            if self.cf_bot_engelle:
                                if self._reddet_ve_yasakla(ip, f"CDN bot skoru düşük ({skor} ≤ {self.cf_bot_esik})"):
                                    return
                            else:
                                cf_bot_supheli = True

            # Doğrulanmış arama motoru botu mu? Öyleyse hiçbir kurala takılmadan geç.
            if self.bot_dogrulayici is not None:
                durum, bot_adi = self.bot_dogrulayici.kontrol_et(ip, ua)
                if durum == "guvenilir":
                    govde, hata = self._govdeyi_oku()
                    if hata:
                        self._reddet(413 if hata == "COK_BUYUK" else 400, "Geçersiz istek gövdesi.")
                        return
                    self._ilet(govde, ip)
                    return
                if durum == "sahte":
                    if self._reddet_ve_yasakla(ip, f"UA '{bot_adi}' iddia ediyor ama DNS doğrulaması BAŞARISIZ (sahte bot)"):
                        return

            # ---- CAPTCHA geri-dönüş uç noktası: kendi iç yolumuz, saldırı taramasından önce ----
            if self.path.startswith("/__hydrogenwaf_captcha_dogrula") and self.command == "POST":
                self._captcha_geri_donus_isle(ip)
                return

            # ---- Hassas uçlarda Referer/Origin zorunluluğu (GÜÇLÜ, TEK BAŞINA yeterli sinyal) ----
            if self.referer_zorunlu_ac and self.command == "POST" and referer_origin_tutarsiz_mi(
                    self.headers.get("Host", ""), self.headers, self.path, HASSAS_UC_RX):
                if self._reddet_ve_yasakla(ip, f"Hassas uca ({self.path}) Referer/Origin uyuşmuyor veya yok "
                                             "(formu atlayıp doğrudan uca saldırı şüphesi)"):
                    return

            # ---- CAPTCHA'yı daha önce geçmiş mi? Geçtiyse tüm zayıf-sinyal katmanını atla ----
            captcha_gecti = self._captcha_gecti_mi(ip)

            # ---- JS bulmacası: yalnızca SAYFA GEZİNME istekleri için (API/JSON çağrılarını BOZMAZ) ----
            kabul = self.headers.get("Accept", "")
            navigasyon_istegi = (self.command == "GET" and "text/html" in kabul)
            js_dogrulandi = True
            if self.yasak.gercek_uygula and self.js_dogrulama_ac and navigasyon_istegi and not captcha_gecti:
                nonce, token = js_cerezini_coz(self.headers.get("Cookie", ""))
                js_dogrulandi, js_sebep = js_dogrulamasi_gecerli_mi(nonce, token, self.js_pow_zorluk, ua)
                if not js_dogrulandi:
                    # Headless/otomasyon tespit edildiyse: yeniden challenge değil, doğrudan ENGELLE
                    if "headless" in js_sebep:
                        if self._reddet_ve_yasakla(ip, f"JS challenge: {js_sebep} (otomasyon tarayıcısı)"):
                            return
                    # Doğrulama sayfası 200 döner; saldırı içeren isteğe sayfa değil doğrudan 403 verilir.
                    # (Doğrulanmış ziyaretçinin isteği aşağıda taranır, yani hiçbir istek iki kez taranmaz.)
                    sebep = self._imza_sebebi(ip, b"", "")
                    if sebep and self._reddet_ve_yasakla(ip, sebep):
                        return
                    self._sayfa_gonder(js_bulmaca_sayfasi(js_nonce_uret(ua), self.path, self.js_pow_zorluk))
                    return

            # ---- Zayıf sinyal puanlaması (JS zaten doğrulandıysa ya da CAPTCHA geçildiyse atlanır) ----
            if not captcha_gecti and (not navigasyon_istegi or js_dogrulandi):
                eksikler = tarayici_baslik_eksikleri(self.headers) if not navigasyon_istegi else []
                robotik = (self.zamanlama_analizi.robotik_mi(ip, simdi)
                           if self.zamanlama_analizi is not None else False)
                tarayici_iddiasi = "Mozilla" in ua
                canary_supheli = (self.canary_takibi.kontrol_et(ip, CANARY_CEREZ_ADI in self.headers.get("Cookie", ""))
                                   if self.canary_takibi is not None and tarayici_iddiasi and not navigasyon_istegi else False)
                puan = l7_bot_supheli_puani(eksikler, robotik, tarayici_iddiasi) + (1 if canary_supheli else 0) + (2 if ja_tutarsiz else 0) + (3 if cf_bot_supheli else 0)

                if puan >= self.l7_ban_esik:
                    if self._reddet_ve_yasakla(
                        ip, f"L7 bot şüphe puanı eşiği aşıldı ({puan}/{self.l7_ban_esik}): "
                            f"eksik_başlık={eksikler}, robotik_zamanlama={robotik}, canary_şüpheli={canary_supheli}"):
                        return
                if self.yasak.gercek_uygula and puan >= self.l7_captcha_esik and self.captcha_site_anahtari:
                    self._captcha_sayfasini_goster()
                    return

            sebep = None
            statik = self.command in ("GET", "HEAD") and statik_mi(yol_temiz)
            if self.istihbarat is not None and self.istihbarat.kotu_mu(ip):
                sebep = "IP, herkese açık tehdit istihbaratı listesinde (Spamhaus DROP / blocklist.de)"
            elif (m := ua_supheli_mi(ua)):
                sebep = f"Şüpheli User-Agent: {m} (UA='{ua[:60]}')"
            elif self.referrer_spam_kontrol and referrer_spam_mi(self.headers.get("Referer", "")):
                sebep = f"Bilinen spam-referrer trafiği (referrer='{self.headers.get('Referer', '')[:80]}')"
            elif self.ua_rotasyon is not None and self.ua_rotasyon.kontrol_et(ip, ua, simdi):
                sebep = "Kısa sürede çok farklı User-Agent (proxy/botnet rotasyonu şüphesi)"
            elif self.yol_patlama is not None and not statik and self.yol_patlama.kontrol_et(ip, yol_temiz, simdi):
                sebep = "Kısa sürede çok sayıda farklı yol (içerik kazıma/keşif davranışı)"
            elif (HASSAS_UC_RX.search(self.path) and self.command == "POST"
                  # Giriş koruması sonuca göre sayar; xmlrpc'de sonuç XML içinde olduğu için her POST sayılır
                  and (self.giris_koruma is None or "xmlrpc" in self.path.lower())
                  and self.brute_oran is not None and self.brute_oran.kontrol_et(ip, simdi)):
                sebep = f"Hassas uca ({self.path}) kısa sürede çok fazla POST (brute-force şüphesi)"
            elif (oran := self.statik_oran if statik else self.genel_oran) is not None and oran.kontrol_et(ip, simdi):
                sebep = "Genel oran sınırı aşıldı (olası DoS/bot trafiği)"

            if sebep:
                if self._reddet_ve_yasakla(ip, sebep):
                    return

            govde, govde_hata = self._govdeyi_oku()
            if govde_hata == "COK_BUYUK":
                self._reddet(413, "İstek gövdesi çok büyük.")
                return
            if govde_hata:
                self._reddet(400, "Geçersiz istek gövdesi.")
                return
            ham_govde = govde               # origin'e istemcinin gönderdiği haliyle iletilir
            govde, kod_hatasi = govde_kodlamasini_ac(govde, self.headers.get("Content-Encoding"), self.govde_maks_boyut)
            if kod_hatasi:
                olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                              "ip": ip, "sebep": kod_hatasi, "yol": self.path, "kaynak": "proxy-govde"})
                if self.yasak.gercek_uygula:
                    self._reddet(415, "Desteklenmeyen gövde kodlaması.")
                    return
                govde = ham_govde

            content_type = self.headers.get("Content-Type", "")
            sebep = self._imza_sebebi(ip, govde, content_type)
            if sebep:
                if self._reddet_ve_yasakla(ip, sebep):
                    return

            if self.istege_bagli and (sebep := istege_bagli_denetim(self.command, self.path, self.headers, govde, content_type, self.istege_bagli)) \
                    and not (self.muafiyetler and muaf_mi(self.path, sebep.split(":", 1)[0], self.muafiyetler)):
                if self._reddet_yasaksiz(ip, sebep):
                    return

            if self.giris_koruma is not None and self.command == "POST" and self._giris_engelle(ip, yol_temiz, govde, content_type, simdi):
                return

            # Entropi: TEK BAŞINA bloklamaz (JWT/base64 resim gibi meşru şeyler de yüksek
            # entropili olabilir) — yalnızca generic/boş Content-Type ile gelen, uzun ve
            # anormal derecede rastgele gövdeler için BİLGİ amaçlı log kaydı düşer.
            if govde and len(govde) > 200 and not content_type:
                entropi = shannon_entropi(govde[:4096])
                if entropi > 7.2:
                    olay_yaz(self.olay_dosyasi, {
                        "zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                        "ip": ip, "sebep": f"BİLGİ: Yüksek entropili ({entropi:.2f}) gövde, "
                                           "Content-Type belirtilmemiş (şifreli/gizlenmiş veri olabilir, engellenmedi)",
                        "yol": self.path, "kaynak": "proxy-entropi"})

            # İstatistiksel anomali: varsayılan yalnızca kayıt. --anomali-engelle ile bu İSTEK
            # reddedilir ama IP yasaklanmaz (istatistik, imza kadar kesin değildir).
            a_deger = None
            if self.anomali is not None:
                a_deger = anomali_degerleri(self.path, govde, content_type)
                a_puan, a_neden = self.anomali.puanla(a_deger)
                if a_puan >= self.anomali.esik:
                    self._temiz = False
                    engelle = self.anomali_engelle and self.yasak.gercek_uygula
                    olay_yaz(self.olay_dosyasi, {
                        "zaman": datetime.datetime.now().isoformat(timespec="seconds"), "ip": ip,
                        "sebep": f"Anomali (puan {a_puan:.1f}, {'engellendi' if engelle else 'yalnızca kayıt'}) → {a_neden}",
                        "yol": self.path, "kaynak": "proxy-anomali"})
                    if engelle:
                        self._reddet(403, "İstek güvenlik kuralları tarafından engellendi.")
                        return

            # ---- WebSocket upgrade: el sıkışması WAF'tan geçti; çift yönlü tünel aç ----
            if (self.command == "GET"
                    and "upgrade" in self.headers.get("Connection", "").lower()
                    and self.headers.get("Upgrade", "").lower() == "websocket"):
                if not self.ws_ac:
                    self._reddet(400, "WebSocket desteği kapalı.")
                    return
                self._ws_tunel(ip)
                return

            if self.paylasim is not None:
                self.paylasim.gonder()   # yanıttan ÖNCE: aynı kişinin sıradaki isteği başka sürece düşebilir
            durum_kodu = self._ilet(ham_govde, ip)
            if self._giris and durum_kodu is None:       # sunucuya ulaşılamadı: deneme sayılmaz
                self.giris_koruma.sonuc(*self._giris[:4], None)
            if a_deger and self._temiz and durum_kodu and durum_kodu < 400:
                self.anomali.ogren(a_deger)

            # Orijinden 404 geldi: tarama (dizin kazıma) davranışını yakala — bu istek
            # zaten iletildiği için engellenemez, ama aynı IP'nin SONRAKİ istekleri engellenir.
            if durum_kodu == 404 and self.tarama_oran is not None and self.tarama_oran.kontrol_et(ip, simdi):
                olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                              "ip": ip, "sebep": "404 tarama davranışı", "yol": self.path, "kaynak": "proxy"})
                self.yasak.yasakla(ip, "Kısa sürede çok sayıda 404 (dizin/dosya tarama davranışı)")

        except Exception as e:
            # FAIL-CLOSED: inceleme sırasında BEKLENMEYEN bir hata olursa istek asla
            # incelenmeden orijine iletilmez; güvenli tarafta kalınır (503 döner).
            try:
                self.log(f"[HATA/fail-closed] {ip if 'ip' in dir() else '?'} — {e}")
            except Exception:
                pass
            self._reddet(503, "Geçici olarak hizmet verilemiyor (güvenlik denetimi hatası).")

    def log(self, mesaj):
        print(mesaj)

    def _gercek_bot_mu(self, ip):
        return (self.bot_dogrulayici is not None and
                self.bot_dogrulayici.kontrol_et(ip, self.headers.get("User-Agent", ""))[0] == "guvenilir")

    def _giris_engelle(self, ip, yol, govde, content_type, simdi):
        """Giriş denemesiyse sayar. True: yanıt verildi (engellendi)."""
        p = yol_normalize(yol).split(";", 1)[0].rstrip("/") or "/"
        kesin = any(rx.match(p) for rx in self.giris_yollari)
        if not kesin and ("xmlrpc" in p or not (GIRIS_OTO_RX.search(p) or HASSAS_UC_RX.search(p + "/"))):
            return False
        hesaplar, sifre_var = giris_alanlari(govde, content_type, _sorgu_ciftleri(f"POST {self.path}"), self.giris_hesap_alanlari)
        if not kesin and not sifre_var:
            return False
        # Yerel/beyaz listedeki IP'ler (ör. yanlış yapılandırılmış ön vekil) toplu kilitlenmesin
        karar, anahtarlar = self.giris_koruma.dene(ip, hesaplar, simdi, ip_say=not self.yasak.guvenli_mi(ip))
        self._giris = (ip, hesaplar, anahtarlar, simdi, p)
        if karar is None:
            return False
        if karar == "yasak":
            return self._reddet_ve_yasakla(ip, f"Giriş sayfasında ısrarlı şifre denemesi: {p} (brute-force)")
        if karar == "ip":
            sebep, sure = f"Giriş sınırı: bu IP'den {self.giris_koruma.ip_esik}+ başarısız deneme ({p})", self.giris_koruma.ip_pencere
        else:
            sebep, sure = f"Giriş sınırı: '{hesap_gizle(hesaplar[0])}' hesabına {self.giris_koruma.hesap_esik}+ başarısız deneme ({p})", self.giris_koruma.hesap_pencere
        self._temiz = False
        olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                      "ip": ip, "sebep": sebep, "yol": p, "kaynak": "proxy-giris"})
        if not self.yasak.gercek_uygula:
            return False
        if self.istatistik is not None:
            self.istatistik.engel(ip, sebep)
        self._giris = None
        self._reddet(429, "Çok fazla giriş denemesi. Lütfen daha sonra tekrar deneyin.", [("Retry-After", str(sure))])
        return True

    def _imza_sebebi(self, ip, govde, content_type):
        """İmza taraması + yanlış-pozitif ayarı: yalnızca muaf tutulan kural atlanır (kaydedilir) ve istek
        KALAN kurallarla yeniden taranır; muaf bir bulgu, aynı istekteki başka saldırıyı gizleyemez."""
        istek_satiri = f"{self.command} {self.path} HTTP/1.1"
        sebep = self._paket_tara(istek_satiri, govde, content_type)
        if sebep and self.muafiyetler and (haric := muaf_kategoriler(self.path, self.muafiyetler)):
            kalan = None if haric == "*" else self._paket_tara(istek_satiri, govde, content_type, haric)
            if kalan != sebep:
                olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                              "ip": ip, "sebep": f"MUAF (yanlış-pozitif istisnası): {sebep}",
                                              "yol": self.path, "kaynak": "proxy-muaf"})
            sebep = kalan
        return sebep

    def _paket_tara(self, istek_satiri, govde, content_type, haric=frozenset()):
        if self.paranoya <= 0:
            return tam_paket_denetimi(istek_satiri, self.headers, govde, content_type,
                                      self.maks_arg_sayisi, self.maks_arg_uzunluk, haric)
        # Anomali-skor modu: sinyalleri biriktir, eşik aşılırsa blokla (CRS tarzı)
        skor, nedenler = paket_skorla(istek_satiri, self.headers, govde, content_type,
                                      self.paranoya, self.maks_arg_sayisi, self.maks_arg_uzunluk, haric)
        if skor < self.skor_esik:
            return None
        ozet = "; ".join(f"{r}(+{w})" for r, w in nedenler[:6])
        return f"Anomali skoru {skor}≥{self.skor_esik} (PL{self.paranoya}): {ozet}"

    def _reddet_yasaksiz(self, ip, sebep):
        """İsteğe bağlı denetimler: isteği durdurur, IP'yi yasaklamaz. Kuru çalıştırmada yalnızca kaydeder."""
        self._temiz = False
        if self.istatistik is not None:
            self.istatistik.engel(ip, sebep)
        olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                      "ip": ip, "sebep": sebep, "yol": self.path, "kaynak": "proxy-istege-bagli"})
        if not self.yasak.gercek_uygula:
            return False
        self._reddet(403, "Bu işlem bu sitede kapalı.")
        return True

    def _reddet_ve_yasakla(self, ip, sebep):
        """True: istek reddedildi. False: kuru çalıştırma, yalnızca loglandı, istek devam eder."""
        self._temiz = False
        if not self.yasak.gercek_uygula and self._loglandi:
            return False
        self._loglandi = True
        if self.istatistik is not None:
            self.istatistik.engel(ip, sebep)
        olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                      "ip": ip, "sebep": sebep, "yol": self.path, "kaynak": "proxy"})
        self.yasak.yasakla(ip, sebep)
        if not self.yasak.gercek_uygula:
            return False
        self._reddet(403, "İstek güvenlik kuralları tarafından engellendi.")
        return True

    # ========================================================================
    #  WebSocket tüneli
    #  - Handshake WAF'tan geçtikten sonra origin'e ham TCP bağlanılır.
    #  - 101 Switching Protocols ise çift yönlü tünel açılır.
    #  - client->origin yönünde WS çerçeveleri ayrıştırılır; text mesajları
    #    mevcut imza motorundan (istek_supheli_mi) geçirilir. Saldırı → tünel
    #    kapatılır + IP yasaklanır. Çerçeve/mesaj boyutu sınırlıdır (DoS'a karşı).
    #  - İletim BAYT-BİREBİR (ham) yapılır; denetim paralel tampondan işler, bu
    #    yüzden tünel bozulmaz (sağlamlık), saldırıda bağlantı yırtılır (güç).
    # ========================================================================
    @staticmethod
    def _ws_bir_cerceve(buf, maks_cerceve):
        """buf (bytearray) başındaki TAM bir WS çerçevesini ayrıştırır.
           Döner: "COK_BUYUK" (bildirilen uzunluk sınırı aşıyor — gövde BEKLENMEDEN
           reddedilir, bellek-tüketme DoS'a karşı), None (çerçeve eksik) ya da
           (fin, opcode, payload, tuketilen)."""
        if len(buf) < 2:
            return None
        b0, b1 = buf[0], buf[1]
        fin = bool(b0 & 0x80); opcode = b0 & 0x0f
        masked = bool(b1 & 0x80); ln = b1 & 0x7f
        p = 2
        if ln == 126:
            if len(buf) < 4: return None
            ln = struct.unpack(">H", bytes(buf[2:4]))[0]; p = 4
        elif ln == 127:
            if len(buf) < 10: return None
            ln = struct.unpack(">Q", bytes(buf[2:10]))[0]; p = 10
        if ln > maks_cerceve:               # gövdeyi beklemeden reddet
            return "COK_BUYUK"
        if masked:
            if len(buf) < p + 4: return None
            mask = bytes(buf[p:p+4]); p += 4
        if len(buf) < p + ln:
            return None
        payload = bytes(buf[p:p+ln])
        if masked:
            m = (mask * (ln // 4 + 1))[:ln]
            payload = (int.from_bytes(payload, "big") ^ int.from_bytes(m, "big")).to_bytes(ln, "big")
        return fin, opcode, payload, p + ln

    def _ws_cerceveleri_denetle(self, durum, ip):
        """durum: {'buf':bytearray,'msg':bytearray,'metin':bool}. Tampondaki tam
           çerçeveleri tüketir, text mesajlarını birleştirip tarar.
           Döner: True (temiz/eksik) / False (saldırı → yasaklandı)."""
        buf = durum["buf"]
        while True:
            sonuc = self._ws_bir_cerceve(buf, self.ws_maks_cerceve)
            if sonuc is None:
                return True  # tam çerçeve yok, sonraki recv'i bekle
            if sonuc == "COK_BUYUK":
                self._ws_yasakla(ip, f"WS aşırı büyük çerçeve (> {self.ws_maks_cerceve} bayt)")
                return False
            fin, opcode, payload, tuketilen = sonuc
            del buf[:tuketilen]
            if opcode in (0x8, 0x9, 0xa):   # close/ping/pong — denetim yok
                continue
            if opcode == 0x1:               # text (yeni mesaj)
                durum["metin"] = True; durum["msg"] = bytearray(payload)
            elif opcode == 0x2:             # binary (yeni mesaj) — taranmaz
                durum["metin"] = False; durum["msg"] = bytearray()
            elif opcode == 0x0:             # continuation
                if durum["metin"]:
                    durum["msg"].extend(payload)
            if len(durum["msg"]) > self.ws_maks_mesaj:
                self._ws_yasakla(ip, f"WS aşırı büyük mesaj (> {self.ws_maks_mesaj} bayt)")
                return False
            if fin and durum["metin"] and durum["msg"]:
                try:
                    metin = bytes(durum["msg"]).decode("utf-8", "ignore")
                except Exception:
                    metin = ""
                durum["msg"] = bytearray()
                if metin:
                    m = istek_supheli_mi(metin)
                    if m:
                        self._ws_yasakla(ip, f"WebSocket mesajında saldırı imzası: {m}")
                        if self.yasak.gercek_uygula:   # kuru çalıştırmada bağlantı kesilmez
                            return False
        # erişilmez

    def _ws_yasakla(self, ip, sebep):
        self._temiz = False
        if self.istatistik is not None:
            self.istatistik.engel(ip, sebep)
        olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                      "ip": ip, "sebep": sebep, "yol": self.path, "kaynak": "proxy-ws"})
        self.log(f"[WS/{'ENGEL' if self.yasak.gercek_uygula else 'KURU-ÇALIŞTIRMA'}] {ip} — {sebep}")
        self.yasak.yasakla(ip, sebep)

    def _iletilecek_basliklar(self, ip, ws=False):
        """Arka sunucuya gidecek başlıklar. İstemcinin uydurduğu IP başlıkları temizlenir,
        gerçek istemci IP'si X-Real-IP / X-Forwarded-For ile bildirilir."""
        peer = self.client_address[0]
        guvenilir = self.guvenilir_aglar.guvenilir_mi(peer)
        atla = {"content-length", "transfer-encoding", "expect", "te", "trailer", "keep-alive",
                "proxy-connection", "x-real-ip", "x-forwarded-for"}
        atla |= {"sec-websocket-extensions"} if ws and self.ws_denetim else set()   # sıkıştırma denetimi körleştirir
        atla |= set() if ws else {"connection", "upgrade"}
        atla |= set() if guvenilir else {"cf-connecting-ip", "true-client-ip", "forwarded"}
        out = []
        for k, v in self.headers.items():
            kl = k.lower()
            if kl in atla:
                continue
            if kl == "accept-encoding" and self.sizinti_tarama_ac and not ws:
                v = "gzip" if "gzip" in v.lower() else "identity"   # yanıt denetlenebilir kalsın
            out.append((k, v))
        onceki = ", ".join(self.headers.get_all("X-Forwarded-For") or []) if guvenilir else ""
        out.append(("X-Real-IP", ip))
        out.append(("X-Forwarded-For", f"{onceki}, {peer}" if onceki else ip))
        return out

    def _ws_tunel(self, ip):
        import select
        try:
            origin = socket.create_connection((self.ic_host, self.ic_port), timeout=15)
            if self.ic_ssl_ctx is not None:   # origin'e TLS (wss arka uç)
                origin = self.ic_ssl_ctx.wrap_socket(origin, server_hostname=self.ic_host)
        except Exception:
            self._reddet(502, "Yukarı akış WebSocket sunucusuna bağlanılamadı.")
            return
        try:
            # Handshake'i origin'e ilet (Upgrade/Connection başlıkları korunur)
            satirlar = [f"{self.command} {self.path} HTTP/1.1"]
            for k, v in self._iletilecek_basliklar(ip, ws=True):
                satirlar.append(f"{k}: {v}")
            origin.sendall(("\r\n".join(satirlar) + "\r\n\r\n").encode("latin1", "ignore"))
            # Origin yanıt başlıklarını oku
            origin.settimeout(15)
            yanit = bytearray()
            while b"\r\n\r\n" not in yanit:
                ch = origin.recv(4096)
                if not ch: break
                yanit.extend(ch)
                if len(yanit) > 65536: break
            ilk_satir = bytes(yanit).split(b"\r\n", 1)[0]
            if b" 101 " not in ilk_satir:
                # WebSocket değil / reddedildi → origin yanıtını aynen ilet
                self.close_connection = True
                self.connection.sendall(bytes(yanit))
                origin.shutdown(socket.SHUT_WR)
                while (veri := origin.recv(65536)):
                    self.connection.sendall(veri)
                return
            self.connection.sendall(bytes(yanit))   # 101'i istemciye ilet
            self.log(f"[WS] tünel açıldı {ip} → {self.path}")
            # rfile'da tamponlanmış olası istemci baytlarını kurtar (genelde boş)
            durum = {"buf": bytearray(), "msg": bytearray(), "metin": False}
            try:
                self.connection.settimeout(0)     # veri yoksa BEKLEME (sunucu ilk konuşabilir)
                tampon = self.rfile.peek()
                self.connection.settimeout(self.timeout)
                if tampon:
                    veri = self.rfile.read(len(tampon))
                    if veri:
                        if self.ws_denetim:
                            durum["buf"].extend(veri)
                            if not self._ws_cerceveleri_denetle(durum, ip):
                                return
                        origin.sendall(veri)
            except Exception:
                pass
            # Çift yönlü pompalama
            origin.settimeout(None)
            self.connection.settimeout(None)
            soketler = [self.connection, origin]
            while True:
                # TLS soketinin iç tamponunda bekleyen veriyi select göremez
                r = [s for s in soketler if getattr(s, "pending", int)()]
                x = []
                if not r:
                    r, _, x = select.select(soketler, [], soketler, self.ws_bosta_zaman_asimi)
                if x or not r:
                    break   # hata ya da boşta zaman aşımı
                kapandi = False
                for s in r:
                    try:
                        veri = s.recv(65536)
                    except Exception:
                        kapandi = True; break
                    if not veri:
                        kapandi = True; break
                    if s is self.connection:         # client → origin (denetlenen yön)
                        if self.ws_denetim:
                            durum["buf"].extend(veri)
                            if not self._ws_cerceveleri_denetle(durum, ip):
                                return
                        origin.sendall(veri)
                    else:                            # origin → client (ham geçiş)
                        self.connection.sendall(veri)
                if kapandi:
                    break
        except Exception as e:
            try: self.log(f"[WS/hata] {ip} — {e}")
            except Exception: pass
        finally:
            try: origin.close()
            except Exception: pass
            self.close_connection = True

    def _parca_yaz(self, veri, parcali):
        if veri:
            self.wfile.write(b"%x\r\n%s\r\n" % (len(veri), veri) if parcali else veri)

    def _ilet(self, govde, ip):
        conn = None
        try:
            if self.ic_ssl_ctx is not None:   # origin'e HTTPS (yukarı-akış TLS)
                conn = http.client.HTTPSConnection(self.ic_host, self.ic_port, timeout=self.ic_zaman_asimi,
                                                   context=self.ic_ssl_ctx)
            else:
                conn = http.client.HTTPConnection(self.ic_host, self.ic_port, timeout=self.ic_zaman_asimi)
            conn.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
            for k, v in self._iletilecek_basliklar(ip):
                conn.putheader(k, v.encode("latin1", "ignore"))
            if govde or self.command in ("POST", "PUT", "PATCH"):
                conn.putheader("Content-Length", str(len(govde or b"")))
            conn.putheader("Connection", "close")
            conn.endheaders(govde or None)
            r = conn.getresponse()
            yanit_ct = (r.getheader("Content-Type") or "").lower()
            govdesiz = self.command == "HEAD" or r.status in (204, 304)

            # Yalnızca metin yanıtlar (2 MB'a kadar) denetim için bekletilir. Resim, indirme ve
            # canlı akış (SSE) parça parça, bekletilmeden iletilir: ek gecikme ve bellek yok.
            denetlenir = (not govdesiz and "event-stream" not in yanit_ct
                          and ("text/" in yanit_ct or "json" in yanit_ct))
            yanit_govde = r.read(self.YANIT_TAMPON) if denetlenir else b""
            tamam = govdesiz or (denetlenir and (r.isclosed() or len(yanit_govde) < self.YANIT_TAMPON))
            kodlama = (r.getheader("Content-Encoding") or "").strip().lower()

            if self.sizinti_tarama_ac and yanit_govde:
                bulgu = yanit_sizinti_tarama(yanit_metni_coz(yanit_govde, kodlama))
                if bulgu:
                    sizinti, engellenir = bulgu
                    engelle = (engellenir or self.sizinti_hepsini_engelle) and self.yasak.gercek_uygula
                    olay_yaz(self.olay_dosyasi, {
                        "zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                        "ip": ip, "sebep": f"GİDEN YANITTA SIZINTI: {sizinti}",
                        "yol": self.path, "kaynak": "proxy-yanit"})
                    self.log(f"[SIZINTI {'ENGELLENDİ' if engelle else 'tespit edildi, yalnızca kayıt'}] {self.path} — {sizinti}")
                    if engelle:
                        self._reddet(502, "Sunucu yanıtında bir sorun tespit edildi, yanıt engellendi.")
                        return 502

            # HTML yanıta görünmez honeypot tuzak linki (yalnızca tam ve sıkıştırılmamış sayfalar)
            degisti = False
            if (self.honeypot_enjekte and self.honeypot_yolu and tamam and yanit_govde and r.status == 200
                    and "text/html" in yanit_ct and "utf-16" not in yanit_ct and kodlama in ("", "identity")):
                yanit_govde, degisti = honeypot_link_enjekte(yanit_govde, self.honeypot_yolu)

            atla = {"connection", "keep-alive", "transfer-encoding", "content-length"}
            if degisti:
                atla |= {"etag", "content-md5", "digest", "accept-ranges"}
            basliklar = [(k, v) for k, v in r.getheaders() if k.lower() not in atla]
            uzunluk = r.getheader("Content-Length")
            parcali = False
            if tamam and not govdesiz:
                basliklar.append(("Content-Length", str(len(yanit_govde))))
            elif uzunluk is not None and r.status != 204:
                basliklar.append(("Content-Length", uzunluk))
            elif not govdesiz:
                parcali = self.request_version == "HTTP/1.1"
                basliklar.append(("Transfer-Encoding", "chunked") if parcali else ("Connection", "close"))
            if self.csp_guclu and (csp := csp_guclu_metni(self.csp_guclu, basliklar, r.status, self.path, self.csp_rapor_uri)):
                basliklar.append((self.csp_adi, csp))
            if self.guvenlik_basligi_ekle:
                basliklar = eksik_guvenlik_basliklarini_ekle(basliklar, self.csp_degeri, self.csp_adi)
            if self.canary_takibi is not None and CANARY_CEREZ_ADI not in self.headers.get("Cookie", ""):
                basliklar.append(("Set-Cookie", f"{CANARY_CEREZ_ADI}=1; path=/; max-age=31536000; SameSite=Lax"))

            # Giriş sonucu: başarılıysa deneme sayaçtan düşülür. Başarısız denemeler çok FARKLI
            # IP'den geliyorsa dağıtık saldırı uyarısı verilir (tek IP eşiği tetiklenmez).
            if self._giris:
                uc = self._giris[4]
                basarili = giris_basarili_mi(r.status, r.getheader("Location"), yanit_ct,
                                             yanit_metni_coz(yanit_govde, kodlama, 4096), uc)
                self.giris_koruma.sonuc(*self._giris[:4], basarili)
                if basarili is False and self.dagitik_takip is not None:
                    n = self.dagitik_takip.benzersiz_sayi(uc, ip, time.time())
                    if n >= self.dagitik_esik:
                        olay_yaz(self.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                            "ip": ip, "sebep": f"DAĞITIK brute-force: {uc} ucuna {n} farklı IP'den başarısız giriş",
                            "yol": uc, "kaynak": "proxy-dagitik"})
                        self.log(f"[DAĞITIK BRUTE-FORCE] {uc} — {n} farklı IP (credential-stuffing şüphesi)")

            self.send_response_only(r.status, r.reason)
            if not any(k.lower() == "date" for k, _ in basliklar):
                self.send_header("Date", self.date_time_string())
            for k, v in basliklar:
                self.send_header(k, v)
            self.end_headers()
            if not govdesiz:
                self._parca_yaz(yanit_govde, parcali)
                if not tamam:
                    kalan = int(uzunluk) - len(yanit_govde) if uzunluk is not None else None
                    while (veri := r.read1(65536)):
                        self._parca_yaz(veri, parcali)
                        if kalan is not None:
                            kalan -= len(veri)
                    if kalan:                       # origin yarıda kesti: istemci bunu bilmeli
                        self.close_connection = True
                    elif parcali:
                        self.wfile.write(b"0\r\n\r\n")
            return r.status
        except Exception as e:
            self.log(f"[HATA] İç sunucu/iletim: {type(e).__name__}: {e}")
            self.close_connection = self.close_connection or self._yanit_basladi
            if isinstance(e, socket.timeout):
                self._reddet(504, "İç sunucu zamanında yanıt vermedi.")
            else:
                self._reddet(502, "İç sunucuya ulaşılamadı.")
            return None
        finally:
            if conn is not None:
                conn.close()

    # Kötü/olağandışı metodlar da _isle'ye yönlenir ki metod beyaz-listesi onları
    # sessizce 501 yerine açıkça engelleyip loglasın/yasaklasın (TRACE→XST, CONNECT→proxy).
    def do_TRACE(self): self._isle()
    def do_TRACK(self): self._isle()
    def do_CONNECT(self): self._isle()
    def do_DEBUG(self): self._isle()
    def do_GET(self): self._isle()
    def do_POST(self): self._isle()
    def do_PUT(self): self._isle()
    def do_DELETE(self): self._isle()
    def do_PATCH(self): self._isle()
    def do_HEAD(self): self._isle()
    def do_OPTIONS(self): self._isle()

# ============================================================================
#  TLS PARMAK İZİ (JA3 / JA4)
#  ClientHello'yu el sıkışmadan ÖNCE ham baytlardan ayrıştırır. Python'ın ssl
#  modülü ClientHello'yu bize vermediğinden, soketi sarmadan önce MSG_PEEK ile
#  baytları okuyup kendimiz parse ederiz (peek tüketmez; gerçek el sıkışma aynı
#  baytları tekrar okur). YALNIZCA doğrudan-TLS modunda çalışır; nginx/stunnel
#  arkasındaysak TLS yukarıda sonlanır ve ClientHello buraya hiç ulaşmaz.
#  DÜRÜST NOT: JA3/JA4 kararlı ve güçlü bir bot sinyalidir ama MUTLAK DEĞİLDİR —
#  gelişmiş saldırganlar tarayıcı TLS yığınını taklit edebilir (utls vb.). Bu
#  yüzden varsayılan olarak SERT engel değil, PUANA katkı veren bir sinyaldir.
# ============================================================================
_JA_GREASE = {0x0a0a,0x1a1a,0x2a2a,0x3a3a,0x4a4a,0x5a5a,0x6a6a,0x7a7a,
              0x8a8a,0x9a9a,0xaaaa,0xbaba,0xcaca,0xdada,0xeaea,0xfafa}

def tls_clienthello_ayristir(data):
    """TLS ClientHello ham baytlarından alanları çıkarır. None = ayrıştırılamadı."""
    try:
        if len(data) < 6 or data[0] != 0x16 or data[5] != 0x01:
            return None  # 0x16=handshake kaydı, 0x01=ClientHello
        p = 9                                      # record(5)+hs tip(1)+hs uzunluk(3)
        client_ver = struct.unpack(">H", data[p:p+2])[0]; p += 2
        p += 32                                    # random
        sid_len = data[p]; p += 1 + sid_len        # session_id
        cs_len = struct.unpack(">H", data[p:p+2])[0]; p += 2
        ciphers = [struct.unpack(">H", data[p+i:p+i+2])[0] for i in range(0, cs_len, 2)]; p += cs_len
        comp_len = data[p]; p += 1 + comp_len      # compression yöntemleri
        if p + 2 > len(data):
            return dict(ver=client_ver, ciphers=ciphers, exts=[], curves=[], pf=[],
                        sni=False, alpn=[], sigalgs=[], sup_ver=[])
        ext_total = struct.unpack(">H", data[p:p+2])[0]; p += 2
        son = min(len(data), p + ext_total)
        exts=[]; curves=[]; pf=[]; sni=False; alpn=[]; sigalgs=[]; sup_ver=[]
        while p + 4 <= son:
            etype = struct.unpack(">H", data[p:p+2])[0]
            elen = struct.unpack(">H", data[p+2:p+4])[0]; p += 4
            ebody = data[p:p+elen]; p += elen
            exts.append(etype)
            if etype == 0x000a and len(ebody) >= 2:            # supported_groups (curves)
                gl = struct.unpack(">H", ebody[0:2])[0]
                curves = [struct.unpack(">H", ebody[2+i:4+i])[0] for i in range(0, gl, 2)]
            elif etype == 0x000b and len(ebody) >= 1:          # ec_point_formats
                pl = ebody[0]; pf = list(ebody[1:1+pl])
            elif etype == 0x0000:                              # SNI
                sni = True
            elif etype == 0x0010 and len(ebody) >= 2:          # ALPN
                al = struct.unpack(">H", ebody[0:2])[0]; q = 2
                while q < 2 + al and q < len(ebody):
                    ln = ebody[q]; q += 1
                    alpn.append(ebody[q:q+ln].decode("latin1")); q += ln
            elif etype == 0x000d and len(ebody) >= 2:          # signature_algorithms
                sl = struct.unpack(">H", ebody[0:2])[0]
                sigalgs = [struct.unpack(">H", ebody[2+i:4+i])[0] for i in range(0, sl, 2)]
            elif etype == 0x002b and len(ebody) >= 1:          # supported_versions
                vl = ebody[0]
                sup_ver = [struct.unpack(">H", ebody[1+i:3+i])[0] for i in range(0, vl, 2)]
        return dict(ver=client_ver, ciphers=ciphers, exts=exts, curves=curves, pf=pf,
                    sni=sni, alpn=alpn, sigalgs=sigalgs, sup_ver=sup_ver)
    except Exception:
        return None

def _ja_ng(xs):
    return [x for x in xs if x not in _JA_GREASE]

def ja3_hesapla(h):
    s = "%d,%s,%s,%s,%s" % (
        h["ver"],
        "-".join(str(x) for x in _ja_ng(h["ciphers"])),
        "-".join(str(x) for x in _ja_ng(h["exts"])),
        "-".join(str(x) for x in _ja_ng(h["curves"])),
        "-".join(str(x) for x in h["pf"]))
    return hashlib.md5(s.encode()).hexdigest()

def ja4_hesapla(h, proto="t"):
    sv = _ja_ng(h["sup_ver"]) or [h["ver"]]
    ver_map = {0x0304:"13",0x0303:"12",0x0302:"11",0x0301:"10"}
    verc = ver_map.get(max(sv), "00")
    sni = "d" if h["sni"] else "i"
    nc = min(len(_ja_ng(h["ciphers"])), 99)
    ne = min(len(_ja_ng(h["exts"])), 99)
    if h["alpn"]:
        a0 = h["alpn"][0]
        alpn = (a0[0] + a0[-1]) if len(a0) >= 2 else ((a0 + a0) if a0 else "00")
    else:
        alpn = "00"
    ja4_a = "%s%s%s%02d%02d%s" % (proto, verc, sni, nc, ne, alpn)
    cips = sorted(_ja_ng(h["ciphers"]))
    ja4_b = hashlib.sha256(",".join("%04x" % c for c in cips).encode()).hexdigest()[:12]
    exts = sorted(e for e in _ja_ng(h["exts"]) if e not in (0x0000, 0x0010))
    sa = ",".join("%04x" % s for s in h["sigalgs"])
    c_src = ",".join("%04x" % e for e in exts) + (("_" + sa) if sa else "")
    ja4_c = hashlib.sha256(c_src.encode()).hexdigest()[:12]
    return "%s_%s_%s" % (ja4_a, ja4_b, ja4_c)

# Tarayıcı UA iddiası için düzenli ifade (JA tutarlılık kontrolünde kullanılır)
# Firefox ve eski Safari GREASE göndermez; yalnızca Chromium ailesi kontrol edilir.
_TARAYICI_UA_RX = re.compile(r"\b(?:Chrome|Edg|OPR)/", re.I)


class _ProxySunucu(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 1024
    tls_ctx = None       # TLS aktifse burada; set ise bağlantı-başına sarılır (JA için)
    ja_logla = False
    tls_zaman_asimi = 10
    maks_baglanti = 1000
    guvenilir_aglar = None
    baglanti_sayaci = None
    cok = None           # çok süreçte CokSurec

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)     # HTTPServer'ın yavaş ters-DNS sorgusunu atla
        self.server_name, self.server_port = self.server_address[:2]
        self._bos_yer = threading.BoundedSemaphore(self.maks_baglanti)

    def process_request(self, request, client_address):
        """Kabul döngüsü burada ASLA beklemez. Toplam bağlantı ve (CDN dışı) IP başına
        bağlantı sınırı, iş parçacığı açılmadan uygulanır."""
        ip = client_address[0]
        dolu = (self.baglanti_sayaci is not None and self.baglanti_sayaci.esik_asildi_mi(ip)
                and not self.guvenilir_aglar.guvenilir_mi(ip) and not ip.startswith("127."))
        if dolu or (self.cok is not None and self.cok.dolu_mu()) or not self._bos_yer.acquire(blocking=False):
            self.shutdown_request(request)
            return
        if self.cok is not None:
            self.cok.acik_say(1)
        try:
            super().process_request(request, client_address)
        except Exception:
            self._birak()
            raise

    def _birak(self):
        self._bos_yer.release()
        if self.cok is not None:
            self.cok.acik_say(-1)

    def process_request_thread(self, request, client_address):
        # TLS el sıkışması kendi iş parçacığında: sessiz kalan bir istemci yalnızca kendini bekletir.
        try:
            if self.tls_ctx is not None:
                request = self._tls_sar(request, client_address)
                if request is None:
                    return
            super().process_request_thread(request, client_address)
        finally:
            self._birak()

    def handle_error(self, request, client_address):
        e = sys.exc_info()[1]
        if not isinstance(e, OSError):               # kopan bağlantılar olağandır
            print(f"[HATA] bağlantı {client_address[0]}: {type(e).__name__}: {e}")

    def _tls_sar(self, sock, addr):
        ja = None
        try:
            sock.settimeout(self.tls_zaman_asimi)
            h = tls_clienthello_ayristir(sock.recv(16384, socket.MSG_PEEK))
            if h:
                grease = any(c in _JA_GREASE for c in h["ciphers"]) or any(e in _JA_GREASE for e in h["exts"])
                ja = {"ja3": ja3_hesapla(h), "ja4": ja4_hesapla(h), "grease": grease, "alpn": list(h["alpn"])}
                if self.ja_logla:
                    print("[JA] %s ja4=%s ja3=%s grease=%s alpn=%s" %
                          (addr[0], ja["ja4"], ja["ja3"], grease, ja["alpn"]))
            ssock = self.tls_ctx.wrap_socket(sock, server_side=True)   # başarısızsa düz HTTP'ye düşülmez
            ssock._ja = ja
            return ssock
        except Exception:
            self.shutdown_request(sock)
            return None

def bakim_baslat(yasak, nesneler, aralik_sn=15):
    """Süresi dolan yasakları kaldırır ve eski IP kayıtlarını bellekten temizler."""
    def dongu():
        while True:
            time.sleep(aralik_sn)
            try:
                yasak.suresi_dolanlari_kaldir()
                for n in nesneler:
                    n.temizle(time.time())
            except Exception as e:
                print(f"[HATA] bakım: {e}")
    threading.Thread(target=dongu, daemon=True).start()

# ============================================================================
# ÇOK SÜREÇ: Python tek süreçte aynı anda tek çekirdek kullanabilir. --surec ile istekleri birden çok
# iş süreci karşılar; hepsi aynı portu dinler.
#
#   bekçi ──┬── merkez      : yasak listesi, iptables, giriş (şifre denemesi) sayaçları. TEK KARAR YERİ
#           ├── iş süreci 1 : istekleri tarar ve iletir
#           └── iş süreci N
#
# * Yasak ve giriş denemesi merkeze SORULUR: N süreç, saldırgana N kat deneme hakkı vermez.
# * Hız sınırı gibi sayaçların her süreçte kopyası vardır; her istek diğer süreçlere bildirilir (~1 ms).
# * Eşzamanlı bağlantı sayısı ve istatistikler ortak bellektedir.
# * Çöken süreç yeniden başlatılır. Bekçi ölürse (kill -9 dahil) diğerleri de kapanır.
# ============================================================================
SUREC_BELLEK_MB = 150

def _oku(yol):
    try:
        with open(yol) as f:
            return f.read().strip()
    except OSError:
        return ""

def surec_sayisi(istenen=0):
    """istenen > 0 ise o; 0 ise kullanılabilir çekirdeğe (kapsayıcı/Docker sınırı dahil) ve belleğe göre seçer."""
    if not hasattr(os, "fork") or not hasattr(socket, "AF_UNIX"):
        if istenen > 1:
            print("UYARI: Bu işletim sistemi --surec seçeneğini desteklemiyor, tek süreçle çalışılıyor.")
        return 1
    if istenen > 0:
        return min(istenen, 64)
    if not sys.platform.startswith("linux"):
        return 1
    n = len(os.sched_getaffinity(0))
    kota, _, donem = _oku("/sys/fs/cgroup/cpu.max").partition(" ")
    if not kota:
        kota, donem = _oku("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"), _oku("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
    if kota.isdigit() and donem.isdigit() and int(donem):
        n = min(n, max(1, math.ceil(int(kota) / int(donem))))
    bos = re.search(r"^MemAvailable:\s+(\d+)", _oku("/proc/meminfo"), re.M)
    mb = int(bos.group(1)) // 1024 if bos else 1 << 20
    sinir = _oku("/sys/fs/cgroup/memory.max") or _oku("/sys/fs/cgroup/memory/memory.limit_in_bytes")
    if sinir.isdigit():
        mb = min(mb, int(sinir) >> 20)
    return max(1, min(n, 8, mb // 2 // SUREC_BELLEK_MB))      # belleğin en çok yarısı

class _OrtakBaglanti(AnlikBaglantiSayaci):
    """Tüm süreçlerdeki eşzamanlı bağlantı sayısı. Her süreç ortak bellekte yalnızca KENDİ satırına yazar, okurken
    satırlar toplanır. IP iki ayrı göze yazılır ve küçüğü alınır: başka bir IP ile karışma olasılığı ~milyonda bir."""
    GOZ = 1 << 17

    def __init__(self, esik, bellek, no, n):
        super().__init__(esik)
        self.bellek, self.taban = bellek, no * 2 * self.GOZ
        self.satirlar = [i * 2 * self.GOZ for i in range(n)]

    def _gozler(self, ip):
        h = hash(ip)                     # her çalıştırmada değişen gizli tohumla; süreçlerde aynıdır
        return h & (self.GOZ - 1), self.GOZ + ((h >> 20) & (self.GOZ - 1))

    def _toplam(self, ip):
        return min(sum(self.bellek[s + g] for s in self.satirlar) for g in self._gozler(ip))

    def baglanti_ac(self, ip):
        with self._kilit:
            for g in self._gozler(ip):
                self.bellek[self.taban + g] += 1
        return self._toplam(ip)

    def baglanti_kapat(self, ip):
        with self._kilit:
            for g in self._gozler(ip):
                if self.bellek[self.taban + g]:
                    self.bellek[self.taban + g] -= 1

    def esik_asildi_mi(self, ip):
        return self._toplam(ip) >= self.esik

class _OrtakIstatistik(Istatistik):
    ADLAR = Istatistik._KATEGORILER + ("diğer",)
    SUTUN = 2 + len(ADLAR)

    def __init__(self, asil, bellek, no, n):
        super().__init__()
        self.baslangic, self.bellek, self.n, self.taban = asil.baslangic, bellek, n, no * self.SUTUN
        self._sira = {ad: i + 2 for i, ad in enumerate(self.ADLAR)}

    def istek(self):
        with self.k:
            self.bellek[self.taban] += 1

    def engel(self, ip, sebep):
        kat = self._sira[self._kat(sebep)]
        with self.k:
            self.bellek[self.taban + 1] += 1
            self.bellek[self.taban + kat] += 1
        self.ip_ekle(ip)

    def ozet(self):
        t = [sum(self.bellek[i * self.SUTUN + s] for i in range(self.n)) for s in range(self.SUTUN)]
        with self.k:
            self.toplam, self.engellenen = t[0], t[1]
            self.kategori = {ad: v for ad, v in zip(self.ADLAR, t[2:]) if v}
        return super().ozet()

class _IsciYasak(YasakYoneticisi):
    """İş sürecindeki yasak listesi KOPYASI: karar, kayıt ve güvenlik duvarı merkezdedir."""
    def __init__(self, asil, cok):
        self.__dict__.update(asil.__dict__)
        self._kilit, self._cok = threading.Lock(), cok

    def isle(self, *ciftler):
        with self._kilit:
            self.yasakli.update(ciftler)

    def engelli_mi(self, ip):
        self._cok.emirleri_bekle()       # başka süreçte az önce verilen yasak da görülsün
        return super().engelli_mi(ip)

    def yasakla(self, ip, sebep):
        if self.guvenli_mi(ip) or self.engelli_mi(ip):
            return False
        try:
            yeni, kayit = self._cok.sor("yasakla", ip, sebep[:4000])
        except OSError as e:             # merkez yeniden başlıyor: bu süreç yine de engellesin
            yeni, kayit = True, {"sebep": sebep, "bitis": time.time() + self.sure_sn, "sure": self.sure_sn, "ihlal_no": 1,
                                 "zaman": datetime.datetime.now().isoformat(timespec="seconds")}
            self.log(f"[UYARI] Merkez yanıt vermedi, {ip} yalnızca bu süreçte yasaklandı: {e}")
        if kayit:
            self.isle((ip, kayit))
        return yeni

    def suresi_dolanlari_kaldir(self):
        simdi = time.time()
        with self._kilit:
            for ip in [ip for ip, v in self.yasakli.items() if v["bitis"] <= simdi]:
                del self.yasakli[ip]

class _MerkezGiris:
    """GirisKoruma'nın iş süreçlerindeki yüzü: sayaçlar merkezde, tek yerdedir."""
    def __init__(self, asil, cok):
        self.ip_esik, self.ip_pencere = asil.ip_esik, asil.ip_pencere
        self.hesap_esik, self.hesap_pencere = asil.hesap_esik, asil.hesap_pencere
        self._cok = cok

    def dene(self, ip, hesaplar, simdi, ip_say=True):
        return self._cok.sor("dene", ip, hesaplar, simdi, ip_say)    # merkez yoksa hata -> 503 (fail-closed)

    def sonuc(self, ip, hesaplar, anahtarlar, simdi, basarili):
        if basarili is not False:
            try:
                self._cok.sor("sonuc", ip, hesaplar, anahtarlar, simdi, basarili)
            except OSError as e:
                print(f"[UYARI] Giriş sonucu merkeze yazılamadı: {e}")

    def temizle(self, simdi):
        pass

class CokSurec:
    KANAL = 4            # süreç başına aynı anda merkeze sorulabilecek soru

    def __init__(self, n, srv, yasak, temizlenecek, istihbarat_araligi):
        self.n, self.srv, self.yasak, self.temizlenecek = n, srv, yasak, temizlenecek
        self.istihbarat_araligi = istihbarat_araligi
        def cift():
            c = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            for s in c:
                for secenek in (socket.SO_SNDBUF, socket.SO_RCVBUF):
                    s.setsockopt(socket.SOL_SOCKET, secenek, 1 << 20)
            return c
        self.olay = [cift() for _ in range(n)]       # [i] = (iş süreci i okur, diğer iş süreçleri yazar)
        self.emir = [cift() for _ in range(n)]       # [i] = (iş süreci i okur, merkez yazar)
        self.soru = [[cift() for _ in range(self.KANAL)] for _ in range(n)]   # (iş süreci ucu, merkez ucu)
        B, I = _OrtakBaglanti.GOZ * 2 * n, _OrtakIstatistik.SUTUN * n
        self._m1, self._m2 = mmap.mmap(-1, 4 * B), mmap.mmap(-1, 8 * (I + 3 * n))
        self.baglanti = memoryview(self._m1).cast("I")
        q = memoryview(self._m2).cast("Q")
        self.sayim, self.gonderilen, self.uygulanan, self.acik = q[:I], q[I:I + n], q[I + n:I + 2 * n], q[I + 2 * n:]
        self.dizin = tempfile.mkdtemp(prefix="hydrogenwaf_")
        self.no, self.dusen = None, 0

    # ---- bekçi: iş parçacığı AÇMAZ (güvenle fork edebilsin diye), yalnızca süreçleri başlatır ve izler ----
    def calistir(self):
        self._yasam = os.pipe()          # yazan ucu yalnızca bekçide açıktır; bekçi ölünce diğerleri bunu görür
        def dur(*_):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, dur)
        signal.signal(signal.SIGINT, dur)
        gc.collect(); gc.freeze()
        cocuk, dogum, art_arda = {}, {}, 0
        try:
            for rol in range(-1, self.n):
                cocuk[self._dogur(rol)] = rol; dogum[rol] = time.monotonic()
            while True:
                pid, durum = os.wait()
                rol = cocuk.pop(pid, None)
                if rol is None:
                    continue
                print(f"[UYARI] {'Merkez' if rol < 0 else f'{rol + 1}. iş'} süreci kapandı (durum {durum}); yeniden başlatılıyor.", flush=True)
                art_arda = art_arda + 1 if time.monotonic() - dogum[rol] < 5 else 0
                if art_arda:             # sürekli çöküyorsa işlemciyi yakmasın
                    time.sleep(min(5, .1 * 2 ** min(art_arda, 6)))
                if rol >= 0:             # ölen sürecin açık bağlantıları artık yok
                    self.acik[rol] = 0
                    g = 2 * _OrtakBaglanti.GOZ
                    self.baglanti[rol * g:(rol + 1) * g] = memoryview(bytes(4 * g)).cast("I")
                cocuk[self._dogur(rol)] = rol; dogum[rol] = time.monotonic()
        except KeyboardInterrupt:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            signal.signal(signal.SIGINT, signal.SIG_IGN)
        for pid in cocuk:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        son = time.monotonic() + 5
        while cocuk:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            cocuk.pop(pid, None)
            if not pid:
                if time.monotonic() > son:
                    for p in cocuk:
                        os.kill(p, signal.SIGKILL)
                time.sleep(.02)
        shutil.rmtree(self.dizin, ignore_errors=True)
        print("\nHydrogenWAF proxy durduruldu.")

    def _dogur(self, rol):
        sys.stdout.flush(); sys.stderr.flush()
        durduran = (signal.SIGTERM, signal.SIGINT)
        signal.pthread_sigmask(signal.SIG_BLOCK, durduran)    # tam bu sırada gelen "dur" kaybolmasın
        pid = os.fork()
        if pid:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, durduran)
            return pid
        try:
            signal.signal(signal.SIGINT, signal.SIG_IGN)      # Ctrl+C'yi bekçi yönetir
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_UNBLOCK, durduran)
            os.close(self._yasam[1])
            threading.Thread(target=self._bekci_oldu_mu, daemon=True).start()
            sys.stdout.reconfigure(line_buffering=True)       # süreçlerin satırları birbirine karışmasın
            try:
                with open("/proc/self/comm", "w") as f:       # ps/top'ta tanınsın
                    f.write("hwaf-merkez" if rol < 0 else f"hwaf-is-{rol + 1}")
            except OSError:
                pass
            self._merkez() if rol < 0 else self._isci(rol)
        except BaseException as e:
            if not isinstance(e, SystemExit):
                print(f"[HATA] süreç: {type(e).__name__}: {e}", flush=True)
        finally:
            os._exit(1)

    def _bekci_oldu_mu(self):
        os.read(self._yasam[0], 1)       # yalnızca karşı uç kapanınca döner
        os._exit(1)

    # ---- merkez ----
    def _merkez(self):
        P, y = _ProxyIsleyici, self.yasak
        y.oku()                          # yeniden başlatıldıysa güncel listeyi diskten al
        self.bekleyen = [deque() for _ in range(self.n)]
        y.duvari_geri_yukle()
        if P.istihbarat is not None:
            P.istihbarat.degisti = self._istihbarat_yayinla
            P.istihbarat.periyodik_baslat(self.istihbarat_araligi, lambda: False)
        sec = selectors.DefaultSelector()
        dur_oku, dur_yaz = socket.socketpair()      # "dur" sinyali döngüyü uyandırır; kapanış döngü içinde yapılır
        sec.register(dur_oku, selectors.EVENT_READ, None)
        signal.signal(signal.SIGTERM, lambda *_: dur_yaz.send(b"."))
        for i in range(self.n):
            for _, uc in self.soru[i]:
                sec.register(uc, selectors.EVENT_READ, i)
        bakim = time.monotonic()
        while True:
            for k, _ in sec.select(.005 if any(self.bekleyen) else 1.0):
                if k.data is None:
                    y._diske_yaz()
                    os._exit(0)
                try:
                    no, is_adi, arg = marshal.loads(k.fileobj.recv(1 << 18, socket.MSG_DONTWAIT))
                except BlockingIOError:
                    continue
                try:
                    c = (no, None, getattr(self, "_m_" + is_adi)(k.data, *arg))
                except Exception as e:
                    c = (no, f"{type(e).__name__}: {e}", None)
                self._emirleri_gonder()  # önce diğer süreçler öğrensin, sonra soran devam etsin
                try:
                    k.fileobj.send(marshal.dumps(c), socket.MSG_DONTWAIT)
                except OSError:
                    pass
            self._emirleri_gonder()
            if time.monotonic() - bakim > 15:
                bakim = time.monotonic()
                try:
                    y.suresi_dolanlari_kaldir()
                    if P.giris_koruma is not None:
                        P.giris_koruma.temizle(time.time())
                except Exception as e:
                    print(f"[HATA] bakım: {e}")

    def _emir(self, no, *arg, haric=None):
        v = marshal.dumps([(no, arg)])
        for i, b in enumerate(self.bekleyen):
            if i != haric:
                b.append(v)

    def _emirleri_gonder(self):
        for i, b in enumerate(self.bekleyen):
            while b:
                try:
                    self.emir[i][1].send(b[0], socket.MSG_DONTWAIT)
                except OSError:          # süreç yetişemiyor: emir KAYBOLMAZ, az sonra yeniden denenir
                    break
                b.popleft()
                self.gonderilen[i] += 1

    def _m_yasakla(self, i, ip, sebep):
        yeni = self.yasak.yasakla(ip, sebep)
        kayit = self.yasak.yasakli.get(ip)
        if yeni and kayit:
            self._emir(0, (ip, kayit), haric=i)
        return yeni, kayit

    def _m_dene(self, i, *arg):
        return _ProxyIsleyici.giris_koruma.dene(*arg)

    def _m_sonuc(self, i, *arg):
        _ProxyIsleyici.giris_koruma.sonuc(*arg)

    def _m_hazir(self, i):
        """(Yeniden) başlayan iş süreci: kutusunu boşalt, güncel yasakların hepsini gönder."""
        try:
            while True:
                self.emir[i][0].recv(1 << 18, socket.MSG_DONTWAIT)
        except OSError:
            pass
        self.bekleyen[i].clear()
        self.gonderilen[i] = self.uygulanan[i] = 0
        L = list(self.yasak.yasakli.items())
        for j in range(0, len(L), 100):
            self.bekleyen[i].append(marshal.dumps([(0, tuple(L[j:j + 100]))]))
        if os.path.exists(self.dizin + "/liste"):
            self.bekleyen[i].append(marshal.dumps([(1, ())]))

    def _istihbarat_yayinla(self, liste):
        with open(self.dizin + "/liste.tmp", "wb") as f:       # dizin yalnızca bu kullanıcıya açık (0700)
            pickle.dump(liste, f)
        os.replace(self.dizin + "/liste.tmp", self.dizin + "/liste")
        self._emir(1)

    # ---- iş süreci ----
    def _isci(self, no):
        P, self.no = _ProxyIsleyici, no
        self._bos, self._sira, self._yerel = queue.LifoQueue(), itertools.count(time.time_ns()), threading.local()
        for uc, _ in self.soru[no]:
            uc.settimeout(5)
            self._bos.put(uc)
        self._diger = [ver for i, (_, ver) in enumerate(self.olay) if i != no]
        self._acik_kilit = threading.Lock()
        P.yasak = _IsciYasak(self.yasak, self)
        P.istatistik = _OrtakIstatistik(P.istatistik, self.sayim, no, self.n)
        P.baglanti_sayaci = self.srv.baglanti_sayaci = _OrtakBaglanti(P.baglanti_sayaci.esik, self.baglanti, no, self.n)
        if P.giris_koruma is not None:
            P.giris_koruma = _MerkezGiris(P.giris_koruma, self)
        if P.anomali is not None:
            P.anomali.yeni = {}
            if no:
                P.anomali.dosya = None   # dosyayı yalnızca ilk süreç yazar
        # Başka süreçten gelen haberin numarası -> burada çalıştırılacak işlev (sıra her süreçte aynıdır)
        self._uygula = [P.yasak.isle, self._istihbarat_oku, P.anomali.birlestir if P.anomali is not None else None]
        for s in (P.genel_oran, P.statik_oran, P.tarama_oran, P.brute_oran):
            self._paylas(s, "kontrol_et")
        for s in (P.ua_rotasyon, P.yol_patlama, P.dagitik_takip):       # uzun adres yerine özeti gönderilir
            self._paylas(s, "benzersiz_sayi", lambda anahtar, deger, zaman: (anahtar, hash(deger), zaman))
        self._paylas(P.zamanlama_analizi, "robotik_mi")
        self._paylas(P.canary_takibi, "kontrol_et")
        self._paylas(P.captcha_gecenler, "gecti_say", hemen=True)
        self._paylas(P.istatistik, "ip_ekle")
        self.sor("hazir")
        for s, emir_mi in ((self.emir[no][0], True), (self.olay[no][0], False)):
            threading.Thread(target=self._dinle, args=(s, emir_mi), daemon=True).start()
        threading.Thread(target=self._isci_bakim, daemon=True).start()
        self.emirleri_bekle(5)
        P.paylasim = self.srv.cok = self
        while True:                      # çekirdek, gelen bağlantıyı bekleyen süreçlere sırayla dağıtır
            try:
                istek, adres = self.srv.get_request()
            except OSError:              # ör. açık dosya sınırı doldu
                time.sleep(.01)
                continue
            try:
                self.srv.process_request(istek, adres)
            except Exception:
                self.srv.handle_error(istek, adres)
                self.srv.shutdown_request(istek)

    def _paylas(self, nesne, ad, cevir=None, hemen=False):
        """nesne.ad(...) çağrısını burada çalıştırır VE diğer süreçlere bildirir."""
        if nesne is None:
            return
        asil, no = getattr(nesne, ad), len(self._uygula)
        self._uygula.append(asil)
        def yeni(*arg):
            if cevir is not None:
                arg = cevir(*arg)
            L = getattr(self._yerel, "L", None)
            if L is None:
                L = self._yerel.L = []
            L.append((no, arg))
            if hemen:
                self.gonder()
            return asil(*arg)
        setattr(nesne, ad, yeni)

    def gonder(self):
        """Bu isteğin biriken haberlerini diğer iş süreçlerine yollar (istek başına tek ileti)."""
        L = getattr(self._yerel, "L", None)
        if L:
            v = marshal.dumps(L)
            L.clear()
            self._yay(v)

    def _yay(self, v):
        for s in self._diger:
            try:
                s.send(v, socket.MSG_DONTWAIT)
            except OSError:              # karşı süreç yetişemiyor: beklemek yerine bu sayım atlanır
                self.dusen += 1

    def _dinle(self, s, emir_mi):
        while True:
            try:
                for no, arg in marshal.loads(s.recv(1 << 19)):
                    self._uygula[no](*arg)
            except Exception as e:
                print(f"[HATA] süreçler arası ileti: {type(e).__name__}: {e}")
                time.sleep(.01)
            if emir_mi:
                self.uygulanan[self.no] += 1

    def emirleri_bekle(self, sure=.05):
        if self.uygulanan[self.no] < self.gonderilen[self.no]:
            son = time.monotonic() + sure
            while self.uygulanan[self.no] < self.gonderilen[self.no] and time.monotonic() < son:
                time.sleep(.0005)

    def sor(self, is_adi, *arg):
        """Merkeze sorar, yanıtı bekler. Merkez yeniden başlarken soru kaybolmaz; 5 sn'de yanıt yoksa OSError."""
        uc = self._bos.get()
        try:
            no = next(self._sira)
            uc.send(marshal.dumps((no, is_adi, arg)))
            while True:
                gelen, hata, sonuc = marshal.loads(uc.recv(1 << 18))
                if gelen == no:          # eski (zaman aşımına uğramış) bir sorunun yanıtı olabilir
                    break
        finally:
            self._bos.put(uc)
        if hata:
            raise RuntimeError(f"merkez: {hata}")
        return sonuc

    def acik_say(self, fark):
        with self._acik_kilit:
            self.acik[self.no] = max(0, self.acik[self.no] + fark)

    def dolu_mu(self):
        return sum(self.acik) >= self.srv.maks_baglanti

    def _istihbarat_oku(self):
        with open(self.dizin + "/liste", "rb") as f:
            _ProxyIsleyici.istihbarat.eslestirici = pickle.load(f)

    def _isci_bakim(self):
        P = _ProxyIsleyici
        tur = 0
        while True:
            time.sleep(5)
            tur += 1
            try:
                if P.anomali is not None:
                    for parca in P.anomali.yenileri_al():
                        self._yay(marshal.dumps([(2, (parca,))]))
                if tur % 3 == 0:
                    P.yasak.suresi_dolanlari_kaldir()
                    for s in self.temizlenecek:
                        s.temizle(time.time())
            except Exception as e:
                print(f"[HATA] bakım: {type(e).__name__}: {e}")

def proxy_ana_dongu(a):
    guvenilir_ekstra = [x.strip() for x in (a.guvenilir_ag or "").split(",") if x.strip()]
    guvenilir_aglar = GuvenilirAglar(guvenilir_ekstra, sadece=a.guvenilir_ag_sadece)
    if a.guvenilir_ag_sadece and not guvenilir_ekstra:
        print("UYARI: --guvenilir-ag-sadece verildi ama --guvenilir-ag boş; HİÇBİR proxy başlığına "
              "güvenilmeyecek (gerçek istemci IP'si her zaman ham bağlantı IP'si olarak alınır).")
    yasak = YasakYoneticisi(a.durum_dosyasi, set(x.strip() for x in a.beyaz_liste.split(",") if x.strip()),
                            a.sure, a.gercek_uygula, artan_ceza=not a.artan_ceza_yok,
                            maks_sure_sn=a.maks_sure, telegram_token=a.telegram_token,
                            telegram_chat=a.telegram_chat, korunan_aglar=guvenilir_aglar.aglar)

    _ProxyIsleyici.ic_host = a.ic_host
    _ProxyIsleyici.ic_port = a.ic_port
    _ProxyIsleyici.guvenilir_aglar = guvenilir_aglar
    _ProxyIsleyici.yasak = yasak
    _ProxyIsleyici.govde_maks_boyut = a.govde_maks_boyut
    _ProxyIsleyici.olay_dosyasi = a.olay_dosyasi
    _ProxyIsleyici.referrer_spam_kontrol = not a.referrer_spam_yok
    _ProxyIsleyici.genel_oran = OranSiniri(a.genel_esik, a.genel_pencere)
    _ProxyIsleyici.statik_oran = OranSiniri(a.genel_esik * 10, a.genel_pencere)
    _ProxyIsleyici.ip_basligi = a.ip_basligi
    _ProxyIsleyici.ic_zaman_asimi = a.ic_zaman_asimi
    _ProxyIsleyici.tarama_oran = OranSiniri(a.tarama_esik, a.tarama_pencere)
    _ProxyIsleyici.brute_oran = OranSiniri(a.brute_esik, a.brute_pencere)
    if not a.ua_rotasyon_yok:
        _ProxyIsleyici.ua_rotasyon = CesitlilikSiniri(a.ua_rotasyon_esik, a.ua_rotasyon_pencere)
    if not a.yol_patlama_yok:
        _ProxyIsleyici.yol_patlama = CesitlilikSiniri(a.yol_patlama_esik, a.yol_patlama_pencere)
    if not a.bot_dogrulama_yok:
        _ProxyIsleyici.bot_dogrulayici = BotDogrulayici()
    if not a.istihbarat_yok:
        _ProxyIsleyici.istihbarat = istihbarat_kur(a, log_fn=print)
    if not a.honeypot_yok:
        _ProxyIsleyici.honeypot_yolu = a.honeypot_yol
        _ProxyIsleyici.honeypot_enjekte = not a.honeypot_enjekte_yok
    _ProxyIsleyici.baglanti_sayaci = AnlikBaglantiSayaci(a.baglanti_anlik_esik)
    _ProxyIsleyici.guvenlik_basligi_ekle = not a.guvenlik_basligi_yok
    if a.csp_guclu:
        try:
            _ProxyIsleyici.csp_guclu, uyarilar = csp_guclu_kur(a.csp_izin)
        except ValueError as e:
            print(f"HATA: --csp-izin {e}")
            sys.exit(1)
        for u in uyarilar:
            print(f"UYARI (CSP): {u}")
    _ProxyIsleyici.csp_rapor_uri = a.csp_rapor_uri
    _ProxyIsleyici.csp_degeri = a.csp_ekle and a.csp_ekle.rstrip("; ") + (f"; report-uri {a.csp_rapor_uri}" if a.csp_rapor_uri else "")
    # Kuru çalıştırma siteyi hiç bozmamalı: güçlü CSP de yalnızca rapor eder. (--csp-ekle değeri yöneticinin
    # kendi yazdığı politikadır; önceki sürümlerdeki gibi --csp-rapor-modu verilmedikçe uygulanır.)
    csp_rapor = a.csp_rapor_modu or (a.csp_guclu and not a.gercek_uygula)
    _ProxyIsleyici.csp_adi = "Content-Security-Policy" + ("-Report-Only" if csp_rapor else "")
    if a.csp_guclu or a.csp_ekle:
        print(f"CSP: {'GÜÇLÜ' if a.csp_guclu else 'özel'} — "
              f"{'yalnızca rapor (tarayıcı hiçbir şeyi engellemez)' if csp_rapor else 'UYGULANIYOR'}")
    _ProxyIsleyici.sizinti_hepsini_engelle = a.sizinti_hepsini_engelle
    _ProxyIsleyici.sizinti_tarama_ac = not a.sizinti_tarama_yok
    _ProxyIsleyici.ek_kotu_yollar = kotu_yol_dosyasi_yukle(a.kotu_yol_dosyasi)
    _ProxyIsleyici.izinli_hostlar = set(h.strip().lower() for h in (a.izinli_host or '').split(',') if h.strip()) or None
    _ProxyIsleyici.maks_baslik_sayisi = a.maks_baslik_sayisi
    _ProxyIsleyici.geoip_araliklar = geoip_yukle(a.geoip_dosyasi)
    _ProxyIsleyici.geoip_engelli_ulkeler = set(x.strip().upper() for x in (a.geoip_engelle or "").split(",") if x.strip()) or None
    _ProxyIsleyici.geoip_izinli_ulkeler = set(x.strip().upper() for x in (a.geoip_izin or "").split(",") if x.strip()) or None
    if _ProxyIsleyici.geoip_araliklar:
        print(f"GeoIP yüklendi: {len(_ProxyIsleyici.geoip_araliklar)} aralık")
    if not a.giris_koruma_yok:
        _ProxyIsleyici.giris_koruma = GirisKoruma(a.brute_esik, a.brute_pencere, a.hesap_esik, a.hesap_pencere)
        _ProxyIsleyici.giris_yollari = giris_yollari_derle(a.giris_yolu)
        _ProxyIsleyici.giris_hesap_alanlari = frozenset(x.strip().lower() for x in a.hesap_alani)
    if not a.dagitik_yok:
        _ProxyIsleyici.dagitik_takip = CesitlilikSiniri(10**9, a.dagitik_pencere)  # esik puanlamada degil asagida
        _ProxyIsleyici.dagitik_esik = a.dagitik_esik
    hazir = {y for y in KOTU_YOLLAR if kotu_yol_mu(y)}      # listede olup serbest bırakılanlar sayılmaz
    toplam = len(hazir | set(_ProxyIsleyici.ek_kotu_yollar))
    print(f"Kurallar: {imza_kural_sayisi()} imza grubu, {toplam} yasaklı yol"
          + (f" ({len(hazir)} hazır + {toplam - len(hazir)} dosyadan)" if toplam > len(hazir) else ""))
    _ProxyIsleyici.js_dogrulama_ac = not a.js_dogrulama_yok
    _ProxyIsleyici.js_pow_zorluk = a.saldiri_pow_zorluk if a.saldiri_modu else 0
    _ProxyIsleyici.ja_engelli = frozenset(x.strip() for x in a.ja_engelle.split(",") if x.strip()) or None
    _ProxyIsleyici.ja_tutarsizlik_engelle = a.ja_tutarsizlik_engelle
    _ProxyIsleyici.ja_logla = a.ja_logla
    _ProxyIsleyici.cf_ja_header = a.cf_ja_header
    _ProxyIsleyici.cf_bot_header = a.cf_bot_skor_header
    _ProxyIsleyici.cf_bot_esik = a.cf_bot_skor_esik
    _ProxyIsleyici.cf_bot_engelle = a.cf_bot_skor_engelle
    _ProxyIsleyici.ws_ac = not a.ws_yok
    _ProxyIsleyici.ws_denetim = not a.ws_denetim_yok
    _ProxyIsleyici.ws_maks_mesaj = a.ws_maks_mesaj
    _ProxyIsleyici.ws_maks_cerceve = a.ws_maks_cerceve
    _ProxyIsleyici.ws_bosta_zaman_asimi = a.ws_bosta_zaman_asimi
    _ProxyIsleyici.maks_arg_sayisi = a.maks_arg_sayisi
    _ProxyIsleyici.maks_arg_uzunluk = a.maks_arg_uzunluk
    _ProxyIsleyici.paranoya = a.paranoya
    _ProxyIsleyici.skor_esik = a.skor_esik
    globals()["YUKLEME_UZANTI_DENETIMI"] = not a.yukleme_uzanti_denetimi_yok
    _ProxyIsleyici.izinli_metodlar = frozenset(x.strip().upper() for x in a.izinli_metod.split(",") if x.strip())
    _ProxyIsleyici.metod_override_engelle = not a.metod_override_engelleme_yok
    _ProxyIsleyici.istege_bagli = frozenset(ad for ad, acik in (
        ("graphql", a.graphql_koruma), ("baslik", a.dahili_baslik_engelle),
        ("wp", a.wp_kullanici_gizle), ("yetki", a.yetki_alani_engelle)) if acik)
    _ProxyIsleyici.muafiyetler = muafiyetleri_yukle(getattr(a, "muaf_dosyasi", ""), getattr(a, "muaf", [])) or None
    _ProxyIsleyici.timeout = a.okuma_zaman_asimi if a.okuma_zaman_asimi > 0 else None
    _ProxyIsleyici.istatistik = Istatistik()
    _ProxyIsleyici.saglik_yolu = a.saglik_yolu
    _ProxyIsleyici.istatistik_yolu = a.istatistik_yolu
    _ProxyIsleyici.istatistik_token = a.istatistik_token
    if a.ic_tls:
        _oc = ssl.create_default_context()
        if a.ic_tls_ca:
            _oc.load_verify_locations(a.ic_tls_ca)
        if a.ic_tls_dogrulama_yok:
            _oc.check_hostname = False
            _oc.verify_mode = ssl.CERT_NONE
        _ProxyIsleyici.ic_ssl_ctx = _oc
        print(f"Origin bağlantısı: HTTPS (TLS){' — sertifika doğrulama KAPALI' if a.ic_tls_dogrulama_yok else ''}")
    _ProxyIsleyici.referer_zorunlu_ac = not a.referer_zorunlu_yok
    _ProxyIsleyici.l7_ban_esik = a.l7_ban_esik
    _ProxyIsleyici.l7_captcha_esik = a.l7_captcha_esik
    _ProxyIsleyici.captcha_site_anahtari = a.captcha_site_anahtari
    _ProxyIsleyici.captcha_gizli_anahtar = a.captcha_gizli_anahtar
    _ProxyIsleyici.captcha_dogrulama_url = a.captcha_dogrulama_url
    if a.captcha_site_anahtari:
        _ProxyIsleyici.captcha_gecenler = CaptchaGecenler()
    if not a.canary_yok:
        _ProxyIsleyici.canary_takibi = CanaryTakibi()
    if not a.zamanlama_analizi_yok:
        _ProxyIsleyici.zamanlama_analizi = ZamanlamaAnalizi()
    if not a.anomali_yok:
        _ProxyIsleyici.anomali = AnomaliDedektoru(a.anomali_isinma, a.anomali_esik, a.anomali_dosyasi)
        _ProxyIsleyici.anomali_engelle = a.anomali_engelle

    print("=" * 60)
    print("  HYDROGENWAF - PROXY MODU (satır-içi WAF)")
    print("=" * 60)
    print(f"Dinlenen port: {a.dinle_port}  →  İç sunucu: {a.ic_host}:{a.ic_port}")
    print(f"Mod: {'GERÇEK ENGELLEME' if a.gercek_uygula else 'KURU ÇALIŞTIRMA'}  |  Hata modu: FAIL-CLOSED "
          "(denetim hatasında istek orijine İLETİLMEZ, 503 döner)")
    print(f"Güvenilir ağ sayısı: {len(guvenilir_aglar.aglar)} (CDN IP doğrulaması olmadan "
          "X-Forwarded-For/CF-Connecting-IP gibi başlıklara GÜVENİLMEZ)")
    n_surec = surec_sayisi(a.surec)
    print(f"Süreç: {n_surec}" + (" iş süreci + 1 merkez" if n_surec > 1 else "") + (" (çekirdek ve belleğe göre seçildi; --surec ile değiştirilir)" if a.surec <= 0 else ""))
    print("Durdurmak için Ctrl+C\n")

    _ProxySunucu.maks_baglanti = a.maks_baglanti
    srv = _ProxySunucu(("0.0.0.0", a.dinle_port), _ProxyIsleyici)
    srv.guvenilir_aglar = guvenilir_aglar
    srv.baglanti_sayaci = _ProxyIsleyici.baglanti_sayaci
    P = _ProxyIsleyici
    temizlenecek = [n for n in (P.genel_oran, P.statik_oran, P.tarama_oran, P.brute_oran, P.ua_rotasyon,
                                P.yol_patlama, P.dagitik_takip, P.giris_koruma, P.bot_dogrulayici, P.canary_takibi,
                                P.zamanlama_analizi, P.captcha_gecenler) if n is not None]

    if a.tls_sertifika and a.tls_anahtar:
        # DÜRÜST NOT: TLS protokolünü biz İMPLEMENTE ETMİYORUZ — Python'ın ssl modülü
        # OpenSSL'i çağırır (tıpkı nginx/Apache/stunnel'in de altyapıda yaptığı gibi).
        # Sertifika/anahtar geçersizse FAIL-CLOSED: sunucu hiç başlamaz, sessizce düz
        # HTTP'ye düşmez (bu, beklenmedik bir şekilde şifresiz servis vermek olurdu).
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # eski/zayıf TLS 1.0/1.1 reddedilir
            ctx.load_cert_chain(a.tls_sertifika, a.tls_anahtar)
        except Exception as e:
            print(f"HATA: TLS sertifikası/anahtarı yüklenemedi, sunucu GÜVENLİK GEREĞİ başlatılmıyor: {e}")
            sys.exit(1)
        # Dinleme soketini SARMA: JA3/JA4 için her bağlantıyı get_request içinde tek tek
        # sararız (önce ClientHello'yu peek'leyebilmek için). İşlev olarak eşdeğerdir.
        srv.tls_ctx = ctx
        srv.ja_logla = a.ja_logla
        print(f"TLS: AKTİF (sertifika: {a.tls_sertifika}) — araç doğrudan HTTPS dinliyor; "
              f"JA3/JA4 TLS parmak izi {'AÇIK' if (a.ja_logla or a.ja_engelle or a.ja_tutarsizlik_engelle) else 'pasif (yalnızca hesaplanır)'}\n")
    else:
        print("TLS: KAPALI — düz HTTP dinleniyor (CDN'iniz orijine HTTPS ile bağlanıyorsa "
              "--tls-sertifika/--tls-anahtar verin ya da önüne stunnel koyun)\n")

    if n_surec > 1:
        CokSurec(n_surec, srv, yasak, temizlenecek, a.istihbarat_araligi).calistir()
        return
    yasak.duvari_geri_yukle()
    if P.istihbarat is not None:
        P.istihbarat.periyodik_baslat(a.istihbarat_araligi, lambda: False)
    bakim_baslat(yasak, temizlenecek)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    print("\nHydrogenWAF proxy durduruldu.")

def ozet_goster(olay_dosyasi):
    ip_sayac, kategori_sayac, toplam = Counter(), Counter(), 0
    try:
        with open(olay_dosyasi) as f:
            for satir in f:
                try:
                    k = json.loads(satir)
                except Exception:
                    continue
                toplam += 1
                ip_sayac[k["ip"]] += 1
                kategori_sayac[k["sebep"].split("→")[0].split("(")[0].strip()] += 1
    except FileNotFoundError:
        print(f"Olay dosyası bulunamadı: {olay_dosyasi}")
        return
    print(f"\nToplam tespit: {toplam}\n")
    print("En çok tespit edilen IP'ler:")
    for ip, n in ip_sayac.most_common(10):
        print(f"  {ip:20s} {n}")
    print("\nEn çok görülen saldırı kategorileri:")
    for kat, n in kategori_sayac.most_common(10):
        print(f"  {kat:45s} {n}")

def main():
    ap = argparse.ArgumentParser(description="hydrogenwaf.py - log tabanlı pasif WAF/IDS ve otomatik engelleme")
    ap.add_argument("--log-dosyasi", help="İzlenecek erişim log dosyası (verilmezse otomatik aranır)")
    ap.add_argument("--beyaz-liste", default="", help="Virgülle ayrılmış, ASLA engellenmeyecek IP'ler")
    ap.add_argument("--sure", type=int, default=3600, help="Taban engelleme süresi (saniye), varsayılan 3600")
    ap.add_argument("--artan-ceza-yok", action="store_true", help="Tekrar ihlalde süreyi katlayarak artırmayı kapat")
    ap.add_argument("--maks-sure", type=int, default=7 * 24 * 3600, help="Artan cezanın ulaşabileceği tavan (sn)")
    ap.add_argument("--genel-esik", type=int, default=120, help="Genel oran sınırı: pencere içinde bu kadar istek")
    ap.add_argument("--genel-pencere", type=int, default=60, help="Genel oran sınırı penceresi (saniye)")
    ap.add_argument("--tarama-esik", type=int, default=15, help="404 tarama sınırı: pencere içinde bu kadar 404")
    ap.add_argument("--tarama-pencere", type=int, default=30, help="404 tarama penceresi (saniye)")
    ap.add_argument("--brute-esik", type=int, default=6, help="Giriş sayfasında IP başına pencerede izin verilen başarısız deneme (3 katında IP yasaklanır)")
    ap.add_argument("--brute-pencere", type=int, default=120, help="Hassas uç penceresi (saniye)")
    ap.add_argument("--gercek-uygula", action="store_true",
                    help="GERÇEKTEN iptables ile engelle (verilmezse yalnızca kuru çalıştırma/log)")
    ap.add_argument("--durum-dosyasi", default="hydrogenwaf_yasakli.json", help="Engel durumunun kaydedileceği dosya")
    ap.add_argument("--olay-dosyasi", default="hydrogenwaf_olaylar.log", help="Tüm tespitlerin JSON log dosyası")
    ap.add_argument("--istihbarat-yok", action="store_true", help="Spamhaus/blocklist.de tehdit listesi kontrolünü kapat")
    ap.add_argument("--istihbarat-araligi", type=int, default=6 * 3600, help="Tehdit listesini yenileme aralığı (sn)")
    ap.add_argument("--istihbarat-dosyasi", default="", help="Yerel tehdit listesi dosya(ları) (virgülle; IP/CIDR/aralık satırları — ağsız/offline ve özel listeler için)")
    ap.add_argument("--istihbarat-kaynak", default="", help="Ek tehdit beslemesi URL'leri (virgülle; yerleşik listelere eklenir)")
    ap.add_argument("--istihbarat-kaynak-yok", action="store_true", help="Yerleşik ağ beslemelerini kullanma (yalnızca --istihbarat-dosyasi / --istihbarat-kaynak)")
    ap.add_argument("--bot-dogrulama-yok", action="store_true", help="Googlebot/Bing taklit tespitini kapat")
    ap.add_argument("--baglanti-izleme-yok", action="store_true", help="Eşzamanlı bağlantı (Slowloris) izlemeyi kapat")
    ap.add_argument("--baglanti-esik", type=int, default=50, help="Tek IP'den eşzamanlı bağlantı eşiği")
    ap.add_argument("--baglanti-araligi", type=int, default=10, help="Bağlantı kontrolü aralığı (sn)")
    ap.add_argument("--telegram-token", default=None, help="Telegram bot token'ı (verilmezse bildirim kapalı)")
    ap.add_argument("--telegram-chat", default=None, help="Telegram chat ID (verilmezse bildirim kapalı)")
    ap.add_argument("--ua-rotasyon-yok", action="store_true", help="IP başına UA rotasyonu (proxy/botnet) tespitini kapat")
    ap.add_argument("--ua-rotasyon-esik", type=int, default=5, help="Pencerede bu kadar FARKLI UA görülürse şüpheli")
    ap.add_argument("--ua-rotasyon-pencere", type=int, default=60, help="UA rotasyon penceresi (saniye)")
    ap.add_argument("--yol-patlama-yok", action="store_true", help="Benzersiz yol patlaması (kazıma) tespitini kapat")
    ap.add_argument("--yol-patlama-esik", type=int, default=30, help="Pencerede bu kadar FARKLI yol görülürse şüpheli")
    ap.add_argument("--yol-patlama-pencere", type=int, default=30, help="Yol patlaması penceresi (saniye)")
    ap.add_argument("--ozet", action="store_true", help="Taramayı başlatmaz; mevcut olay günlüğünün özetini gösterir ve çıkar")
    ap.add_argument("--referrer-spam-yok", action="store_true", help="Bilinen spam referrer tespitini kapat")
    ap.add_argument("--proxy-modu", action="store_true",
                    help="Log izlemek yerine satır-içi (inline) ters vekil/WAF olarak çalış (ModSecurity tarzı)")
    ap.add_argument("--dinle-port", type=int, default=8080, help="Proxy'nin dinleyeceği port (CDN buraya bağlanır)")
    ap.add_argument("--okuma-zaman-asimi", type=int, default=20, help="Slowloris koruması: istemci isteğini gönderirken bu kadar sn sessiz kalırsa bağlantı kapatılır (meşru trafiği etkilemez; 0=kapalı)")
    ap.add_argument("--saglik-yolu", default="/healthz", help="Load balancer sağlık ucu (origin'e gitmez, 200 OK döner; boş=kapalı)")
    ap.add_argument("--istatistik-yolu", default="", help="İstatistik/metrik ucu yolu (ör. /__hydrogenwaf_stats; boş=kapalı)")
    ap.add_argument("--istatistik-token", default="", help="İstatistik ucu için gizli token (X-HydrogenWAF-Token başlığı); boşsa uca yalnızca localhost erişebilir")
    ap.add_argument("--ic-tls", action="store_true", help="Origin'e HTTPS ile bağlan (WAF→sunucu arası şifreli — gov/güvenlik-hassas kurulumlar)")
    ap.add_argument("--ic-tls-dogrulama-yok", action="store_true", help="Origin sertifikasını DOĞRULAMA (kendinden-imzalı arka uç için; aynı makine/özel ağda)")
    ap.add_argument("--ic-tls-ca", default="", help="Origin sertifikasını doğrulamak için CA paketi dosyası")
    ap.add_argument("--ic-zaman-asimi", type=int, default=60, help="Origin'in yanıt vermesi için beklenen azami süre (sn)")
    ap.add_argument("--surec", type=int, default=0, metavar="N",
                    help="(Yalnızca proxy modu) İş süreci sayısı. 0 (varsayılan): işlemci çekirdeğine ve belleğe göre seçilir; 1: tek süreç")
    ap.add_argument("--maks-baglanti", type=int, default=1000, help="Toplam eşzamanlı bağlantı sınırı")
    ap.add_argument("--ip-basligi", default="", help="Gerçek istemci IP'sinin okunacağı TEK başlık (ör. nginx arkasında X-Real-IP). Önünüzde Cloudflare yoksa mutlaka verin")
    ap.add_argument("--kutuphane-ua-engelle", action="store_true", help="python-requests, Go-http-client gibi genel HTTP kütüphanelerini de engelle (webhook'ları kesebilir)")
    ap.add_argument("--ic-host", default="127.0.0.1", help="Gerçek web sunucusunun adresi")
    ap.add_argument("--ic-port", type=int, default=8000, help="Gerçek web sunucusunun portu")
    ap.add_argument("--guvenilir-ag", default="", help="Varsayılan Cloudflare listesine ek CIDR ağları (virgülle ayrılmış; Akamai/Gcore/vb için)")
    ap.add_argument("--guvenilir-ag-sadece", action="store_true", help="Varsayılan Cloudflare listesini KULLANMA; yalnızca --guvenilir-ag ile verilen aralıklara güven (CF kullanmayan Akamai/Gcore kurulumları için doğru seçim)")
    ap.add_argument("--cf-ja-header", default="", help="CDN'in gerçek-istemci JA3/JA4 hash'ini ilettiği başlık adı (ör. CF Transform Rule ile eklenen). Değeri --ja-engelle listesindeyse engellenir. Yalnızca güvenilir CDN IP'sinden gelen isteklerde dikkate alınır")
    ap.add_argument("--cf-bot-skor-header", default="", help="CDN'in bot skorunu ilettiği başlık adı (ör. Cloudflare bot yönetimi skoru)")
    ap.add_argument("--cf-bot-skor-esik", type=int, default=30, help="Bot skoru bu değerin altındaysa (≤) bot-benzeri (CF skoru 1-99, düşük=bot; varsayılan 30)")
    ap.add_argument("--cf-bot-skor-engelle", action="store_true", help="Düşük bot skorunda SERT engelle (varsayılan: yalnızca şüphe puanına katkı)")
    ap.add_argument("--govde-maks-boyut", type=int, default=2 * 1024 * 1024, help="İncelenecek maksimum istek gövdesi (bayt), varsayılan 2MB")
    ap.add_argument("--tls-sertifika", default=None, help="TLS sertifika dosyası (.pem) — verilirse araç doğrudan HTTPS dinler, stunnel gerekmez")
    ap.add_argument("--tls-anahtar", default=None, help="TLS özel anahtar dosyası (.pem) — --tls-sertifika ile birlikte verilmeli")
    ap.add_argument("--honeypot-yol", default="/gizli-tuzak-x7k2", help="Bal küpü (honeypot) tuzak yolu; girilirse IP anında engellenir")
    ap.add_argument("--honeypot-yok", action="store_true", help="Bal küpü tuzağını kapat")
    ap.add_argument("--honeypot-enjekte-yok", action="store_true", help="HTML yanıtlara görünmez honeypot tuzak linki enjekte etmeyi kapat")
    ap.add_argument("--honeypot-robots-dosyasi", default=None, help="Verilirse tuzak yolu bu robots.txt dosyasına Disallow olarak otomatik eklenir")
    ap.add_argument("--baglanti-anlik-esik", type=int, default=40, help="(Yalnızca proxy modu) Tek IP'den anlık eşzamanlı bağlantı eşiği")
    ap.add_argument("--guvenlik-basligi-yok", action="store_true", help="(Yalnızca proxy modu) Eksik güvenlik başlıklarını yanıta ekleme özelliğini kapat")
    ap.add_argument("--csp-ekle", default=None, help="(Yalnızca proxy modu) Sunucu CSP göndermiyorsa eklenecek Content-Security-Policy değeri")
    ap.add_argument("--csp-guclu", action="store_true", help="(Yalnızca proxy modu) XSS'e karşı hazır güçlü CSP: satır içi betik, olay kodu (onerror= vb.), eval ve izinsiz sitelerden betik kapalı. Kuru çalıştırmada yalnızca rapor eder")
    ap.add_argument("--csp-izin", action="append", default=[], help="--csp-guclu için izin: 'direktif=kaynak'. Ör. script-src=https://cdn.site.com/a.js, script-src=sha256-... (satır içi betiğin özeti; tarayıcı konsolu yazar), frame-src=https://www.youtube.com, form-action=https://odeme.banka.com. Birden çok kez verilebilir")
    ap.add_argument("--csp-rapor-modu", action="store_true", help="CSP'yi uygulama, yalnızca tarayıcıya raporlat (Content-Security-Policy-Report-Only)")
    ap.add_argument("--csp-rapor-uri", default="", help="Tarayıcının CSP ihlallerini göndereceği adres. WAF'ın arkasındaki siteyi değil, ayrı bir adresi verin: raporlar ziyaretçinin istek sınırına sayılır")
    ap.add_argument("--sizinti-hepsini-engelle", action="store_true", help="SQL/PHP hata metni ve dizin listesi içeren yanıtları da engelle (varsayılan: yalnızca kaydet)")
    ap.add_argument("--sizinti-tarama-yok", action="store_true", help="(Yalnızca proxy modu) Giden yanıtta sızıntı taramasını kapat")
    ap.add_argument("--muaf", action="append", default=[], help="Yanlış-pozitif istisnası: 'yol=kategori' (ör. '/admin/rapor=sql' yalnızca SQL kuralını kapatır), 'yol=*' (tüm imza kuralları). Verilmezse HİÇBİR kural muaf değildir. Birden çok kez verilebilir")
    ap.add_argument("--muaf-dosyasi", default="", help="Muafiyet kuralları dosyası (satır başına bir kural, # yorum)")
    ap.add_argument("--izinli-metod", default="GET,POST,HEAD,PUT,DELETE,PATCH,OPTIONS", help="İzin verilen HTTP metodları (virgülle); dışındakiler (TRACE/CONNECT/vb) engellenir")
    ap.add_argument("--metod-override-engelleme-yok", action="store_true", help="X-HTTP-Method-Override atlatma kontrolünü kapat (bazı eski API'ler bu başlığı meşru kullanır)")
    ap.add_argument("--paranoya", type=int, default=0, choices=[0,1,2,3,4], help="Anomali-skor modu paranoya seviyesi (0=klasik ilk-eşleşme; 1-4=puanları biriktir, eşik aşılınca blokla — üst seviye=daha fazla kural, daha fazla olası FP)")
    ap.add_argument("--skor-esik", type=int, default=5, help="Anomali-skor modunda blok eşiği (tek güçlü imza=5; düşürmek daha agresif)")
    ap.add_argument("--yukleme-uzanti-denetimi-yok", action="store_true", help="Yükleme dosya-adı tehlikeli-uzantı denetimini kapat (site .php/.svg gibi uzantıları meşru kabul ediyorsa)")
    ap.add_argument("--maks-arg-sayisi", type=int, default=512, help="Tek istekteki azami parametre sayısı (sorgu+form+çerez; HPP/DoS; 0=kapalı)")
    ap.add_argument("--maks-arg-uzunluk", type=int, default=0, help="Tek parametre değeri azami uzunluğu (bayt; 0=kapalı — meşru uzun değerler olabileceğinden varsayılan kapalı)")
    ap.add_argument("--ws-yok", action="store_true", help="WebSocket tünellemeyi kapat (WS upgrade istekleri 400 alır)")
    ap.add_argument("--ws-denetim-yok", action="store_true", help="WS metin karelerini imza taramasından geçirme (yalnızca tünelle)")
    ap.add_argument("--ws-maks-mesaj", type=int, default=1_048_576, help="WS tek mesaj üst sınırı (bayt, varsayılan 1MB)")
    ap.add_argument("--ws-maks-cerceve", type=int, default=10_485_760, help="WS tek çerçeve üst sınırı (bayt, varsayılan 10MB; DoS'a karşı)")
    ap.add_argument("--ws-bosta-zaman-asimi", type=int, default=300, help="WS tünelinde boşta kalma zaman aşımı (sn)")
    ap.add_argument("--ja-logla", action="store_true", help="Her bağlantının JA3/JA4 TLS parmak izini kayda yaz (yalnızca doğrudan-TLS modunda)")
    ap.add_argument("--ja-engelle", default="", help="Engellenecek JA3/JA4 parmak izleri (virgülle; bilinen bot/araç imzaları)")
    ap.add_argument("--ja-tutarsizlik-engelle", action="store_true", help="UA 'tarayıcı' deyip TLS'te GREASE yoksa SERT engelle (varsayılan: yalnızca puana katkı)")
    ap.add_argument("--saldiri-modu", action="store_true", help="Saldırı anı modu: JS challenge'a proof-of-work ekler (botlara CPU maliyeti; kullanıcıya ~1sn)")
    ap.add_argument("--saldiri-pow-zorluk", type=int, default=3, help="Proof-of-work zorluğu (öncül sıfır sayısı; 3≈0.5-1sn, 4≈birkaç sn)")
    ap.add_argument("--js-dogrulama-yok", action="store_true", help="(Yalnızca proxy modu) JS bulmacasını (tarayıcı doğrulama) kapat")
    ap.add_argument("--canary-yok", action="store_true", help="(Yalnızca proxy modu) Canary çerez tutarlılık kontrolünü kapat")
    ap.add_argument("--zamanlama-analizi-yok", action="store_true", help="Robotik (düzenli aralıklı) istek zamanlaması tespitini kapat")
    ap.add_argument("--referer-zorunlu-yok", action="store_true", help="Hassas uçlarda Referer/Origin zorunluluğunu kapat")
    ap.add_argument("--l7-ban-esik", type=int, default=4, help="(Yalnızca proxy modu) Zayıf sinyal toplamı bu eşiğe ulaşırsa engellenir")
    ap.add_argument("--l7-captcha-esik", type=int, default=2, help="(Yalnızca proxy modu) Zayıf sinyal toplamı bu eşiğe ulaşırsa (ban eşiğinin altında) CAPTCHA gösterilir")
    ap.add_argument("--captcha-site-anahtari", default=None, help="hCaptcha/Turnstile site anahtarı (verilmezse CAPTCHA aşaması atlanır, doğrudan karara geçilir)")
    ap.add_argument("--captcha-gizli-anahtar", default=None, help="hCaptcha/Turnstile gizli (secret) anahtarı")
    ap.add_argument("--captcha-dogrulama-url", default="https://hcaptcha.com/siteverify", help="CAPTCHA doğrulama API adresi (Turnstile için https://challenges.cloudflare.com/turnstile/v0/siteverify)")
    ap.add_argument("--anomali-yok", action="store_true", help="İstatistiksel anomali tespitini kapat")
    ap.add_argument("--anomali-isinma", type=int, default=500, help="Kanal başına (yol/sorgu/gövde) öğrenilecek değer sayısı; bitmeden uyarı üretmez")
    ap.add_argument("--anomali-esik", type=float, default=6.0, help="Anomali puan eşiği (yükseltirseniz daha az uyarı)")
    ap.add_argument("--anomali-engelle", action="store_true", help="(Proxy, --gercek-uygula ile) Anormal isteği 403'le; IP yasaklanmaz")
    ap.add_argument("--anomali-dosyasi", default="hydrogenwaf_anomali.json", help="Öğrenilen istatistiklerin saklandığı dosya")
    ap.add_argument("--giris-yolu", action="append", default=[], help="Sitenin giriş adresi (ör. /giris ya da /api/v1/oturum; regex olabilir). Birden çok kez verilebilir. /login, /giris, /signin gibi yaygın adresler şifre alanı içeriyorsa kendiliğinden tanınır")
    ap.add_argument("--hesap-alani", action="append", default=[], help="Giriş formunda kullanıcıyı belirten alanın adı (ör. bayi_kodu). username, email, tckn, telefon gibi yaygın adlar kendiliğinden tanınır")
    ap.add_argument("--hesap-esik", type=int, default=20, help="Tek hesaba (farklı IP'lerden de olsa) pencere içinde bu kadar başarısız denemeden sonra yeni IP'lerden giriş durdurulur")
    ap.add_argument("--hesap-pencere", type=int, default=900, help="Hesap denemesi penceresi (saniye)")
    ap.add_argument("--graphql-koruma", action="store_true", help="GraphQL: şema keşfini, 15 kattan derin sorguyu ve toplu istekle şifre denemeyi engelle (varsayılan kapalı; IP yasaklanmaz)")
    ap.add_argument("--dahili-baslik-engelle", action="store_true", help="Dışarıdan gelen X-Original-URL, X-Rewrite-URL, X-Middleware-Subrequest gibi başlıkları engelle (varsayılan kapalı; önünüzdeki sunucu bunları kendisi ekliyorsa açmayın)")
    ap.add_argument("--wp-kullanici-gizle", action="store_true", help="WordPress kullanıcı adlarının ?author=1 ve /wp-json/wp/v2/users ile toplanmasını engelle (varsayılan kapalı)")
    ap.add_argument("--yetki-alani-engelle", action="store_true", help="Formda/JSON'da role=admin, is_admin=true gibi alanları engelle (varsayılan kapalı; yönetim panelini muaf tutun: --muaf '/yonetim=yetki')")
    ap.add_argument("--giris-koruma-yok", action="store_true", help="Giriş sayfası korumasını kapat")
    ap.add_argument("--dagitik-yok", action="store_true", help="Dağıtık brute-force/credential-stuffing tespitini kapat")
    ap.add_argument("--dagitik-esik", type=int, default=50, help="Hassas uca kaç FARKLI IP başarısız giriş yaparsa dağıtık saldırı uyarısı")
    ap.add_argument("--dagitik-pencere", type=int, default=300, help="Dağıtık brute-force penceresi (saniye)")
    ap.add_argument("--geoip-dosyasi", default=None, help="Ülke-IP veritabanı (CSV: CIDR,ÜLKE). IP2Location LITE / GeoLite2")
    ap.add_argument("--geoip-engelle", default="", help="Engellenecek ülke kodları (virgülle; ör. RU,CN,KP)")
    ap.add_argument("--geoip-izin", default="", help="YALNIZCA izin verilecek ülke kodları (verilirse diğer tüm ülkeler engellenir)")
    ap.add_argument("--izinli-host", default="", help="İzin verilen Host başlıkları (virgülle; verilirse başka Host reddedilir — cache-poisoning koruması)")
    ap.add_argument("--maks-baslik-sayisi", type=int, default=60, help="Bir istekte izin verilen azami başlık sayısı")
    ap.add_argument("--kural-dosyasi", default=None, help="Özel kural dosyası (JSON: [{\"ad\":..., \"desen\":regex}]) — sanal yama, kod düzenlemeden kural ekleme. Premium kural kitabı da bununla yüklenir")
    ap.add_argument("--kotu-yol-dosyasi", default=None, help="Ek bilinen-kötü-yol listesi (satır başına bir yol; SecLists/nuclei vb.). O(1) yüklenir, performansı etkilemez")
    a = ap.parse_args()
    if a.csp_guclu and a.csp_ekle:
        ap.error("--csp-guclu ile --csp-ekle birlikte kullanılamaz")
    if a.csp_izin and not a.csp_guclu:
        ap.error("--csp-izin yalnızca --csp-guclu ile kullanılır")
    if (a.csp_rapor_modu or a.csp_rapor_uri) and not (a.csp_guclu or a.csp_ekle):
        ap.error("--csp-rapor-modu / --csp-rapor-uri için --csp-guclu ya da --csp-ekle gerekir")
    if a.csp_ekle and not (a.csp_ekle.isascii() and a.csp_ekle.isprintable()):
        ap.error("--csp-ekle tek satır ve yalnızca ASCII karakter olmalı")
    if a.csp_rapor_uri and not re.match(r"(?:https?:/)?/[!-~]+\Z", a.csp_rapor_uri) or re.search("[;,]", a.csp_rapor_uri):
        ap.error("--csp-rapor-uri geçersiz: https://... biçiminde, boşluk ; ve , içermeyen bir adres verin")
    global _OZEL_KURALLAR, KUTUPHANE_UA_ENGELLE
    KUTUPHANE_UA_ENGELLE = a.kutuphane_ua_engelle
    _OZEL_KURALLAR = ozel_kurallari_yukle(getattr(a, "kural_dosyasi", None))
    if _OZEL_KURALLAR:
        print(f"Özel kural yüklendi: {len(_OZEL_KURALLAR)} kural")

    if a.ozet:
        ozet_goster(a.olay_dosyasi)
        return

    if not a.honeypot_yok and a.honeypot_robots_dosyasi:
        if robots_tuzagini_ekle(a.honeypot_robots_dosyasi, a.honeypot_yol):
            print(f"[Honeypot] Tuzak yolu robots.txt'e eklendi: {a.honeypot_robots_dosyasi}")

    if a.proxy_modu:
        proxy_ana_dongu(a)
        return

    yol, kaynak = log_dosyasi_bul(a.log_dosyasi)
    if not yol:
        print(f"HATA: {kaynak}")
        print("Log dosyasının tam yolunu --log-dosyasi ile verin.")
        sys.exit(1)

    print("=" * 60)
    print("  HYDROGENWAF - Log tabanlı pasif WAF/IDS")
    print("=" * 60)
    print(f"İzlenen log: {yol}  ({kaynak})")
    print(f"Mod: {'GERÇEK ENGELLEME' if a.gercek_uygula else 'KURU ÇALIŞTIRMA (iptables çalıştırılmayacak)'}")
    print(f"Taban engelleme süresi: {a.sure} saniye"
          f"{' (artan ceza AKTİF)' if not a.artan_ceza_yok else ''}")
    print("Durdurmak için Ctrl+C\n")

    beyaz = set(x.strip() for x in a.beyaz_liste.split(",") if x.strip())
    yasak = YasakYoneticisi(a.durum_dosyasi, beyaz, a.sure, a.gercek_uygula,
                             artan_ceza=not a.artan_ceza_yok, maks_sure_sn=a.maks_sure,
                             telegram_token=a.telegram_token, telegram_chat=a.telegram_chat,
                             korunan_aglar=GuvenilirAglar(
                                 [x for x in a.guvenilir_ag.split(",") if x.strip()], a.guvenilir_ag_sadece).aglar)
    yasak.duvari_geri_yukle()
    genel_oran = OranSiniri(a.genel_esik, a.genel_pencere)
    tarama_oran = OranSiniri(a.tarama_esik, a.tarama_pencere)
    brute_oran = OranSiniri(a.brute_esik, a.brute_pencere)
    ua_rotasyon = CesitlilikSiniri(a.ua_rotasyon_esik, a.ua_rotasyon_pencere)
    yol_patlama = CesitlilikSiniri(a.yol_patlama_esik, a.yol_patlama_pencere)
    bot_dogrulayici = BotDogrulayici()
    # Zamanlama düzenliliği ZAYIF bir sinyaldir (izleme servisleri de düzenlidir); log modunda
    # tek başına yasak sebebi yapılmaz, proxy modunda diğer sinyallerle puanlanır.
    statik_oran = OranSiniri(a.genel_esik * 10, a.genel_pencere)
    ek_kotu_yollar = kotu_yol_dosyasi_yukle(a.kotu_yol_dosyasi)
    anomali = None if a.anomali_yok else AnomaliDedektoru(a.anomali_isinma, a.anomali_esik, a.anomali_dosyasi)

    durdu = {"deger": False}
    def durdur(sig, frame):
        durdu["deger"] = True
    signal.signal(signal.SIGINT, durdur)
    signal.signal(signal.SIGTERM, durdur)
    durdu_kontrolu = lambda: durdu["deger"]

    if not a.istihbarat_yok:
        istihbarat = istihbarat_kur(a, log_fn=print)
        istihbarat.periyodik_baslat(a.istihbarat_araligi, durdu_kontrolu)
    else:
        istihbarat = None

    if not a.baglanti_izleme_yok:
        def baglanti_geri_cagri(ip, n):
            if ip is None:
                print("[Bağlantı İzleme] 'ss' komutu bulunamadı, bu kontrol atlanıyor "
                      "(Termux: pkg install iproute2)")
                return
            olay_yaz(a.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                       "ip": ip, "sebep": f"{n} eşzamanlı bağlantı (Slowloris/DoS şüphesi)"})
            yasak.yasakla(ip, f"{n} eşzamanlı bağlantı (Slowloris/bağlantı-tüketme DoS şüphesi)")
        baglanti_izleyici_baslat(a.baglanti_esik, a.baglanti_araligi, baglanti_geri_cagri, durdu_kontrolu)

    giris_yollari = giris_yollari_derle(a.giris_yolu)
    def giris_adresi_mi(y):
        p = yol_normalize(y)
        return bool(GIRIS_OTO_RX.search(p)) or any(rx.match(p) for rx in giris_yollari)

    def satir_isle(satir):
        d = satiri_ayristir(satir)
        if not d:
            return
        ip, simdi = d["ip"], time.time()
        sebep = None
        statik = statik_mi(d["yol"])

        # EN YÜKSEK ÖNCELİK: bal küpü (honeypot) tuzağı. Meşru hiç kimse buraya girmez.
        if not a.honeypot_yok and honeypot_tetiklendi_mi(d["yol"], a.honeypot_yol):
            olay_yaz(a.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                       "ip": ip, "sebep": "Honeypot tuzağına girdi", "yol": d["yol"]})
            yasak.yasakla(ip, f"Bal küpü (honeypot) tuzağına girdi: {d['yol']} (neredeyse kesin kötü niyetli)")
            return

        # Bilinen kötü/exploit yolu (O(1) set araması)
        if kotu_yol_mu(d["yol"], ek_kotu_yollar):
            olay_yaz(a.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                       "ip": ip, "sebep": f"Bilinen kötü/exploit yolu: {d['yol'][:120]}", "yol": d["yol"]})
            yasak.yasakla(ip, f"Bilinen kötü/exploit yolu: {d['yol'][:120]}")
            return

        # Önce: gerçekten doğrulanmış arama motoru botu mu? Öyleyse HİÇBİR kurala takılmadan geç.
        if not a.bot_dogrulama_yok:
            durum, bot_adi = bot_dogrulayici.kontrol_et(ip, d["ua"])
            if durum == "guvenilir":
                return
            if durum == "sahte":
                sebep = f"UA '{bot_adi}' iddia ediyor ama ters/ileri DNS doğrulaması BAŞARISIZ (sahte arama motoru botu)"

        if sebep:
            pass
        elif istihbarat is not None and istihbarat.kotu_mu(ip):
            sebep = "IP, herkese açık tehdit istihbaratı listesinde (Spamhaus DROP / blocklist.de)"
        elif (m := ua_supheli_mi(d["ua"])):
            sebep = f"Şüpheli User-Agent: {m} (UA='{d['ua'][:60]}')"
        elif (m := crlf_enjeksiyonu_mi(d["istek"]) or metin_supheli_mi(d["istek"], True)
              or arguman_bazli_denetim(_sorgu_ciftleri(d["istek"]), "Sorgu parametresi")):
            sebep = f"{m} → {d['istek'][:120]}"
        elif (m := ekstra_kontroller(d["istek"], d["yontem"])):
            sebep = m
        elif d["durum"] == 404 and tarama_oran.kontrol_et(ip, simdi):
            sebep = f"{a.tarama_esik}+ adet 404 / {a.tarama_pencere}sn (dizin/dosya tarama davranışı)"
        elif not a.ua_rotasyon_yok and ua_rotasyon.kontrol_et(ip, d["ua"], simdi):
            sebep = f"{a.ua_rotasyon_esik}+ farklı User-Agent / {a.ua_rotasyon_pencere}sn (proxy/botnet rotasyonu şüphesi)"
        elif not a.yol_patlama_yok and not statik and yol_patlama.kontrol_et(ip, d["yol"].split("?")[0], simdi):
            sebep = f"{a.yol_patlama_esik}+ farklı yol / {a.yol_patlama_pencere}sn (içerik kazıma/keşif davranışı)"
        elif (d["yontem"] == "POST" and (HASSAS_UC_RX.search(d["yol"]) or (d["durum"] in (401, 403, 422)
              and giris_adresi_mi(d["yol"]))) and brute_oran.kontrol_et(ip, simdi)):
            sebep = f"Hassas uca ({d['yol']}) {a.brute_esik}+ POST / {a.brute_pencere}sn (brute-force şüphesi)"
        elif (not a.referer_zorunlu_yok and HASSAS_UC_RX.search(d["yol"]) and d["yontem"] == "POST"
              and d.get("referer", "-") == "-"):
            # DÜRÜST NOT: Log modunda Host başlığı loglanmadığı için yalnızca Referer'ın VAR
            # olup olmadığına bakılır (proxy modundaki tam host-eşleşmesi burada yapılamaz).
            sebep = f"Hassas uca ({d['yol']}) Referer'sız POST (formu atlayıp doğrudan saldırı şüphesi)"
        elif (statik_oran if statik else genel_oran).kontrol_et(ip, simdi):
            sebep = f"{a.genel_esik}+ istek / {a.genel_pencere}sn (genel oran sınırı aşıldı)"
        elif not a.referrer_spam_yok and referrer_spam_mi(d["referer"]):
            sebep = f"Bilinen spam-referrer trafiği (analitik/istatistik kirletme amaçlı, referrer='{d['referer'][:80]}')"

        if sebep:
            olay_yaz(a.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"),
                                       "ip": ip, "sebep": sebep, "yol": d["yol"], "ua": d["ua"]})
            yasak.yasakla(ip, sebep)
        elif anomali is not None:
            hedef = d["istek"].partition(" ")[2].rsplit(" HTTP/", 1)[0]
            a_deger = anomali_degerleri(hedef)
            a_puan, a_neden = anomali.puanla(a_deger)
            if a_puan >= anomali.esik:  # log modunda yalnızca kayıt, yasak yok
                olay_yaz(a.olay_dosyasi, {"zaman": datetime.datetime.now().isoformat(timespec="seconds"), "ip": ip,
                                           "sebep": f"Anomali (puan {a_puan:.1f}, yalnızca kayıt) → {a_neden}", "yol": hedef})
            elif 0 < d["durum"] < 400:
                anomali.ogren(a_deger)

    # Ayrı iş parçacığı: site sessizken de süresi dolan yasaklar kalkar
    bakim_baslat(yasak, [genel_oran, statik_oran, tarama_oran, brute_oran, ua_rotasyon, yol_patlama, bot_dogrulayici])

    try:
        canli_izle(yol, satir_isle, durdu_kontrolu)
    except KeyboardInterrupt:
        pass
    print("\nHydrogenWAF durduruldu.")

if __name__ == "__main__":
    main()
