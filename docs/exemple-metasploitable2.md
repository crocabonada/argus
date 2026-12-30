# Informe de recon — 192.168.77.20

Data: 2026-12-30T18:46:19Z · Abast: active

## Resum
L'anàlisi de reconeixement actiu de l'objectiu 192.168.77.20 ha revelat una gran quantitat de ports oberts i serveis amb vulnerabilitats crítiques i altes, com ara una consola remota sense autenticació al port 1524 i un servei distccd vulnerable al port 3632. També s'han identificat múltiples serveis obsolets amb CVEs coneguts (com vsftpd, OpenSSH, BIND i Apache) i diversos canals de comunicació sense xifrar com Telnet i FTP. Aquesta combinació de vectors d'atac permetria a un actor maliciós comprometre el sistema de manera directa i ràpida.

## Troballes
| Severitat | Troballa | Evidència | Per què importa |
|---|---|---|---|
| high | Consola remota oberta | 1524/tcp Metasploitable root shell | Dona accés al sistema sense autenticació. |
| high | distcc accessible | 3632/tcp distccd v1 | Permet executar ordres a qui hi arribi si no es limita l'accés. |
| high | Versió amb vulnerabilitats conegudes | 21/tcp vsftpd 2.3.4: CVE-2011-2523 (10.0), CVE-2021-3618 (7.4), CVE-2015-1419 (5.0) · 22/tcp OpenSSH 4.7p1 Debian 8ubuntu1: CVE-2010-4478 (9.8), CVE-2016-1908 (9.8), CVE-2023-38408 (9.8) i 58 més · 53/tcp ISC BIND 9.4.2: CVE-2015-5477 (7.8, explotada), CVE-2021-25216 (9.8), CVE-2016-1286 (8.6) i 47 més · 80/tcp Apache httpd 2.2.8: CVE-2021-40438 (9.0, explotada), CVE-2009-3555 (9.8), CVE-2017-3167 (9.8) i 81 més · 2121/tcp ProFTPD 1.3.1: CVE-2019-12815 (9.8), CVE-2011-4130 (9.0), CVE-2026-63090 (8.8) i 24 més | Cal confirmar-ho: la distribució pot haver-les corregit sense canviar el número de versió. |
| medium | Telnet actiu | 23/tcp Linux telnetd | Les credencials viatgen sense xifrar. |
| medium | Accés remot antic sense xifrar | 512/tcp netkit-rsh rexecd · 513/tcp OpenBSD or Solaris rlogind · 514/tcp Netkit rshd | Els serveis r* confien en l'adreça d'origen i no xifren. |
| medium | Ruby DRb accessible | 8787/tcp Ruby DRb RMI | Sovint permet executar codi si no es limita l'accés. |
| medium | Versió amb vulnerabilitats conegudes | 3306/tcp MySQL 5.0.51a-3ubuntu5: CVE-2009-2446 (8.5), CVE-2016-3440 (7.7), CVE-2009-4484 (7.5) i 188 més | Cal confirmar-ho: la distribució pot haver-les corregit sense canviar el número de versió. |
| low | FTP sense xifrar | 21/tcp vsftpd 2.3.4 · 2121/tcp ProFTPD 1.3.1 | Les credencials poden viatjar sense xifrar. |
| low | Base de dades accessible per xarxa | 3306/tcp MySQL 5.0.51a-3ubuntu5 · 5432/tcp PostgreSQL DB 8.3.0 - 8.3.7 | Hauria d'acceptar només connexions internes. |
| low | VNC accessible per xarxa | 5900/tcp VNC | Escriptori remot exposat. |
| low | Sense protecció contra clickjacking | http://192.168.77.20:80/ · http://192.168.77.20:8180/ | Falten X-Frame-Options i CSP frame-ancestors. |
| info | Falta Content-Security-Policy | http://192.168.77.20:80/ · http://192.168.77.20:8180/ | Manca una capa de defensa addicional contra XSS. |
| info | Versió de programari exposada | Server: Apache/2.2.8 (Ubuntu) DAV/2 · X-Powered-By: PHP/5.2.4-2ubuntu5.10 · Server: Apache-Coyote/1.1 | Facilita buscar vulnerabilitats conegudes d'aquesta versió. |

## Serveis
| Port | Servei | Versió |
|---|---|---|
| 21/tcp | ftp | vsftpd 2.3.4 |
| 22/tcp | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 |
| 23/tcp | telnet | Linux telnetd |
| 25/tcp | smtp | Postfix smtpd |
| 53/tcp | domain | ISC BIND 9.4.2 |
| 80/tcp | http | Apache httpd 2.2.8 |
| 111/tcp | rpcbind | 2 |
| 139/tcp | netbios-ssn | Samba smbd 3.X - 4.X |
| 445/tcp | netbios-ssn | Samba smbd 3.X - 4.X |
| 512/tcp | exec | netkit-rsh rexecd |
| 513/tcp | login | OpenBSD or Solaris rlogind |
| 514/tcp | shell | Netkit rshd |
| 1099/tcp | java-rmi | GNU Classpath grmiregistry |
| 1524/tcp | bindshell | Metasploitable root shell |
| 2049/tcp | nfs | 2-4 |
| 2121/tcp | ftp | ProFTPD 1.3.1 |
| 3306/tcp | mysql | MySQL 5.0.51a-3ubuntu5 |
| 3632/tcp | distccd | distccd v1 |
| 5432/tcp | postgresql | PostgreSQL DB 8.3.0 - 8.3.7 |
| 5900/tcp | vnc | VNC |
| 6000/tcp | X11 |  |
| 6667/tcp | irc | UnrealIRCd |
| 6697/tcp | irc | UnrealIRCd |
| 8009/tcp | ajp13 | Apache Jserv |
| 8180/tcp | http | Apache Tomcat/Coyote JSP engine 1.1 |
| 8787/tcp | drb | Ruby DRb RMI |
| 38730/tcp | mountd | 1-3 |
| 56367/tcp | status | 1 |
| 58383/tcp | java-rmi | GNU Classpath grmiregistry |
| 60702/tcp | nlockmgr | 1-4 |

## Webs visitades
| Adreça | Estat | Acaba a | Títol |
|---|---|---|---|
| http://192.168.77.20:80/ | 200 | http://192.168.77.20:80/ | Metasploitable2 - Linux |
| http://192.168.77.20:8180/ | 200 | http://192.168.77.20:8180/ | Apache Tomcat/5.5 |

## Camí seguit
| Pas | Eina | Paràmetres | Qui ho decideix | Motiu |
|---|---|---|---|---|
| 1 | port_scan | {"abast": "habituals"} | IA | Iniciar el reconeixement cercant ports TCP oberts a l'objectiu autoritzat. |
| 2 | service_scan | {"ports": [21, 22, 23, 25, 53, 80, 111, 139, 445, 512, 513, 514, 1099, 1524, 2049, 2121, 3306, 5432, 5900, 6000, 6667, 8009, 8180]} | IA | Identificar els serveis i versions exactes dels nombrosos ports oberts trobats en l'escaneig d'amplitud habitual. |
| 3 | http_port | {"port": 80, "scheme": "http"} | IA | Obtenir les capçaleres i el títol de la web del port 80 per analitzar l'aplicació web d'Apache. |
| 4 | http_port | {"port": 8180, "scheme": "http"} | IA | Analitzar el servei web d'Apache Tomcat executant-se al port 8180 per obtenir informació i capçaleres. |
| 5 | port_scan | {"abast": "tots"} | regla | Pas obligatori abans d'acabar |
| 6 | service_scan | {"ports": [3632, 6697, 8787, 38730, 56367, 58383, 60702]} | IA | Identificar els serveis i versions dels ports recentment descoberts en l'escaneig complet. |
| 7 | cve_lookup | {} | regla | Buscar vulnerabilitats conegudes de les versions trobades |

## No s'ha pogut comprovar
- cve_lookup  (22/tcp OpenSSH 4.7p1 Debian 8ubuntu1, només amb un altre sistema o programa concret): CVE-2026-123158, CVE-2010-4755
- cve_lookup  (53/tcp ISC BIND 9.4.2, només amb un altre sistema o programa concret): CVE-2008-0122
- cve_lookup  (80/tcp Apache httpd 2.2.8, només amb un altre sistema o programa concret): CVE-2010-0425, CVE-2024-40898, CVE-2022-28330
- cve_lookup  (3306/tcp MySQL 5.0.51a-3ubuntu5, només amb un altre sistema o programa concret): CVE-2017-15945
- cve_lookup  (8180/tcp Apache Tomcat/Coyote JSP engine 1.1): la NVD no té cap producte 'coyote_http_connector'
- cve_lookup  (sense versió exacta): 23/tcp Linux telnetd · 25/tcp Postfix smtpd · 111/tcp 2 · 139/tcp Samba smbd 3.X - 4.X · 445/tcp Samba smbd 3.X - 4.X · 512/tcp netkit-rsh rexecd · 513/tcp OpenBSD or Solaris rlogind · 514/tcp Netkit rshd · 1099/tcp GNU Classpath grmiregistry · 1524/tcp Metasploitable root shell · 2049/tcp 2-4 · 5432/tcp PostgreSQL DB 8.3.0 - 8.3.7 · 5900/tcp VNC · 6000/tcp X11 · 6667/tcp UnrealIRCd · 8009/tcp Apache Jserv · 3632/tcp distccd v1 · 6697/tcp UnrealIRCd · 8787/tcp Ruby DRb RMI · 38730/tcp 1-3 · 56367/tcp 1 · 58383/tcp GNU Classpath grmiregistry · 60702/tcp 1-4

## Dades recollides
### port_scan
```json
{
  "tool": "port_scan",
  "target": "192.168.77.20",
  "abast": "habituals",
  "open_ports": [
    21,
    22,
    23,
    25,
    53,
    80,
    111,
    139,
    445,
    512,
    513,
    514,
    1099,
    1524,
    2049,
    2121,
    3306,
    5432,
    5900,
    6000,
    6667,
    8009,
    8180
  ]
}
```

### service_scan
```json
{
  "tool": "service_scan",
  "target": "192.168.77.20",
  "ports": [
    21,
    22,
    23,
    25,
    53,
    80,
    111,
    139,
    445,
    512,
    513,
    514,
    1099,
    1524,
    2049,
    2121,
    3306,
    5432,
    5900,
    6000,
    6667,
    8009,
    8180
  ],
  "services": [
    {
      "port": 21,
      "proto": "tcp",
      "service": "ftp",
      "version": "vsftpd 2.3.4",
      "cpe": "cpe:/a:vsftpd:vsftpd:2.3.4",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 22,
      "proto": "tcp",
      "service": "ssh",
      "version": "OpenSSH 4.7p1 Debian 8ubuntu1",
      "cpe": "cpe:/a:openbsd:openssh:4.7p1",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 23,
      "proto": "tcp",
      "service": "telnet",
      "version": "Linux telnetd",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 25,
      "proto": "tcp",
      "service": "smtp",
      "version": "Postfix smtpd",
      "cpe": "cpe:/a:postfix:postfix",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 53,
      "proto": "tcp",
      "service": "domain",
      "version": "ISC BIND 9.4.2",
      "cpe": "cpe:/a:isc:bind:9.4.2",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 80,
      "proto": "tcp",
      "service": "http",
      "version": "Apache httpd 2.2.8",
      "cpe": "cpe:/a:apache:http_server:2.2.8",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 111,
      "proto": "tcp",
      "service": "rpcbind",
      "version": "2",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 139,
      "proto": "tcp",
      "service": "netbios-ssn",
      "version": "Samba smbd 3.X - 4.X",
      "cpe": "cpe:/a:samba:samba",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 445,
      "proto": "tcp",
      "service": "netbios-ssn",
      "version": "Samba smbd 3.X - 4.X",
      "cpe": "cpe:/a:samba:samba",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 512,
      "proto": "tcp",
      "service": "exec",
      "version": "netkit-rsh rexecd",
      "cpe": "cpe:/a:netkit:netkit",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 513,
      "proto": "tcp",
      "service": "login",
      "version": "OpenBSD or Solaris rlogind",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 514,
      "proto": "tcp",
      "service": "shell",
      "version": "Netkit rshd",
      "cpe": "cpe:/a:netkit:netkit_rsh",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 1099,
      "proto": "tcp",
      "service": "java-rmi",
      "version": "GNU Classpath grmiregistry",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 1524,
      "proto": "tcp",
      "service": "bindshell",
      "version": "Metasploitable root shell",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 2049,
      "proto": "tcp",
      "service": "nfs",
      "version": "2-4",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 2121,
      "proto": "tcp",
      "service": "ftp",
      "version": "ProFTPD 1.3.1",
      "cpe": "cpe:/a:proftpd:proftpd:1.3.1",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 3306,
      "proto": "tcp",
      "service": "mysql",
      "version": "MySQL 5.0.51a-3ubuntu5",
      "cpe": "cpe:/a:mysql:mysql:5.0.51a-3ubuntu5",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 5432,
      "proto": "tcp",
      "service": "postgresql",
      "version": "PostgreSQL DB 8.3.0 - 8.3.7",
      "cpe": "cpe:/a:postgresql:postgresql:8.3",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 5900,
      "proto": "tcp",
      "service": "vnc",
      "version": "VNC",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 6000,
      "proto": "tcp",
      "service": "X11",
      "version": "",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 6667,
      "proto": "tcp",
      "service": "irc",
      "version": "UnrealIRCd",
      "cpe": "cpe:/a:unrealircd:unrealircd",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 8009,
      "proto": "tcp",
      "service": "ajp13",
      "version": "Apache Jserv",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 8180,
      "proto": "tcp",
      "service": "http",
      "version": "Apache Tomcat/Coyote JSP engine 1.1",
      "cpe": "cpe:/a:apache:coyote_http_connector:1.1",
      "tls": false,
      "confirmed": true
    }
  ]
}
```

### http_port
```json
{
  "tool": "http_port",
  "target": "192.168.77.20",
  "port": 80,
  "url": "http://192.168.77.20:80/",
  "redirect": null,
  "errors": {},
  "status": 200,
  "headers": {
    "Server": "Apache/2.2.8 (Ubuntu) DAV/2",
    "X-Powered-By": "PHP/5.2.4-2ubuntu5.10"
  },
  "title": "Metasploitable2 - Linux"
}
```

### http_port
```json
{
  "tool": "http_port",
  "target": "192.168.77.20",
  "port": 8180,
  "url": "http://192.168.77.20:8180/",
  "redirect": null,
  "errors": {},
  "status": 200,
  "headers": {
    "Server": "Apache-Coyote/1.1"
  },
  "title": "Apache Tomcat/5.5"
}
```

### port_scan
```json
{
  "tool": "port_scan",
  "target": "192.168.77.20",
  "abast": "tots",
  "open_ports": [
    21,
    22,
    23,
    25,
    53,
    80,
    111,
    139,
    445,
    512,
    513,
    514,
    1099,
    1524,
    2049,
    2121,
    3306,
    3632,
    5432,
    5900,
    6000,
    6667,
    6697,
    8009,
    8180,
    8787,
    38730,
    56367,
    58383,
    60702
  ]
}
```

### service_scan
```json
{
  "tool": "service_scan",
  "target": "192.168.77.20",
  "ports": [
    3632,
    6697,
    8787,
    38730,
    56367,
    58383,
    60702
  ],
  "services": [
    {
      "port": 3632,
      "proto": "tcp",
      "service": "distccd",
      "version": "distccd v1",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 6697,
      "proto": "tcp",
      "service": "irc",
      "version": "UnrealIRCd",
      "cpe": "cpe:/a:unrealircd:unrealircd",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 8787,
      "proto": "tcp",
      "service": "drb",
      "version": "Ruby DRb RMI",
      "cpe": "cpe:/a:ruby-lang:ruby:1.8",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 38730,
      "proto": "tcp",
      "service": "mountd",
      "version": "1-3",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 56367,
      "proto": "tcp",
      "service": "status",
      "version": "1",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 58383,
      "proto": "tcp",
      "service": "java-rmi",
      "version": "GNU Classpath grmiregistry",
      "cpe": null,
      "tls": false,
      "confirmed": true
    },
    {
      "port": 60702,
      "proto": "tcp",
      "service": "nlockmgr",
      "version": "1-4",
      "cpe": null,
      "tls": false,
      "confirmed": true
    }
  ]
}
```

### cve_lookup
```json
{
  "tool": "cve_lookup",
  "results": [
    {
      "service": "21/tcp vsftpd 2.3.4",
      "product": "vsftpd",
      "version": "2.3.4",
      "total": 3,
      "top": [
        {
          "id": "CVE-2011-2523",
          "score": 10.0,
          "exploited": false
        },
        {
          "id": "CVE-2021-3618",
          "score": 7.4,
          "exploited": false
        },
        {
          "id": "CVE-2015-1419",
          "score": 5.0,
          "exploited": false
        }
      ]
    },
    {
      "service": "22/tcp OpenSSH 4.7p1 Debian 8ubuntu1",
      "product": "openssh",
      "version": "4.7p1",
      "total": 61,
      "top": [
        {
          "id": "CVE-2010-4478",
          "score": 9.8,
          "exploited": false
        },
        {
          "id": "CVE-2016-1908",
          "score": 9.8,
          "exploited": false
        },
        {
          "id": "CVE-2023-38408",
          "score": 9.8,
          "exploited": false
        }
      ]
    },
    {
      "service": "53/tcp ISC BIND 9.4.2",
      "product": "bind",
      "version": "9.4.2",
      "total": 50,
      "top": [
        {
          "id": "CVE-2015-5477",
          "score": 7.8,
          "exploited": true
        },
        {
          "id": "CVE-2021-25216",
          "score": 9.8,
          "exploited": false
        },
        {
          "id": "CVE-2016-1286",
          "score": 8.6,
          "exploited": false
        }
      ]
    },
    {
      "service": "80/tcp Apache httpd 2.2.8",
      "product": "http_server",
      "version": "2.2.8",
      "total": 84,
      "top": [
        {
          "id": "CVE-2021-40438",
          "score": 9.0,
          "exploited": true
        },
        {
          "id": "CVE-2009-3555",
          "score": 9.8,
          "exploited": false
        },
        {
          "id": "CVE-2017-3167",
          "score": 9.8,
          "exploited": false
        }
      ]
    },
    {
      "service": "2121/tcp ProFTPD 1.3.1",
      "product": "proftpd",
      "version": "1.3.1",
      "total": 27,
      "top": [
        {
          "id": "CVE-2019-12815",
          "score": 9.8,
          "exploited": false
        },
        {
          "id": "CVE-2011-4130",
          "score": 9.0,
          "exploited": false
        },
        {
          "id": "CVE-2026-63090",
          "score": 8.8,
          "exploited": false
        }
      ]
    },
    {
      "service": "3306/tcp MySQL 5.0.51a-3ubuntu5",
      "product": "mysql",
      "version": "5.0.51a",
      "total": 191,
      "top": [
        {
          "id": "CVE-2009-2446",
          "score": 8.5,
          "exploited": false
        },
        {
          "id": "CVE-2016-3440",
          "score": 7.7,
          "exploited": false
        },
        {
          "id": "CVE-2009-4484",
          "score": 7.5,
          "exploited": false
        }
      ]
    }
  ],
  "errors": {
    "22/tcp OpenSSH 4.7p1 Debian 8ubuntu1, només amb un altre sistema o programa concret": "CVE-2026-123158, CVE-2010-4755",
    "53/tcp ISC BIND 9.4.2, només amb un altre sistema o programa concret": "CVE-2008-0122",
    "80/tcp Apache httpd 2.2.8, només amb un altre sistema o programa concret": "CVE-2010-0425, CVE-2024-40898, CVE-2022-28330",
    "3306/tcp MySQL 5.0.51a-3ubuntu5, només amb un altre sistema o programa concret": "CVE-2017-15945",
    "8180/tcp Apache Tomcat/Coyote JSP engine 1.1": "la NVD no té cap producte 'coyote_http_connector'",
    "sense versió exacta": "23/tcp Linux telnetd · 25/tcp Postfix smtpd · 111/tcp 2 · 139/tcp Samba smbd 3.X - 4.X · 445/tcp Samba smbd 3.X - 4.X · 512/tcp netkit-rsh rexecd · 513/tcp OpenBSD or Solaris rlogind · 514/tcp Netkit rshd · 1099/tcp GNU Classpath grmiregistry · 1524/tcp Metasploitable root shell · 2049/tcp 2-4 · 5432/tcp PostgreSQL DB 8.3.0 - 8.3.7 · 5900/tcp VNC · 6000/tcp X11 · 6667/tcp UnrealIRCd · 8009/tcp Apache Jserv · 3632/tcp distccd v1 · 6697/tcp UnrealIRCd · 8787/tcp Ruby DRb RMI · 38730/tcp 1-3 · 56367/tcp 1 · 58383/tcp GNU Classpath grmiregistry · 60702/tcp 1-4"
  }
}
```

## Propers passos
- Prioritzar l'explotació controlada de les vulnerabilitats d'execució d'ordres remotes trobades als serveis bindshell (1524) i distccd (3632).
- Verificar si les versions de programari detectades amb CVEs (com vsftpd 2.3.4, Apache 2.2.8 i OpenSSH 4.7p1) són realment vulnerables o si incorporen pegats de seguretat de la distribució.
- Avaluar els serveis d'accés remot no xifrats (Telnet, rlogin, rsh) i demanar-ne el tancament o la substitució per alternatives segures com SSH.
- Revisar les regles de tallafocs i la configuració de xarxa per restringir l'accés directe des de l'exterior a les bases de dades (MySQL i PostgreSQL) i als serveis d'escriptori remot (VNC).
- Comprovar els mecanismes d'autenticació dels serveis FTP, SSH i Tomcat per evitar atacs de força bruta.
