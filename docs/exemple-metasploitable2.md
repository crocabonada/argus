# Informe de recon — 192.168.77.20

Data: 2026-12-30T18:28:08Z · Abast: active

## Resum
S'ha realitzat un reconeixement actiu sobre l'objectiu 192.168.77.20, identificant múltiples ports oberts i serveis amb versions potencialment vulnerables. Entre les troballes més crítiques destquen una consola remota sense autenticació al port 1524 i serveis d'accés remot antics i sense xifrar com Telnet i els protocols r*. També s'han detectat bases de dades, servidors web i panells de gestió exposats directament a la xarxa. Aquesta combinació de fallades suposa un risc elevat de compromissori total del sistema.

## Troballes
| Severitat | Troballa | Evidència | Per què importa |
|---|---|---|---|
| high | Consola remota oberta | 1524/tcp Metasploitable root shell | Dona accés al sistema sense autenticació. |
| medium | Telnet actiu | 23/tcp Linux telnetd | Les credencials viatgen sense xifrar. |
| medium | Accés remot antic sense xifrar | 512/tcp netkit-rsh rexecd · 513/tcp OpenBSD or Solaris rlogind · 514/tcp Netkit rshd | Els serveis r* confien en l'adreça d'origen i no xifren. |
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
| 1 | port_scan | {"abast": "habituals"} | IA | Iniciar el reconeixement de l'objectiu cercant ports TCP oberts. |
| 2 | service_scan | {"ports": [21, 22, 23, 25, 53, 80, 111, 139, 445, 512, 513, 514, 1099, 1524, 2049, 2121, 3306, 5432, 5900, 6000, 6667, 8009, 8180]} | IA | Identificar els serveis i versions exactes de tots els ports oberts trobats en l'escaneig anterior. |
| 3 | http_port | {"port": 80, "scheme": "http"} | IA | Analitzar el servei web HTTP al port 80 per obtenir informació sobre l'aplicació i les capçaleres. |
| 4 | http_port | {"port": 8180, "scheme": "http"} | IA | Analitzar el servei web HTTP de l'Apache Tomcat al port 8180 per obtenir informació sobre aplicacions desplegades. |
| 5 | port_scan | {"abast": "tots"} | regla | Pas obligatori abans d'acabar |
| 6 | service_scan | {"ports": [3632, 6697, 8787, 38730, 56367, 58383, 60702]} | IA | Identificar els serveis i versions dels ports nous trobats a l'escaneig complet de ports. |
| 7 | http_port | {"port": 8009, "scheme": "http"} | IA | Comprovar el servei AJP a través del port 8009 per obtenir més detalls web. |
| 8 | http_port | {"port": 8787, "scheme": "http"} | IA | Verificar si el servei Ruby DRb al port 8787 ofereix una interfície HTTP accessible. |

## No s'ha pogut comprovar
- http_port: ToolError: sense resposta HTTP a http://192.168.77.20:8009/
- http_port: ToolError: sense resposta HTTP a http://192.168.77.20:8787/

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
      "tls": false,
      "confirmed": true
    },
    {
      "port": 22,
      "proto": "tcp",
      "service": "ssh",
      "version": "OpenSSH 4.7p1 Debian 8ubuntu1",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 23,
      "proto": "tcp",
      "service": "telnet",
      "version": "Linux telnetd",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 25,
      "proto": "tcp",
      "service": "smtp",
      "version": "Postfix smtpd",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 53,
      "proto": "tcp",
      "service": "domain",
      "version": "ISC BIND 9.4.2",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 80,
      "proto": "tcp",
      "service": "http",
      "version": "Apache httpd 2.2.8",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 111,
      "proto": "tcp",
      "service": "rpcbind",
      "version": "2",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 139,
      "proto": "tcp",
      "service": "netbios-ssn",
      "version": "Samba smbd 3.X - 4.X",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 445,
      "proto": "tcp",
      "service": "netbios-ssn",
      "version": "Samba smbd 3.X - 4.X",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 512,
      "proto": "tcp",
      "service": "exec",
      "version": "netkit-rsh rexecd",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 513,
      "proto": "tcp",
      "service": "login",
      "version": "OpenBSD or Solaris rlogind",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 514,
      "proto": "tcp",
      "service": "shell",
      "version": "Netkit rshd",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 1099,
      "proto": "tcp",
      "service": "java-rmi",
      "version": "GNU Classpath grmiregistry",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 1524,
      "proto": "tcp",
      "service": "bindshell",
      "version": "Metasploitable root shell",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 2049,
      "proto": "tcp",
      "service": "nfs",
      "version": "2-4",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 2121,
      "proto": "tcp",
      "service": "ftp",
      "version": "ProFTPD 1.3.1",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 3306,
      "proto": "tcp",
      "service": "mysql",
      "version": "MySQL 5.0.51a-3ubuntu5",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 5432,
      "proto": "tcp",
      "service": "postgresql",
      "version": "PostgreSQL DB 8.3.0 - 8.3.7",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 5900,
      "proto": "tcp",
      "service": "vnc",
      "version": "VNC",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 6000,
      "proto": "tcp",
      "service": "X11",
      "version": "",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 6667,
      "proto": "tcp",
      "service": "irc",
      "version": "UnrealIRCd",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 8009,
      "proto": "tcp",
      "service": "ajp13",
      "version": "Apache Jserv",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 8180,
      "proto": "tcp",
      "service": "http",
      "version": "Apache Tomcat/Coyote JSP engine 1.1",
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
      "tls": false,
      "confirmed": true
    },
    {
      "port": 6697,
      "proto": "tcp",
      "service": "irc",
      "version": "UnrealIRCd",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 8787,
      "proto": "tcp",
      "service": "drb",
      "version": "Ruby DRb RMI",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 38730,
      "proto": "tcp",
      "service": "mountd",
      "version": "1-3",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 56367,
      "proto": "tcp",
      "service": "status",
      "version": "1",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 58383,
      "proto": "tcp",
      "service": "java-rmi",
      "version": "GNU Classpath grmiregistry",
      "tls": false,
      "confirmed": true
    },
    {
      "port": 60702,
      "proto": "tcp",
      "service": "nlockmgr",
      "version": "1-4",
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
  "tool_error": "ToolError: sense resposta HTTP a http://192.168.77.20:8009/"
}
```

### http_port
```json
{
  "tool": "http_port",
  "target": "192.168.77.20",
  "tool_error": "ToolError: sense resposta HTTP a http://192.168.77.20:8787/"
}
```

## Propers passos
- Verificar i explotar de manera controlada la shell remota oberta al port 1524 per confirmar l'accés a nivell de root.
- Analitzar les versions obsoletes de programari detectades (com vsftpd 2.3.4, distccd v1 o Apache Tomcat) per identificar possibles vulnerabilitats de tipus RCE o escalada de privilegis.
- Avaluar els serveis d'accés no xifrat (Telnet, FTP, rexecd, rlogind) per comprovar si permeten la captura de credencials al trànsit de la xarxa.
- Comprovar l'accessibilitat i possibles configuracions per defecte o vulnerabilitats d'injecció i accés en els serveis de base de dades (MySQL i PostgreSQL).
- Realitzar una auditoria de seguretat web sobre les aplicacions desplegades als ports 80 i 8180 per detectar fallades d'injecció, execució de codi o gestió incorrecta de sessions.
