## 1. Architecture globale de Nmap

```
┌─────────────────────────────────────────────────────┐
│                   nmap main                         │
│  (parsing args, targets, ports, timing template)    │
└──────────┬──────────────────────────────┬───────────┘
           │                              │
     ┌────▼────┐                  ┌──────▼──────┐
     │  Target │                  │   Timing    │
     │  list   │                  │  controller │
     └────┬────┘                  └──────┬──────┘
           │                              │
     ┌────▼──────────────────────────────▼────┐
     │         Scan engine (per target)       │
     │                                        │
     │   ┌──────────┐    ┌───────────────┐   │
     │   │ Port     │    │  Retransmit   │   │
     │   │ iterator │    │  scheduler    │   │
     │   └────┬─────┘    └───────┬───────┘   │
     │        │                  │            │
     │   ┌────▼──────────────────▼────┐       │
     │   │     Packet I/O layer       │       │
     │   │  (raw socket send/recv)    │       │
     │   └─────────────┬──────────────┘       │
     │                 │                      │
     │   ┌─────────────▼──────────────┐       │
     │   │     State machine per port │       │
     │   │  (open/closed/filtered)    │       │
     │   └────────────────────────────┘       │
     └─────────────────────────────────────────┘
```

Les fichiers source clés dans le repo Nmap (`github.com/nmap/nmap`) :

| Fichier | Rôle |
|---|---|
| `scanengine.cc` | Boucle principale du scan, orchestration |
| `tcp.cc` / `udp.cc` | Logique de scan TCP / UDP |
| `rawpacket.cc` | Création des paquets raw (SYN, ACK, etc.) |
| `socket.cc` | Gestion des sockets raw, bind, options |
| `timing.cc` | Calcul des délais, retransmissions |
| `portlist.cc` | Itération sur les ports |
| `hostdetails.cc` | OS detection, version detection (post-scan) |

---

## 2. Le cœur : raw sockets et création de paquets

### Pourquoi raw ?

Avec `SOCK_STREAM`, tu appelles `connect()` → le kernel fait **tout** le handshake pour toi (SYN, SYN-ACK, ACK, retransmissions). Tu ne contrôles rien.

Avec `SOCK_RAW` + `IPPROTO_TCP`, tu construis **toi-même** le paquet TCP. Tu envoies un SYN, tu attends, tu interprètes la réponse. C'est ça le scan SYN (`-sS`).

```c
// Création du socket raw
int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);

// Option : on veut contrôler l'en-tête IP (source IP, TTL, etc.)
setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));

// Option : ne pas laisser le kernel répondre aux ICMP errors
// (sinon le kernel envoie un RST lui-même, et tu perds la distinction)
struct iphdr *ip = ...;  // tu construis l'en-tête IP toi-même
```

### Construire un paquet SYN à la main

```c
struct iphdr {
    uint8_t  ihl_and_ver;   // 0x45 (IPv4, IHL=5)
    uint8_t  tos;           // 0
    uint16_t tot_len;       // taille totale du paquet
    uint16_t id;            // IP ID (tu le gères pour éviter les collisions)
    uint16_t frag_offset;   // 0 (pas de fragmentation)
    uint8_t  ttl;           // ex: 128
    uint8_t  proto;         // 6 = TCP
    uint16_t checksum;      // calculé par le kernel ou à la main
    uint32_t saddr;         // ton IP (ou spoofée)
    uint32_t daddr;         // IP cible
};

struct tcphdr {
    uint16_t sport;         // port source (aléatoire ou séquentiel)
    uint16_t dport;         // port cible (celui que tu sonde)
    uint32_t seq;           // numéro de séquence (tu le choisis !)
    uint32_t ack;           // 0 pour un SYN pur
    uint8_t  th_len;        // 5 (20 octets, sans options)
    uint8_t_t flags;        // 0x02 = SYN
    uint16_t window;        // ex: 0xFFFF
    uint16_t checksum;      // TCP checksum
    uint16_t urgent;        // 0
};
```

Le paquet que tu envoies pour un **scan SYN** :

```
IP: src=toi, dst=cible, proto=TCP, ttl=128
TCP: sport=random, dport=PORT_CIBLE, seq=RANDOM, flags=SYN (0x02)
```

Tu n'appelles **pas** `connect()`. Tu appelles :

```c
sendto(sock, packet, len, 0, (struct sockaddr*)&target, sizeof(target));
```

### Ce que tu reçois en réponse

| Réponse | Signification | État Nmap |
|---|---|---|
| **SYN-ACK** (flags=0x12) | Port ouvert, handshake en cours | `open` |
| **RST** (flags=0x04) ou **RST+ACK** (0x14) | Port fermé, le kernel dit "non" | `closed` |
| **Silence** (timeout) | Firewall DROP, ou paquet perdu | `filtered` |
| **ICMP Destination Unreachable** (type 3, code 3) | Port fermé (variante) | `closed` |

---

## 3. La machine à états par port

C'est le cœur algorithmique. Chaque port sonde est dans un de ces états :

```
                    ┌─────────────┐
                    │   IDLE      │  (pas encore sondé)
                    └──────┬──────┘
                           │ send SYN
                           ▼
                    ┌─────────────┐
                    │  WAITING    │  (SYN envoyé, on attend)
                    └──────┬──────┘
              ┌────────┬────────┬──────────┐
              │        │        │          │
         SYN-ACK     RST      ICMP       TIMEOUT
              │        │        │          │
              ▼        ▼        ▼          ▼
        ┌────────┐ ┌───────┐ ┌────────┐ ┌─────────┐
        │  OPEN  │ │CLOSED │ │ CLOSED │ │RETRANSMIT│
        └────────┘ └───────┘ └────────┘ │(max N)   │
                                         └────┬────┘
                                              │ encore timeout
                                              ▼
                                        ┌──────────┐
                                        │ FILTERED │
                                        └──────────┘
```

En pseudo-code :

```python
for each port in target_ports:
    state = IDLE
    attempts = 0
    
    while state == IDLE or state == RETRANSMIT:
        send SYN packet to (target_ip, port)
        state = WAITING
        attempts += 1
        
        wait for response (up to timeout T)
        
        if received SYN-ACK:
            state = OPEN
            # optionnel: envoyer ACK pour compléter le handshake
            #           puis RST pour fermer proprement
        elif received RST or ICMP unreachable:
            state = CLOSED
        elif timeout and attempts &lt; MAX_RETRANSMITS:
            state = RETRANSMIT
            # backoff exponentiel: T * 2^(attempts-1)
        elif timeout and attempts &gt;= MAX_RETRANSMITS:
            state = FILTERED
```

**Le point clé** : `closed` et `filtered` se distinguent **uniquement** par la présence ou l'absence d'une réponse. C'est tout. Pas de heuristique, pas de score. RST = closed. Silence après N tentatives = filtered.

---

## 4. Timing et retransmissions

### Le problème

Tu sonde 1000 ports. Tu envoies un SYN par port. Si tu attends la réponse du port 1 avant d'envoyer le port 2, tu es séquentiel et lent. Nmap fait **pipelining** : il envoie les SYN pour les ports 1..N, puis il attend les réponses en parallèle.

### Le timing template

Nmap a 5 templates (`-T0` à `-T4`, par défaut `-T3`) qui définissent :

| Paramètre | Signification |
|---|---|
| `delay` | Délai entre deux paquets envoyés (ex: 50 µs) |
| `timeout` | Temps max pour attendre une réponse avant retransmission |
| `retransmit` | Nombre max de retransmissions |
| `scan_delay` | Pause entre deux cibles |

Exemple `-T3` (default) :
```
delay = 50 µs
timeout = 100 ms (première retransmission)
retransmit = 2 (donc 3 tentatives au total)
```

### Backoff exponentiel

Si tu fais 3 tentatives :
- Tentative 1 : envoi SYN, attend 100 ms
- Tentative 2 : retransmission SYN (même seq), attend 200 ms
- Tentative 3 : retransmission SYN, attend 400 ms
- Après la 3ᵉ timeout → `filtered`

Le **seq number** reste le même entre les retransmissions (c'est un retry TCP standard). Le **sport** peut changer ou non selon la config.

### Congestion

Si tu envoies 1000 SYN en 50 ms d'écart, ça fait 20 000 paquets/s. La plupart des firewalls et serveurs gèrent ça sans problème. Mais si la cible est lente (serveur chargé, link saturé), les timeouts augmentent. C'est pour ça que `-T4` augmente les délais.

---

## 5. UDP : le cas particulier

UDP n'a pas de handshake. Tu ne peux pas envoyer un "SYN UDP". Alors comment sonde-t-on ?

**La technique : IP protocol + ICMP**

1. Tu envoies un paquet UDP vers `(target_ip, port_udp)`.
2. Si le port est **ouvert** : le service reçoit le datagramme et **ne répond pas** (UDP est connectionless, il n'y a pas de ACK). → Silence.
3. Si le port est **fermé** : le kernel cible renvoie un **ICMP Destination Unreachable** (type 3, code 3 = "Port Unreachable"). → Tu reçois l'ICMP.
4. Si le port est **filtered** : le firewall DROP le paquet UDP. → Silence.

**Le problème** : silence = ouvert OU filtered. Tu ne peux pas distinguer les deux avec un seul paquet.

**La solution Nmap** : envoyer **deux** paquets UDP :
- Un premier vers le port cible.
- Un second vers un port **certainement fermé** (ex: port 31337 ou un port aléatoire haut).

Si tu reçois l'ICMP pour le port "certainement fermé" mais pas pour le port cible → le port cible est probablement `open` (le firewall laisse passer l'UDP, le port fermé génère un ICMP, le port ouvert ne génate pas de réponse).

C'est une **heuristique**, pas une certitude. C'est pourquoi les scans UDP sont plus lents et moins fiables que les scans TCP SYN.

---

## 6. Firewall : DROP vs RST

| Comportement firewall | Ce que tu reçois | État Nmap |
|---|---|---|
| **DROP** (silence) | Rien, timeout | `filtered` |
| **RST** (rejet actif) | Paquet RST | `closed` |
| **ACCEPT** (passage) | SYN-ACK (si port ouvert) ou RST (si port fermé) | `open` / `closed` |

Le cas subtil : un firewall qui fait **stateful inspection**. Il laisse passer le SYN, mais si le service ne répond pas dans le temps, il envoie un RST lui-même. Tu vois un RST → tu dis `closed`, alors que le port est en fait ouvert mais le service est lent. C'est pour ça que Nmap fait des retransmissions et que `-T4` aide.

---

## 7. Scan SYN (`-sS`) vs TCP Connect (`-sT`)

| | `-sS` (SYN scan) | `-sT` (TCP connect) |
|---|---|---|
| **Mécanisme** | Tu construis le SYN à la main, raw socket | Tu appelles `connect()` |
| **Handshake** | SYN → tu reçois SYN-ACK → tu envoies RST (tu ne complètes pas l'ACK) | SYN → SYN-ACK → ACK → connexion établie → tu fermes |
| **Stealth** | Plus discret : le serveur ne voit jamais une connexion complète. Dans les logs, c'est un "SYN reçu, puis RST". Pas de session. | Le serveur voit une connexion complète dans ses logs. |
| **Vitesse** | Plus rapide : tu n'attends pas l'établissement complet. Tu envoies le RST et tu passes au port suivant. | Plus lent : `connect()` bloque jusqu'à l'ACK final. |
| **Privileges** | Nécessite `root` (raw socket) | Fonctionne en user normal |
| **Syscall clé** | `sendto()` sur raw socket + `recvfrom()` pour la réponse | `connect()` (le kernel gère tout) |

Le "stealth" est relatif : un IDS qui regarde les paquets voit le SYN. Mais un serveur qui loggue les connexions ne voit pas de session établie. C'est pour ça que `-sS` est le mode par défaut de Nmap.

---

## 8. Skeleton minimal : scanner SYN en C

Voici un squelette qui fait un scan SYN sur une liste de ports. C'est simplifié (pas de concurrency, pas de retransmissions) mais c'est la **structure** que Nmap utilise, agrandie.

```c
#include &lt;stdio.h&gt;
#include &lt;stdlib.h&gt;
#include &lt;string.h&gt;
#include &lt;sys/socket.h&gt;
#include &lt;sys/types.h&gt;
#include &lt;netinet/in.h&gt;
#include &lt;netinet/ip.h&gt;
#include &lt;netinet/tcp.h&gt;
#include &lt;arpa/inet.h&gt;
#include &lt;unistd.h&gt;
#include &lt;time.h&gt;

#define MAX_RETRANSMITS 2
#define TIMEOUT_MS 100

// --- Construction du paquet ---

struct packet {
    struct iphdr ip;
    struct tcphdr tcp;
};

void build_syn_packet(struct packet *pkt, 
                      uint32_t src_ip, uint32_t dst_ip,
                      uint16_t sport, uint16_t dport,
                      uint32_t seq) {
    memset(pkt, 0, sizeof(*pkt));
    
    // IP header
    pkt-&gt;ip.ihl_and_ver = 0x45;
    pkt-&gt;ip.tot_len = htons(sizeof(struct packet));
    pkt-&gt;ip.id = htons(rand() % 65536);
    pkt-&gt;ip.ttl = 128;
    pkt-&gt;ip.proto = IPPROTO_TCP; // 6
    pkt-&gt;ip.saddr = src_ip;
    pkt-&gt;ip.daddr = dst_ip;
    // checksum : le kernel le calcule si IP_HDRINCL n'est pas set,
    //            ou tu le calcules à la main
    
    // TCP header
    pkt-&gt;tcp.sport = htons(sport);
    pkt-&gt;tcp.dport = htons(dport);
    pkt-&gt;tcp.seq = htonl(seq);
    pkt-&gt;tcp.ack = 0;
    pkt-&gt;tcp.th_len = 5;  // 20 octets, pas d'options
    pkt-&gt;tcp.flags = 0x02; // SYN
    pkt-&gt;tcp.window = htons(0xFFFF);
    pkt-&gt;tcp.checksum = 0; // le kernel calcule (ou tu le fais)
}

// --- Scan d'un port ---

enum port_state { OPEN, CLOSED, FILTERED };

enum port_state scan_port_syn(int raw_sock, 
                              uint32_t src_ip, uint32_t dst_ip,
                              uint16_t dport) {
    struct packet pkt;
    uint32_t seq = rand();
    uint16_t sport = 1024 + (rand() % 60000);
    
    build_syn_packet(&pkt, src_ip, dst_ip, sport, dport, seq);
    
    struct sockaddr_in target;
    memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET;
    target.sin_addr.s_addr = dst_ip;
    
    // Envoi
    sendto(raw_sock, &pkt, sizeof(pkt), 0, 
           (struct sockaddr*)&target, sizeof(target));
    
    // Réception avec timeout
    for (int attempt = 0; attempt &lt;= MAX_RETRANSMITS; attempt++) {
        if (attempt &gt; 0) {
            // Backoff exponentiel
            usleep(TIMEOUT_MS * (1 &lt;&lt; (attempt - 1)) * 1000);
            // Retransmission : même paquet, même seq
            sendto(raw_sock, &pkt, sizeof(pkt), 0, 
                   (struct sockaddr*)&target, sizeof(target));
        }
        
        // Attendre la réponse avec un timeout
        struct timeval tv;
        tv.tv_sec = TIMEOUT_MS / 1000;
        tv.tv_usec = (TIMEOUT_MS % 1000) * 1000;
        
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(raw_sock, &readfds);
        
        int ret = select(raw_sock + 1, &readfds, NULL, NULL, &tv);
        
        if (ret &lt;= 0) {
            // Timeout
            continue;
        }
        
        // Lire la réponse
        char buf[65535];
        ssize_t n = recvfrom(raw_sock, buf, sizeof(buf), 0, 
                             NULL, NULL);
        if (n &lt; (ssize_t)(sizeof(struct iphdr) + sizeof(struct tcphdr))) {
            continue; // paquet trop court
        }
        
        struct iphdr *rip = (struct iphdr*)buf;
        struct tcphdr *rtcp = (struct tcphdr*)(buf + rip-&gt;ihl * 4);
        
        // Vérifier que c'est une réponse à notre SYN
        if (rtcp-&gt;seq != htonl(seq) - 1) { // ISN du serveur
            continue;
        }
        
        uint8_t flags = rtcp-&gt;flags;
        
        if (flags & 0x12) { // SYN-ACK
            // Port ouvert ! Envoyer RST pour fermer proprement
            struct packet rst_pkt;
            build_syn_packet(&rst_pkt, src_ip, dst_ip, 
                             sport, dport, seq);
            rst_pkt.tcp.flags = 0x14; // RST + ACK
            rst_pkt.tcp.ack = htonl(seq + 1);
            sendto(raw_sock, &rst_pkt, sizeof(rst_pkt), 0, 
                   (struct sockaddr*)&target, sizeof(target));
            return OPEN;
            
        } else if (flags & 0x04) { // RST
            return CLOSED;
        }
        
        // Sinon : paquet inattendu, on ignore et on retransmet
    }
    
    return FILTERED;
}

// --- Main ---

int main(int argc, char *argv[]) {
    if (argc &lt; 2) {
        fprintf(stderr, "Usage: %s &lt;target_ip&gt; [port_start] [port_end]\n", argv[0]);
        return 1;
    }
    
    uint32_t dst_ip = inet_addr(argv[1]);
    uint16_t port_start = (argc &gt; 2) ? atoi(argv[2]) : 1;
    uint16_t port_end   = (argc &gt; 3) ? atoi(argv[3]) : 1024;
    
    // Socket raw
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sock &lt; 0) {
        perror("socket");
        return 1;
    }
    
    // IP_HDRINCL : on contrôle l'en-tête IP
    char one = 1;
    setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));
    
    uint32_t src_ip = inet_addr("192.168.1.100"); // ton IP
    
    printf("Scanning %s ports %u-%u...\n", argv[1], port_start, port_end);
    
    for (uint16_t port = port_start; port &lt;= port_end; port++) {
        enum port_state state = scan_port_syn(sock, src_ip, dst_ip, port);
        
        const char *label;
        switch (state) {
            case OPEN:     label = "open";     break;
            case CLOSED:   label = "closed";   break;
            case FILTERED: label = "filtered"; break;
        }
        
        if (state != CLOSED) { // ne pas spammer les closed
            printf("  Port %u: %s\n", port, label);
        }
    }
    
    close(sock);
    return 0;
}
```

**Ce que ce code fait** :
- Crée un raw socket TCP
- Pour chaque port, construit un SYN, l'envoie, attend la réponse
- Distingue OPEN (SYN-ACK), CLOSED (RST), FILTERED (timeout)
- Fait des retransmissions avec backoff exponentiel
- Envoie un RST après un OPEN pour fermer proprement

**Ce qu'il ne fait pas** (et que Nmap fait) :
- Concurrency (plusieurs ports en parallèle via `select`/`epoll`)
- UDP scan
- ICMP handling
- OS detection
- Version detection
- Multiple targets en parallélisme
- Timing templates adaptatifs

---

## 9. Concurrency : le vrai Nmap

Le skeleton ci-dessus est séquentiel. Le vrai Nmap fait du **pipelining** :

```
Temps →

Port 1:  SYN ─────────────── SYN-ACK
Port 2:     SYN ─────────────── RST
Port 3:        SYN ─────────────── (timeout) RETRANSMIT
Port 4:            SYN ─────────────── SYN-ACK
Port 5:                SYN ...
```

Tu envoies les SYN en série (avec un petit délai entre chaque), mais tu **reçois** les réponses en parallèle. La structure de données est une **table hachée** ou un **array indexé par port** :

```c
struct port_entry {
    uint16_t port;
    uint32_t seq;        // seq du SYN envoyé
    uint16_t sport;      // sport utilisé
    int state;           // IDLE, WAITING, OPEN, CLOSED, FILTERED
    int attempts;        // nombre de tentatives
    struct timeval last_send;  // quand on a envoyé le dernier paquet
};

// Table : port_entry ports[65536];
```

La boucle principale est un **event loop** :

```c
while (there_are_pending_ports) {
    // 1. Envoyer les SYN pour les ports qui sont à l'heure d'être envoyés
    for each port in pending:
        if (now - port.last_send &gt;= delay):
            send SYN
            port.state = WAITING
    
    // 2. Attendre une réponse (select/epoll avec timeout)
    int n = select(..., &timeout);
    
    // 3. Pour chaque socket qui a une réponse :
    for each ready fd:
        recv packet
        parse IP + TCP headers
        match to port_entry by (dport, sport, seq)
        update state (OPEN / CLOSED / RETRANSMIT)
}
```

C'est un **state machine distribué** : chaque port est une machine à états indépendante, et l'event loop les fait avancer tous en parallèle.

---

## 10. Les pièges et subtilités

### 10.1 Le TCP checksum

Avec `IP_HDRINCL`, le kernel calcule le checksum IP pour toi, mais **pas** le checksum TCP (parce que tu as modifié l'en-tête). Tu dois soit :
- Laisser le kernel le calculer (il le fait si tu ne mets pas `IP_CKSUM`), ou
- Le calculer à la main (algorithme standard : somme des mots 16 bits, complément à 1)

Nmap calcule le checksum TCP à la main dans `rawpacket.cc`.

### 10.2 Le IP ID

Le champ `id` de l'en-tête IP est utilisé pour la fragmentation. Dans un scan, tu peux le mettre à 0 (pas de fragmentation) ou à une valeur aléatoire. Nmap utilise une valeur pseudo-aléatoire pour éviter les collisions avec des paquets en cours de fragmentation sur le lien.

### 10.3 Le TCP MSS et les options

Un SYN "pur" n'a pas d'options TCP (th_len = 5). Mais certains serveurs attendent un MSS option dans le SYN. Nmap peut ajouter une option MSS (`kind=1, len=4, value=MSS`) si configuré. C'est rarement nécessaire pour un scan de ports.

### 10.4 Le spoofing de source IP

Avec `IP_HDRINCL`, tu peux mettre n'importe quelle `saddr`. C'est utile pour :
- Tester depuis une IP différente sans changer ta config réseau
- Éviter les rate-limits basés sur la source IP
- Mais le retour (SYN-ACK) viendra à ta vraie IP, pas à la spoofée → tu dois gérer ça

### 10.5 ICMP errors et raw socket

Quand tu envoies un SYN et que le port est fermé, le kernel cible envoie un RST **et** parfois un ICMP Destination Unreachable. Le raw socket reçoit les deux. Tu dois :
- Filtrer les paquets qui ne correspondent pas à ton (sport, dport, seq)
- Gérer le cas où tu reçois un ICMP avant le RST (ou vice versa)
- Ne pas double-compter une réponse

### 10.6 Le bind de la source port

Si tu veux que tous tes SYN viennent du même sport (pour simplifier le matching), tu fais :

```c
struct sockaddr_in src;
src.sin_family = AF_INET;
src.sin_addr.s_addr = htonl(INADDR_ANY);
src.sin_port = htons(12345);
bind(sock, &src, sizeof(src));
```

Mais si tu veux des sports aléatoires (plus stealth), tu ne binds pas et tu mets le sport dans l'en-tête TCP toi-même.

---

## 11. Ce que Nmap fait en plus (post-scan)

Une fois les ports identifiés, Nmap peut :

| Option | Ce qu'il fait | Mécanisme |
|---|---|---|
| `-sV` | Version detection | Envoie des paquets spécifiques au service (ex: HTTP GET, SMTP HELO, TLS handshake) et compare les réponses à une base de signatures |
| `-O` / `--osscan` | OS detection | Mesure le TTL, le window size, les options TCP du SYN-ACK. Compare à une base de fingerprints |
| `-A` | Aggressive | Combine `-sS -sV -O --script-vuln` |
| `--script` | NSE (Nmap Scripting Engine) | Execute des scripts Lua qui interagissent avec les services |

Ces étapes sont **séquentielles** par port et beaucoup plus lentes que le scan de ports initial.

---

## 12. Ce que tu peux faire maintenant

1. **Compile le skeleton ci-dessus** (`gcc -o miniscan miniscan.c`), lance-le contre `localhost` ou un VM, regarde les paquets avec `tcpdump -i lo -nn`.
2. **Ajoute la concurrency** : remplace la boucle séquentielle par un event loop avec `select()`. C'est l'étape 2.
3. **Ajoute UDP** : crée un second raw socket avec `IPPROTO_UDP`, envoie des datagrammes, attends les ICMP.
4. **Lis `rawpacket.cc` et `tcp.cc` dans le repo Nmap**. Ce sont les deux fichiers qui correspondent au skeleton que je t'ai donné, agrandis.

Si tu veux, je peux te donner la version avec concurrency (`select`-based), ou le code UDP, ou le calcul du checksum TCP à la main. Dis-moi où tu veux aller.
