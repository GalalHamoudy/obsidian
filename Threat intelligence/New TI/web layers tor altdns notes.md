# Study Notes: Surface / Deep / Dark Web, Tor, and Alternative DNS

---

## 1\. The Three "Layers" of the Web

 This is **not** an official technical classification. It is a way of describing **accessibility and indexing**.

|Layer|Definition|Examples|Special tools needed?|
|-|-|-|-|
|**Surface Web**|Pages search engines can crawl and index|News sites, Wikipedia, blogs|No|
|**Deep Web**|Everything **not indexed**, but reachable with a normal browser|Email, online banking, private social profiles, Google Drive, university databases, internal company networks, pages blocked by `robots.txt`, pages with no inbound links|No (usually needs login)|
|**Dark Web**|A small part of the deep web that lives on **overlay networks** and needs special software|Tor `.onion` sites, I2P `.i2p`, Freenet|**Yes**|

**Key points**

* Surface web is roughly 5-10% of the internet (estimates).
* The deep web is not scary. You use it every day.
* The dark web has legitimate uses (journalists, activists, privacy) and illegitimate ones (black markets, crime).

---

## 2\. Why `.onion` Needs Tor

* `.onion` is **not in the normal DNS system at all**. It is a special-use TLD reserved for Tor (**RFC 7686**).
* Normal site: browser asks a DNS resolver for an IP, then connects to it.
* `.onion` site: **no DNS lookup**. The address itself is a **public key** of the service. Tor uses it to locate the service and build a path to it.
* A normal browser doesn't understand `.onion`, so you need **Tor Browser** (or a Tor daemon acting as a SOCKS proxy).

---

## 3\. How DNS Normally Works (and Why It's Centralized)

```
Root (.)            <- ICANN/IANA coordinate 13 root server groups
   |
TLD (.com, .org, .eg, .sa)   <- each TLD run by a registry (e.g. Verisign for .com)
   |
Domain (example.com)         <- owned by the registrant
```

**Weakness:** it is hierarchical and centralized. ICANN approves TLDs, registries and governments can seize or block domains. This is what pushes people toward alternatives.

---

## 4\. How Tor Builds Circuits

**Name meaning:** The Onion Router. Data is wrapped in layers of encryption; each relay peels **one** layer, so no single relay knows the full picture.

### The 3 relays

```
You -> \[Guard] -> \[Middle] -> \[Exit] -> Website
```

|Relay|Knows|Does NOT know|
|-|-|-|
|**Guard (Entry)**|Your IP address|Where you're going|
|**Middle**|Previous and next hop only|Who you are, or the destination|
|**Exit**|The final destination (and content if not HTTPS)|Who you are|

Core principle: **whoever knows who you are doesn't know what you're doing, and whoever knows what you're doing doesn't know who you are.**

### Steps

1. **Get the relay list**: client downloads the **consensus document** from the **Directory Authorities** (\~9 trusted, hardcoded servers that vote). It lists thousands of relays with their public keys, speeds, and roles.
2. **Pick relays**: random but weighted by bandwidth. The **Guard stays fixed for weeks/months** to reduce the chance of eventually picking a malicious entry.
3. **Build the circuit by telescoping**:

   * You <-> Guard: TLS + **ntor handshake** (Curve25519) -> shared key **K1**
   * You send `EXTEND` (encrypted with K1) -> Guard connects to Middle -> key **K2** (Guard doesn't know it)
   * You send `EXTEND` (encrypted with K2, then K1) -> Middle connects to Exit -> key **K3**
4. **Send data with onion encryption**:


   Your data -> encrypt with K3 -> then K2 -> then K1
   Guard removes K1 -> Middle removes K2 -> Exit removes K3 -> original data


   Replies come back the same way in reverse.

5. **Fixed-size cells**: all traffic is split into 514-byte cells so packet size doesn't leak information.
6. **Streams**: one circuit carries multiple connections. Circuits are rotated roughly every **10 minutes** for new connections.

### How `.onion` (Onion / Hidden Services) Works

Both sides are hidden, and there is **no exit relay**.

1. The server picks several **Introduction Points** (relays) and builds circuits to them.
2. The server publishes a **descriptor** (listing its Intro Points) to the **HSDir** (a distributed hash table).
3. You type a `.onion` address -> Tor client computes where the descriptor is and fetches it.
4. You pick a **Rendezvous Point** (a relay) and build a circuit to it.
5. You send a message via an Intro Point: "meet me at this Rendezvous Point."
6. The server builds its own circuit to the Rendezvous Point.
7. The Rendezvous Point splices the two circuits together.

**Result:** 6 relays between you and the service (3 on each side). Nobody knows who either party is. The v3 address (56 characters) is the service's public key, so it can't be impersonated.

### Known Weaknesses

* **Traffic correlation attack**: if an adversary watches both the Guard and the Exit, they can match traffic timing.
* **Exit relay** can see traffic if it is not HTTPS.
* **User mistakes** (opening downloaded files outside Tor, sharing personal info) are usually a bigger risk than Tor itself.

---

## 5\. Alternative DNS (Blockchain-based Naming)

### The problem they solve

Traditional DNS: ICANN controls the root, registries control domains, governments/courts can seize domains.
**Idea:** make a **blockchain** the registry. Ownership is proven by a private key, and no single party can revoke it.

### Main projects

|Project|TLD(s)|What it is|
|-|-|-|
|**Handshake (HNS)**|Any TLD you win at auction|A blockchain that **replaces the root zone itself**. TLD owners become their own registries.|
|**ENS**|`.eth`|Smart contracts on Ethereum. Maps names to wallet addresses, IPFS hashes, etc. **Complements DNS, doesn't replace the root.** Can also link regular DNS names.|
|**Unstoppable Domains**|`.crypto`, `.nft`, `.x`, `.wallet`|NFT-based domains (Polygon/Ethereum). One-time purchase, no renewal. More of a digital identity than true DNS.|
|**Namecoin**|`.bit`|Oldest (2011), first Bitcoin fork. Mostly abandoned now.|

### How you access them

* **Handshake:** run a local resolver (Fingertip, hsd) and point your system DNS to it; or use DNS-over-HTTPS from a provider supporting HNS; or a gateway like `hns.to` (you must trust the gateway).
* **ENS:** browsers with built-in support (Brave, Opera), gateways like `name.eth.limo`, wallets like MetaMask.
* The **TLD determines which naming system** is used (`.com` -> ICANN, `.onion` -> Tor, `.eth` -> ENS).

### "Do their sites stay online?" -> Separate the name from the content

| |Protected?|Not protected?|
|-|-|-|
|**The name (domain)**|Can't be seized by a registry|Still unreachable if the resolver people use is blocked|
|**The content (hosting)**|Decentralized if on IPFS/Arweave|Can still be taken down if on a normal server|

The blockchain protects the **name only**. For full resilience, the site must also be hosted in a decentralized way (e.g. IPFS).

---

## 6\. Is Alternative DNS the Dark Web?

**No, not by definition.**

* **Dark web criterion:** overlay networks that **hide identity and location** of both parties (privacy/anonymity).
* **Alt-DNS criterion:** **decentralization and censorship-resistance of names**.

| |Tor / I2P|Handshake / ENS|
|-|-|-|
|**Goal**|Anonymity|Decentralized naming|
|**Hides your IP?**|Yes|No|
|**Hides server location?**|Yes|No|
|**Network**|Separate overlay|Regular internet|
|**Names**|Public-key addresses (unreadable)|Human-readable|
|**Dark web?**|Yes|No|

**Gray area:** People often confuse them because both "need something special to open." That is not the definition of dark web. You *can* combine them (e.g. a Handshake site opened through Tor), but neither requires the other. Some Alt-DNS sites host illegal or banned content because nobody can take them down, and the public sometimes lumps them into "dark web," but that is technically inaccurate.

### Final classification

```
Internet
|-- Surface Web (indexed)
|-- Deep Web (not indexed, normal browser)
|   |-- Login-protected sites
|   +-- Alt-DNS sites (Handshake, ENS)  <- technically here
+-- Dark Web (hidden overlay networks)
    |-- Tor (.onion)
    |-- I2P (.i2p)
    +-- Freenet
```

---

## 7\. Quick Cheat Sheet

* **Deep Web** = not indexed, but opens in a normal browser
* **Dark Web** = special overlay network (Tor/I2P) for anonymity
* **`.onion`** = not DNS; a public-key address resolved by the Tor network
* **Tor circuit** = Guard -> Middle -> Exit, with layered encryption, one key per relay
* **Onion service** = 6 hops total, Rendezvous Point joins both sides, no exit relay
* **Alt-DNS** (Handshake, ENS, Unstoppable) = blockchain-based naming, needs a special resolver/extension/gateway
* **Alt-DNS is not dark web:** it decentralizes names but does **not** hide your IP or the server's location
* **The TLD decides the naming system** (`.com` = ICANN, `.onion` = Tor, `.eth` = ENS)

## 8\. Terms to Remember

`Surface Web` `Deep Web` `Dark Web` `Overlay Network` `Tor` `I2P` `Guard / Middle / Exit` `Circuit` `Telescoping` `ntor handshake` `Directory Authority` `Consensus Document` `Introduction Point` `Rendezvous Point` `HSDir` `Traffic Correlation` `ICANN` `Root Zone` `TLD` `Registry` `Handshake (HNS)` `ENS` `Unstoppable Domains` `Namecoin` `IPFS` `Gateway` `RFC 7686`

---

## 9\. Topics to Study Next (Optional)

* I2P vs Tor (garlic routing vs onion routing)
* How Handshake works technically (name auctions, SPV resolution)
* DNS-over-HTTPS / DNS-over-TLS and their relation to censorship
* IPFS and content addressing

## I2P vs Tor

Both are dark web overlay networks, but they were designed with different goals. **Tor** is built mainly for **accessing the normal internet anonymously** (with hidden services as an extra). **I2P** (Invisible Internet Project) is built mainly for **services that live inside the network itself**.

---

## 1\. The Core Difference in One Picture

```
TOR:   You -> Guard -> Middle -> Exit -> Normal internet (google.com)
                                    \\-> or Rendezvous -> .onion service

I2P:   You -> \[your outbound tunnel] -> ... -> \[their inbound tunnel] -> Service
       (everything stays inside I2P; outproxies to the normal web are a side feature)
```

---

## 2\. Onion Routing vs Garlic Routing

### Onion Routing (Tor)

* Data is wrapped in layers, one per relay. Each relay peels one layer.
* One **circuit** carries your traffic, and it is **bidirectional**: the same path is used for request and response.
* Each message is one "onion" going through the path.

### Garlic Routing (I2P)

The name comes from the idea of a **bulb of garlic with multiple cloves**. Instead of one message per layer-set, I2P bundles **multiple messages ("cloves") into one encrypted "garlic message"**.

A garlic message can contain:

* Your actual data
* Delivery status messages / acknowledgements
* Other messages destined for different places (each clove has its own delivery instructions)

**Why bundle?**

* Harder to analyze traffic (an observer can't tell how many real messages are inside, or what type)
* More efficient, since acknowledgements travel with the data
* Cloves can be sent to different destinations, so a hop can also hide the fact that one clove is your real data

> Note: the actual implementation in practice is closer to "layered encryption with message bundling." The terminology is somewhat marketing, and Tor's own layered scheme is similar in spirit. The real, practical differences are in the **tunnel design** below.

---

## 3\. Tunnels vs Circuits (The Real Architectural Difference)

| |**Tor Circuit**|**I2P Tunnels**|
|-|-|-|
|Direction|**Bidirectional** (one path both ways)|**Unidirectional** (separate inbound and outbound)|
|Per connection|1 circuit (3 hops typical)|1 outbound + 1 inbound tunnel **per side**|
|Lifetime|\~10 minutes|**\~10 minutes only** (tunnels are short-lived and constantly rebuilt)|
|Hops|3 relays|Configurable, default **3 hops per tunnel**|

### How an I2P message actually travels

```
Alice                                                       Bob
  |                                                          |
\[Outbound tunnel A: 3 hops] -> ... -> \[Inbound tunnel B: 3 hops] -> Bob
  
Bob's reply goes through a DIFFERENT pair:
Bob -> \[Outbound tunnel B: 3 hops] -> ... -> \[Inbound tunnel A: 3 hops] -> Alice
```

So one round trip uses **4 tunnels, \~12 hops total**, and request and reply take **different paths**. That makes traffic correlation harder, because an observer can't easily match request to response along the same route.

---

## 4\. Everyone Is a Router (Peer-to-Peer Design)

| |Tor|I2P|
|-|-|-|
|Who relays traffic?|A limited set of **volunteer relays** (thousands)|**Every participant is a router** by default and relays traffic for others|
|Model|Client / relay split|Fully **peer-to-peer**|
|Benefit|Simple, large well-known relay set|Bandwidth scales with users, harder to block a small set of nodes|
|Downside|Relay list is public and blockable|Slower for some users because you forward for others|

---

## 5\. Directory and Discovery

| |Tor|I2P|
|-|-|-|
|How you find other nodes|**Directory Authorities** (\~9) publish a signed consensus|**netDb**, a **distributed hash table (Kademlia-like)** with no central authorities|
|Trust|Centralized voting authorities (hardcoded)|**Fully distributed**, with a small set of floodfill routers|
|Weakness|Authorities are a known, high-value target|Harder to attack centrally, but the netDb can be probed|

---

## 6\. Naming and Addresses

* **Tor:** `.onion` v3 = 56-character public key. No human-readable naming built in.
* **I2P:** `.i2p` domains. Uses a local **address book** and **subscriptions** to lists of names (e.g. `stats.i2p`). Names map to long cryptographic destinations (base64 keys). Naming is more **human-friendly**, but there is no global DNS: it is a local, subscription-based trust model.

---

## 7\. Use Cases: Where Each One Shines

|Use case|Better choice|Why|
|-|-|-|
|Browsing the **normal web** anonymously|**Tor**|Exit relays are the core feature. I2P outproxies are few and weak|
|Reaching **hidden services**|Both (Tor has more popular ones)|Tor has a bigger ecosystem|
|**Torrenting / file sharing**|**I2P** (with I2PSnark etc.)|Designed for it. Tor discourages P2P and it slows the network|
|Running an **internal anonymous service** (chat, email, forums)|**I2P**|Native, efficient, no exit needed|
|**Whistleblowing / journalism**|**Tor** (SecureDrop uses it)|Bigger user base, more mature tooling|
|Resisting **traffic correlation**|Slight edge **I2P**|Unidirectional tunnels + garlic bundling + more randomness|

---

## 8\. Size, Maturity, and Speed

| |Tor|I2P|
|-|-|-|
|Users|Millions daily|Tens of thousands|
|Relays/routers|\~6,000-8,000 relays|Roughly 20,000-50,000 routers (all participants)|
|Research and audits|Extensive academic scrutiny|Less studied, so fewer known attacks but also less peer review|
|Speed|Usually reasonable|Slower to start (needs to integrate into network), fine afterwards|
|Ease of use|**Tor Browser**, one click|More setup (router console, browser config)|
|Anonymity set|**Large** (more users = better hiding)|Smaller, which is itself a weakness|

---

## 9\. Trade-offs Summary

**Tor strengths**

* Easy to use, big community, strong research backing
* Best for accessing the clearnet anonymously
* Large anonymity set

**Tor weaknesses**

* Public relay list can be blocked (mitigated by **bridges**)
* Centralized directory authorities
* Bidirectional circuit is more vulnerable to end-to-end correlation

**I2P strengths**

* Unidirectional tunnels and garlic bundling improve resistance to traffic analysis
* Fully decentralized and peer-to-peer
* Built for internal services and P2P

**I2P weaknesses**

* Smaller user base and less research
* Weak clearnet access
* Harder setup and steeper learning curve

---

## 10\. Quick Cheat Sheet

* **Tor** = onion routing, **bidirectional circuits**, volunteer relays, **exit to clearnet**, directory authorities, `.onion`
* **I2P** = garlic routing, **unidirectional tunnels**, everyone is a router, **internal-first network**, distributed netDb, `.i2p`
* **One I2P round trip** = 4 tunnels (\~12 hops); request and reply take different routes
* **Garlic** = multiple messages ("cloves") bundled in one encrypted message
* **Tor** is better for anonymous browsing of the normal web
* **I2P** is better for internal anonymous services and P2P
* Both are **dark web**, both hide IP and location, unlike Alt-DNS

---



