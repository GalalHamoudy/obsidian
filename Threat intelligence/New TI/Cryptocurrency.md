# Cryptocurrency & Bitcoin — Study Reminder

## 1. What is a Cryptocurrency?

A cryptocurrency is a digital asset that uses cryptography and a decentralized network to record and validate transactions.

Unlike traditional money, there does not have to be a central bank or company maintaining the transaction ledger.

**Bitcoin** is the main example.

---

# 2. Blockchain

The **Blockchain** is the public, distributed ledger that records Bitcoin transactions.

Think of it as a continuously growing digital accounting book:

```text
Block 100
   ↓
Block 101
   ↓
Block 102
   ↓
Block 103
```

Each Block contains transactions and information that connects it to the previous Block.

Many computers called **Nodes** maintain and verify copies of the Blockchain.

### Important:

There is not one central Blockchain database controlled by one company.

Instead, many Nodes maintain and verify the network.

---

# 3. What happens when I send Bitcoin?

Suppose:

```text
You → Mohamed
0.1 BTC
```

The process is approximately:

```text
Your Wallet
     ↓
Create Transaction
     ↓
Digital Signature
     ↓
Bitcoin Network
     ↓
Mempool
     ↓
Miner selects transaction
     ↓
Block
     ↓
Proof of Work
     ↓
Block accepted by network
     ↓
Blockchain
```

---

# 4. Wallet

A cryptocurrency Wallet does not literally store the Bitcoin inside your computer.

The Blockchain contains the record of the funds.

The Wallet mainly manages the cryptographic keys that allow you to control and spend those funds.

Important concepts:

```text
Seed Phrase
     ↓
Private Key
     ↓
Public Key
     ↓
Address
```

The exact derivation process can be more complicated depending on the wallet and protocol, but this is the basic conceptual relationship.

---

# 5. Private Key

The **Private Key** is secret.

It is used to create a digital signature proving that you are authorized to spend funds associated with the relevant address.

The network does NOT need your Private Key.

Instead:

```text
Private Key
     ↓
Digital Signature
     ↓
Network verifies signature
```

### Never share:

* Private Key
* Seed Phrase / Secret Recovery Phrase

Anyone who obtains the necessary private credentials may be able to control the associated assets.

---

# 6. Public Address

The Wallet provides an address that can be shared with others.

Example:

```text
Your Address:
0x1234...ABCD
```

Someone can use your address to send you assets.

Conceptually:

```text
Sender
  ↓
Blockchain Transaction
  ↓
Your Address
```

The address is not the same thing as your Private Key.

### Address:

Can generally be shared.

### Private Key / Seed:

Must remain secret.

---

# 7. Mempool

The **Mempool** is where Nodes keep transactions that have been received and are waiting to be included in a Block.

Example:

```text
Mempool

TX1: A → B
TX2: C → D
TX3: E → F
TX4: You → Mohamed
TX5: X → Y
```

A Miner can select some of these transactions for a candidate Block.

### Important:

There is NOT one single global Mempool.

Each Node has its own local Mempool.

Therefore:

```text
Node A:
TX1 TX2 TX3

Node B:
TX1 TX3 TX4

Node C:
TX1 TX2 TX3 TX4
```

They can temporarily differ because transactions reach Nodes at different times and Nodes can have different policies/limits.

---

# 8. Is the Mempool Public?

The Mempool is not a single public database.

However, Bitcoin transactions are broadcast through the peer-to-peer network.

Therefore, Nodes and network observers can potentially see unconfirmed transactions that reach them.

The important distinction is:

```text
Mempool:
Unconfirmed transactions

Blockchain:
Confirmed/recorded transactions
```

---

# 9. How does a Miner create a Block?

A Miner receives transactions from the network and selects a set of them.

For example:

```text
Mempool
 ├── TX1
 ├── TX2
 ├── TX3
 ├── TX4
 ├── TX5
 └── TX6

        ↓

Miner selects:

TX1
TX3
TX4
TX6

        ↓

Candidate Block
```

The Miner does NOT necessarily put every transaction in the Mempool into the Block.

The Block contains, among other things:

```text
Previous Block Hash
Transactions
Merkle Root
Timestamp
Nonce
```

---

# 10. Merkle Root

Transactions inside a Block are organized using a structure called a **Merkle Tree**.

Conceptually:

```text
TX1 ─┐
     ├── Hash ─┐
TX2 ─┘         │
               ├── Hash
TX3 ─┐         │
     ├── Hash ─┘
TX4 ─┘

       ↓

   Merkle Root
```

The **Merkle Root** summarizes the transactions in the Block.

---

# 11. Proof of Work

Bitcoin uses **Proof of Work (PoW)**.

Proof of Work makes the Miner perform a large amount of computational work before producing a valid Block.

The Miner repeatedly changes a value called the **Nonce** and calculates the Block Hash.

Simplified example:

```text
Nonce = 1
Hash = 7a91...       ❌

Nonce = 2
Hash = f821...       ❌

Nonce = 3
Hash = 19ab...       ❌

...

Nonce = 8,472,931
Hash = 000000...     ✅
```

The actual Bitcoin difficulty target is more precise than simply "the hash starts with zeros," but the zeros example is useful for understanding the concept.

### Key idea:

The Miner cannot simply choose any Block and declare it valid.

It must produce a Block whose Proof of Work satisfies the current network difficulty.

---

# 12. Why does Bitcoin use Proof of Work?

Proof of Work helps Bitcoin establish consensus about which Blocks should become part of the Blockchain.

It makes producing large numbers of competing Blocks expensive in terms of computation and energy.

This helps protect the network from certain forms of manipulation.

---

# 13. What does the Miner gain?

A legitimate Bitcoin Miner can receive:

### 1. Block Subsidy

New Bitcoin issued according to the Bitcoin protocol.

### 2. Transaction Fees

Fees associated with transactions included in the Block.

Conceptually:

```text
Miner
  ↓
Valid Block
  ↓
Network accepts Block
  ↓
Block Subsidy + Transaction Fees
```

The Block Subsidy decreases over time through Bitcoin's **halving** mechanism.

---

# 14. Legitimate Miner vs Hacker

A legitimate Miner:

```text
Owns/controls the equipment
        ↓
Pays for electricity
        ↓
Runs mining software
        ↓
Participates in Bitcoin mining
        ↓
Receives potential rewards
```

Example:

A company can operate thousands of ASIC mining machines in a data center.

A person can also run mining equipment personally.

A group of miners can join a **Mining Pool** and combine their computing power.

---

# 15. Mining Pool

Instead of each miner working completely alone:

```text
Miner A ─┐
Miner B ─┤
Miner C ─┼──→ Mining Pool
Miner D ─┤
Miner E ─┘
              ↓
        Bitcoin Network
```

The pool coordinates the participants' mining work.

Rewards are distributed according to the pool's rules and the participants' contributions.

---

# 16. Cryptojacking

A hacker can abuse compromised computers or servers to perform cryptocurrency mining.

Example:

```text
Company Server
      ↓
Attacker compromises server
      ↓
Mining software installed
      ↓
CPU/GPU heavily used
      ↓
Mining
      ↓
Attacker receives benefit
```

The victim pays the cost through:

* CPU/GPU resources
* Electricity
* Cloud computing costs
* Reduced system performance

This is commonly called **Cryptojacking**.

---

# 17. XMRig Example

**XMRig** is legitimate cryptocurrency mining software.

The software itself is not automatically malicious.

For example:

```text
Owner's Server
      ↓
XMRig
      ↓
Authorized Mining
```

This can be legitimate.

But:

```text
Company Server
      ↓
Attacker compromises server
      ↓
XMRig installed
      ↓
Unauthorized Mining
```

This can be Cryptojacking.

### Important security point:

Finding `XMRig` alone does not automatically prove malicious activity.

You should investigate context such as:

* Parent process
* Command line
* Executing user
* Network connections
* Persistence
* File location
* Process creation
* CPU utilization
* Whether the activity was authorized

---

# 18. What is a 51% Attack?

In a Proof-of-Work network, if an entity controls a very large portion of the network's mining/hash power, it may be able to perform certain attacks involving transaction ordering and chain reorganizations.

For example, it could potentially attempt **double spending** under certain conditions.

However, having majority hash power does NOT mean the attacker can:

* Create unlimited Bitcoin
* Arbitrarily change the protocol rules
* Steal Bitcoin simply by knowing the hash rate
* Break Private Keys

The attack is primarily about controlling the mining process and the ordering/reorganization of Blocks.

---

# 19. Blockchain vs Mempool

This was one of the most important distinctions:

| Concept                          | Mempool                                   | Blockchain                          |
| -------------------------------- | ----------------------------------------- | ----------------------------------- |
| Purpose                          | Waiting area for unconfirmed transactions | Permanent ledger of accepted Blocks |
| Centralized?                     | No                                        | No                                  |
| One global copy?                 | No                                        | No                                  |
| Can differ between Nodes?        | Yes, normally                             | Yes temporarily during forks        |
| Contains confirmed transactions? | No                                        | Yes                                 |
| Main role                        | Waiting/propagation                       | Long-term transaction record        |

---

# 20. Does every Node always have exactly the same Blockchain?

Not necessarily at every exact second.

Normally Nodes converge on the same chain.

But sometimes two Miners can produce competing Blocks at nearly the same time:

```text
             Block 102
              /     \
             /       \
        Block 103-A  Block 103-B
```

For a short period, different Nodes may know about different branches.

A later Block can extend one branch:

```text
             Block 102
              /     \
             /       \
        Block 103-A  Block 103-B
             |
        Block 104-A
```

Bitcoin's consensus rules cause the network to converge on the valid chain with the greatest cumulative Proof of Work.

The competing branch may become stale.

---

# 21. Binance / Cryptocurrency Exchanges

A platform such as **Binance** is primarily a **cryptocurrency exchange**, and it also provides custodial account services.

This is different from a pure self-custody Wallet.

### Exchange:

```text
You
 ↓
Exchange Account
 ↓
Exchange manages custody/keys
 ↓
Blockchain
```

Your displayed balance can be maintained in the exchange's internal accounting system.

If you trade Bitcoin for another user on the same exchange, the exchange may update its internal balances without creating a new Blockchain transaction for every internal trade.

---

# 22. Example: Internal Exchange Transfer

Suppose:

```text
Before:

You       = 0.5 BTC
Ahmed     = 0.2 BTC
```

You sell/transfer 0.1 BTC to Ahmed internally.

The exchange can update its internal records:

```text
After:

You       = 0.4 BTC
Ahmed     = 0.3 BTC
```

There does not necessarily need to be a new Bitcoin Blockchain transaction for this internal movement.

---

# 23. Withdrawal from an Exchange

If you withdraw Bitcoin to your own external Wallet:

```text
Exchange
   ↓
Bitcoin Blockchain Transaction
   ↓
Your Wallet Address
```

This is an actual Blockchain transaction.

It can be identified using its transaction identifier, commonly called a **TXID**.

---

# 24. Self-Custody Wallet

A Self-custody Wallet means that **you control the cryptographic credentials needed to control your assets**.

Conceptually:

```text
You
 ↓
Your Wallet
 ↓
Your Keys
 ↓
Blockchain
```

Examples include certain software wallets and hardware wallets.

The important distinction is not the brand of the wallet, but **who controls the keys**.

---

# 25. Creating a Self-Custody Wallet

At a high level:

```text
Secure Randomness
       ↓
Seed / Key Material
       ↓
Private Keys
       ↓
Public Keys
       ↓
Addresses
```

A wallet application handles this process for you.

You normally do NOT manually calculate all these values.

The wallet generates the necessary cryptographic material and provides a **Seed Phrase / Secret Recovery Phrase** for backup and recovery.

---

# 26. Seed Phrase

The Seed Phrase is extremely sensitive.

Conceptually:

```text
Seed Phrase
     ↓
Wallet can derive/recover keys
     ↓
Addresses
     ↓
Control of assets
```

Therefore:

```text
❌ Don't send it by WhatsApp
❌ Don't email it
❌ Don't put it in screenshots
❌ Don't enter it into random websites
❌ Don't share it with "support"
```

If someone obtains the recovery information for your wallet, they may be able to control the associated assets.

---

# 27. The Most Important Mental Model

Keep these concepts separate:

```text
                 CRYPTOCURRENCY

                       │
                       ↓
                  BLOCKCHAIN
                       │
             Records transactions
                       │
          ┌────────────┴────────────┐
          ↓                         ↓
       MEMPOOL                    BLOCK
   Unconfirmed TXs            Confirmed/accepted
          │                         │
          └──────────┬──────────────┘
                     ↓
                 MINING
                     │
              Proof of Work
                     │
                     ↓
                  MINERS
                     │
            Rewards + Fees
```

And separately:

```text
              WALLET
                 │
       ┌─────────┴─────────┐
       ↓                   ↓
    Address              Private Key
   Shareable               Secret
       │                   │
       │                   ↓
       │              Digital Signature
       │                   │
       └─────────┬─────────┘
                 ↓
             Blockchain
```

---

# 28. Final Summary

The easiest way to remember everything:

**Blockchain** = The distributed ledger.

**Transaction** = A request to move/control digital assets.

**Wallet** = Software/hardware that manages the cryptographic keys used to interact with the Blockchain.

**Address** = Destination identifier that can generally be shared.

**Private Key** = Secret cryptographic credential used to authorize spending.

**Mempool** = Local pool of unconfirmed transactions waiting to be included in Blocks.

**Miner** = Participant that performs Proof of Work and proposes Blocks in Bitcoin.

**Proof of Work** = Computational mechanism used to make Block production costly and help the network reach consensus.

**Block** = A package containing transactions and other data that becomes part of the Blockchain when accepted.

**Blockchain** = The long-term shared ledger of Blocks.

**Mining Reward** = Block subsidy + transaction fees, subject to Bitcoin's protocol rules.

**Cryptojacking** = Unauthorized cryptocurrency mining using someone else's computing resources.

**Exchange such as Binance** = A centralized platform where users can trade and hold crypto; ordinary exchange balances are generally custodial.

**Self-custody Wallet** = A wallet where the user controls the relevant cryptographic credentials rather than relying on an exchange to hold them.
