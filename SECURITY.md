# Security and recovery

Vault has not had an independent security audit. Use replaceable data until you have tested recovery. Keep original files, an encrypted catalog backup and an offline copy of your wallet recovery words.

## What the client verifies

Vault checks the network fingerprint embedded in the client, recomputes it from the ledger configuration and verifies both initial identities and their signed connection details. The client also checks its saved network identity before opening an existing wallet. A replacement profile cannot select a different network in an unmodified client.

Transactions bind to the Genesis fingerprint. An altered client may connect to a different network, but its transactions for a different Genesis cannot become valid on this network merely by reusing the same name. A checksum supplied by the same site as a download cannot establish authenticity on its own.

## Initial confirmations

The two initial signing keys are under common control. Both keys must sign the first block. This concentrates early control and makes first confirmation dependent on both keys being available.

Until the first certified block, one designated address can record qualifying hours and receive their full scheduled issuance after confirmation. This can happen without customer data. Each hour needs evidence at both UTC boundaries, including disk samples, a quicknet value and a trusted timestamp. The checks do not prove uninterrupted service. Missing evidence can prevent credit. The first certified block permanently closes this initial period.

After launch, eligible active validators can submit evidence for a full hour without blocks. A qualifying hour can pay once after quorum returns. A quiet ledger does not demonstrate that only one participant was online.

## Community validation

Each client verifies the ledger. Signing rights depend on confirmed membership. Both initial signatures are needed until a confirmed handover to eligible successors. Later decisions need a strict majority and at least two signatures. Check confirmed membership and the ability to confirm new blocks before retiring a signing device.

After a loss of quorum, two or more surviving members can seek recovery with signed observations at least 24 hours apart. A network partition can produce conflicting histories. Preserve both histories and stop signing if you observe incompatible tips. A single surviving signer cannot restore quorum.

Running two copies of a signing wallet or resuming from an obsolete snapshot can cause double voting. Confirmed double voting can permanently suspend signing, payments, activation and rewards for that address. After checking the evidence, hosts may remove associated paid fragments. This does not erase your local originals.

## Files and privacy

Vault encrypts files on your device. Hosts and relays can observe metadata. Tor does not guarantee anonymity. Lost hosts, a missing catalog or unavailable pieces can prevent retrieval. A deletion request cannot guarantee erasure of every external copy.

## Reporting a vulnerability

If GitHub offers **Security → Report a vulnerability**, use that private channel. Otherwise request a private contact method without including exploit details. Never include passwords, recovery words, wallet files, private keys, personal documents or unredacted logs.
