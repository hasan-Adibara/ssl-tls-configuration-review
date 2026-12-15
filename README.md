# SSL/TLS Configuration Review: the scan is ten percent of the job

TLS review is the most deceptively simple work in network pentesting: anyone can run testssl.sh, and almost nobody converts the output into decisions a client can act on. My position after years of reviewing configurations across web farms, load balancers, VPN gateways, SBCs, and management planes is that the scan is ten percent of the job -- the value is in what you scan, what reference you judge the results against, and which endpoints you deliberately saved for last. A cipher-grade report is a checklist; a TLS review is an argument about where the client's cryptographic trust actually ends.

## The impersonation span: a mental model

The organizing idea I bring to TLS work I call the impersonation span: a private key is worth exactly the set of names its certificate chain allows it to impersonate, and every configuration choice in this review is a span measurement. A certificate for `web01.corp.local` spans one name. A wildcard `*.corp.local` spans every host in the zone -- compromise one key, impersonate the zone. A wildcard shared across security zones spans zones, which means the span crosses a boundary the network team believes is real. An internal CA with an open enrollment page spans everything, because whoever can request a certificate for any name holds every name. This model reorganizes the review in a way cipher grades never do: the cipher suite governs how hard the key is to steal in transit; the span governs what stealing it buys. A host with perfect TLS 1.3 configuration and a wildcard key covering the payment platform is a worse risk than a TLS 1.0 host with a single-name certificate on a monitoring page.

## Where the scan fails -- the estate nobody registered

The classic failure is scanning what the asset register claims exists. The real TLS estate always contains hosts the register does not: appliance admin interfaces, database replication endpoints, legacy management cards on PDUs and UPSes, and the second listener on the load balancer nobody touched after the migration. I find the interesting TLS findings by scanning edges, not front doors -- take the IP inventory from the segmentation work and TLS-fingerprint every management and service port, not just 443. The second failure is trusting the scanner's letter grade: A+ and B collapse decisions the client needs separated, because a host can rate fine on ciphers while shipping a certificate with a shared 2048-bit RSA key across a dozen hosts, an OCSP URL that no longer resolves, and a SAN that leaks internal hostnames. The third failure is scanning only the external surface: the worst TLS weaknesses I find -- cleartext replication protocols, client certificate validation disabled -- are internal.

## The edge sweep

```bash
testssl.sh --quiet --severity HIGH --csv tls-findings.csv web01.corp.local
nmap --open -p 443,8443,9443,636,993,995,5061 10.0.0.0/8 --script ssl-enum-ciphers -oA tls-sweep
```

The meaning underneath: the TLS estate is an identity estate, and nobody inventories identities by scanning only front doors.

## Reference baselines: whose standard are you grading against

Protocol and cipher analysis needs a reference, and the reference must be the client's own adopted standard, not a generic internet grade. If the client has adopted BSI TR-02102 or NIST SP 800-52 as its baseline, findings are deviations from that baseline and remediation has an owner. If they have no baseline, that absence is the first finding, because otherwise the report becomes an unsolicited hardening standard and every remediation dies in committee. On telco estates the baseline question has a second layer: national regulatory requirements and interconnect mandates (GSMA FS.11-style guidance) may dictate TLS properties for specific flows, so the same configuration can be compliant on one segment and a violation on another. My discipline is to present protocol-floor, cipher-suite, key-size, and certificate-lifetime findings against the named baseline, ranked by exploitability rather than by scanner severity.

## Certificates: the identity half of the protocol

Cipher review without certificate review is half an assessment. The certificate findings that matter operationally: wildcard certificates shared across security zones (compromise of any host holding the private key compromises every identity the wildcard can impersonate -- the span, again), private keys sitting on appliances with no lifecycle owner, expired or broken revocation infrastructure (the OCSP responder returning errors nobody monitors, the CRL endpoint on a decommissioned host), and long-lived certificates that outlast the staff who know they exist. Internal PKI deserves its own section, and the question that opens it is uncomfortable: who can ask your issuing CA for a certificate, and what stops them? Are intermediate CAs offline, are ADCS certificate templates constrained against the ESC1-ESC8 abuse classes, does the issuing CA validate the requester at all. A TLS configuration can be modern in every cipher respect and still be anchored to a private CA that will issue a certificate for any name to anyone who asks.

## The operator decision path

TLS reviews fork early, and the forks decide whether the deliverable is a checklist or an argument. Fork one: scan the register or scan the wire? The tempting option is the register -- it is a spreadsheet, it is orderly, and it is the wrong turn nine times out of ten, because the unregistered hosts are where the unmanaged protocol survivors live. The right move is deriving the target list from routing and segmentation data. Fork two: how is a legacy-protocol finding rated? Tempting option: by protocol weakness, uniformly, because the scanner says so. Wrong turn -- the same SSLv3 listener is a critical on the payment interconnect and an advisory on the PDU management card, and flattening them into one severity tells the client to spend a week on the wrong host. The span lens fixes this: rate by what interception of that flow buys the attacker. Fork three, the one operators fumble under time pressure: retest after remediation or trust the change tickets? Tempting option: trust the tickets, close the engagement. Wrong turn -- the retest is cheap and reliably finds the forgotten listener, the second VIP, the appliance whose config was staged but never committed.

## The arithmetic of keys and grades

The numbers in this review are small and honest, and putting them in front of clients settles debates that opinions do not. Cipher strength: a 2048-bit RSA key and a P-256 ECDSA key offer comparable security margins, but the ECDSA certificate and its chain are about 3 to 4 times smaller on the wire -- a full RSA handshake chain runs 4 to 6 KB against under 2 KB for ECDSA -- which on a mobile-facing estate is latency worth arguing for. Protocol cost: TLS 1.3 needs one round trip before application data versus two for TLS 1.2 full handshakes, so at 50 ms per round trip every TLS 1.2 handshake burns 50 ms a TLS 1.3 host does not. Session ticket arithmetic, the finding nobody prices: TLS 1.2 session ticket keys that never rotate extend the effective forward-secrecy window from the session lifetime to the ticket key's lifetime -- on two estates I found ticket keys unchanged since the appliance was racked, and identical keys across a farm mean one host's memory decrypts every host's sessions.

## Protocol history as a map of patch discipline

The TLS findings on an estate are also a timeline of its maintenance culture, and I read them that way. Heartbleed (CVE-2014-0160), POODLE, DROWN (CVE-2016-0800, where SSLv2 anywhere on a host's key undermined TLS), ROBOT's return of Bleichenbacher oracle attacks against RSA key exchange: each era left survivors, and each survivor tells you which upgrade cycles were skipped. A server still offering SSLv3 or TLS 1.0 on a management interface in the current decade is not primarily a cryptographic finding -- it is evidence that a class of hosts has escaped every remediation program for years. The review should connect TLS posture to vulnerability management explicitly: which fleet percentages still expose legacy protocols, and whether the exception register has owners and expiry dates.

## The economics table and the inventory from the wire

The economics table that frames the whole report:

| Weakness | Attacker cost to exploit | Remediation cost | Priority logic |
|---|---|---|---|
| TLS 1.0/1.1 enabled | downgrade tooling, minutes | config line plus test | high on sensitive flows, low elsewhere |
| RSA key exchange (no PFS) | requires key compromise or oracle | cipher policy change | medium, future-proofing |
| Shared wildcard key across zones | one host compromise | per-zone re-issue automation | high -- blast radius |
| No revocation checking on internal mTLS | on-path with stolen cert | CRL/OCSP infrastructure | high on management planes |
| EOL protocol on management interface | trivial interception | retire or segment the host | highest -- signals unmanaged estate |

What the table says: remediation priority is a function of who can reach the endpoint and what the identity authorizes, not of the protocol weakness in the abstract. The certificate inventory half of that table comes from the wire, not from the asset register:

```bash
for h in web01.corp.local vpn.corp.local sbc.corp.local; do
 echo | openssl s_client -connect $h:443 -servername $h 2>/dev/null \
 | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
done # issuer, validity window, and SAN leakage in three lines per host
```

## Opsec and cost accounting

TLS scanning has a reputation for being free that it only partly deserves, and honest accounting prevents the two classic engagement incidents. The passive-ish layer -- certificate pulls, protocol version probes, single handshakes -- costs one connection per check and is invisible anywhere. The active layer is where cost lives: cipher enumeration negotiates dozens of handshakes per host in seconds, and on the fragile long tail (old management cards, embedded appliance web servers) that burst has crashed hosts on me. A testssl run against a modern nginx is 30 seconds of negligible load; the same run against an unpatched appliance web interface is the single most likely way to take a management plane offline in this entire discipline. My rules: fingerprint the server first, throttle the fragile-looking ones, and leave the truly ancient cards for the client to probe in a change window. The loudest step is the wide nmap cipher sweep -- hundreds of thousands of half-open handshakes read as a scan event -- so it gets an agreed window and a whitelisted source IP. The quietest step, and the one with the longest artifact life, is certificate transparency: every certificate I cause to be issued is a permanent public record of the test, and I avoid causing issuance at all.

## Failure modes: how the review misreads the estate

The characteristic failure is the SNI trap: a scanner that does not send the right ServerName extension enumerates the default vhost's certificate and ciphers, and the operator records certificate findings for a name the listener never serves -- I have seen wildcard decisions made on exactly this artifact. The recovery is per-name scanning with `-servername` set for every vhost on every IP; the wrong one is accepting the default-vhost answer because the tool did not complain. The appliance failure is the hang: testssl wedges on a management card that parses TLS badly, the operator kills the scan, and the host enters the report as "not tested" -- the right recovery is a minimal manual probe (one `openssl s_client` per protocol version), and the wrong one is leaving the most fragile, least-patched host as the least-known host in the report. The baseline failure is the uniform grade: every legacy-protocol host filed at the same severity, which reads as thoroughness and functions as noise; the recovery is the span-and-reachability rating from the decision path. And the quietest failure is the retest that validates the wrong listener: the client remediates `web01:443`, the retest passes, and nobody notices `web01:8443` still negotiating TLS 1.0.

## What I actually recommend

Prescriptive outputs beat advisory outputs here. Recommend a specific protocol floor (TLS 1.2 minimum with TLS 1.3 preferred), a concrete cipher policy built on AEAD suites with forward secrecy (ECDHE with AES-GCM or ChaCha20-Poly1305), certificate lifetimes aligned with the automation the client actually runs, and -- the recommendation that changes outcomes -- certificate and key inventory as a maintained asset class with owners. For the internal estate, the single control that changes the most is mTLS or at minimum certificate validation on management and replication planes, because those flows are where an on-path attacker does the most damage and where opportunistic TLS protects nothing. I close the review by re-testing the remediated listeners after the client's change window; TLS hardening is one of the few finding classes where verification is cheap and clients actually do the work.

## What the defender still sees

Even where TLS does its job, the protocol leaves telemetry: handshake metadata (JA3 and JA4 fingerprints of clients, which flag hostile tooling that impersonates browsers badly), certificate transparency logs (every certificate issued for your names, including ones you did not request -- CT monitoring is the early-warning system for the internal CA being abused), and OCSP/CRL request volumes (a revocation-check spike against your responders from unexpected sources is reconnaissance or compromise of clients). Concrete identifiers: alert on CT log entries for your domains from unregistered issuers; alert on TLS handshakes offering SSLv3/TLS 1.0 on segments declared modern; track session ticket key rotation age and certificate expiry dates as monitored metrics with ownerless-certificates-as-incidents policy. The pattern that recurs: on three estates, CT monitoring found certificates for hostnames nobody owned up to -- one was a forgotten wildcard issued to a contractor's automation, still valid.

## The dialectic: TLS as deployed, defended at full strength, then challenged

State the defense better than any hardening guide. Modern TLS deployment is a solved engineering problem when done whole: TLS 1.3 (or 1.2 with an AEAD-only suite list), ECDHE everywhere so forward secrecy is structural, ECDSA certificates with automated rotation, OCSP stapling, HSTS with preload, CT monitoring over your own names. Against that configuration, passive interception is dead, downgrade is dead, and key-theft windows shrink to the rotation interval.

The bypass evolution, in the order it ran: protocol attacks (POODLE, DROWN, ROBOT, Logjam) answered by floor hardening and cipher policy; implementation attacks (Heartbleed, unrotated ticket keys, shared wildcards) answered unevenly by lifecycle work; and now the identity layer -- mis-issued certificates from internal CAs, CT-visible names nobody owns, mTLS validation disabled on management planes, client fingerprinting turning the handshake into a tracker. Where does the defense genuinely hold? At the cryptographic core: no attacker I have seen breaks the math of a correctly configured handshake. Where it fails: at every seam where a human or an appliance touches the identity the math protects -- the CA, the key custody, the validation toggle someone turned off in 2017.

## End-to-end trace: one handshake, from TCP SYN to application byte

Follow one artifact: a browser connecting to web01.corp.local over TLS 1.3.

1. DNS and TCP, "name -> socket": the connection opens to 443; this hop is where SNI-aware scanning can already differ from what the client will see.
2. ClientHello, "socket -> proposal": the client sends supported versions, key shares (x25519), cipher suites, ALPN, and SNI web01.corp.local -- omit SNI and the default vhost answers, the classic scan trap.
3. ServerHello and key agreement, "proposal -> shared secret": both sides derive handshake secrets via ECDHE -- no RSA-encrypted premaster secret anywhere, so a stolen server key decrypts nothing past authentication.
4. Encrypted extensions and certificate, "secret -> identity proof": the certificate chain arrives inside the encrypted flight with stapled OCSP; the client validates chain, name match against SNI, validity, revocation.
5. Finished, "identity proof -> authenticated channel": Finished messages bind the handshake transcript; the channel is authenticated and the application byte leaves.
6. Session resumption, "channel -> next channel": a ticket or PSK skips the round trip next time -- the unrotated ticket key is the forward-secrecy asterisk.

## The same weakness, three tiers of attacker

A script kiddie runs testssl.sh against the external range and reports every B-grade,.

An organized intrusion set does not attack handshakes: they harvest keys and tickets. A compromised appliance's ticket keys decrypt captured traffic retroactively, a wildcard key lifted from one web server impersonates the zone, an internal CA with open enrollment issues a cert for the mail host -- no protocol weakness required.

The advanced actor targets issuance itself: compromise the enrollment pipeline (an ACME account, ) and every subsequent certificate is attacker-approved, confirmed legitimate by every TLS control; no handshake anomaly exists to detect. Tier one generates scanner noise, tier two generates inventory drift, tier three generates nothing outside the PKI -- which is why I rank internal-CA questions above every cipher question.

## A detection rule for the identity layer

The CT-monitoring rule that catches mis-issuance early, in Sigma against CT feed ingestion:

```yaml
title: Certificate Issued for Corporate Name from Unregistered Issuer
id: 8d3f2a91-6c47-4e20-b5a8-1f9d47c3e2b0
status: stable
logsource:
 category: certificate_transparency
detection:
 selection_domain:
 name|endswith: '.corp.example'
 filter_known_issuers:
 issuer_o:
 - 'Example Corp PKI'
 - 'DigiCert Inc'
 - "Let's Encrypt"
 condition: selection_domain and not filter_known_issuers
falsepositives:
 - new legitimate issuer during PKI migration
tags:
 - attack.t1587
 - attack.t1552
```

The false-positive budget: the only recurring noise is PKI migrations and a security product issuing certificates for your domain; . Everything else that fires is a certificate for your name that you did not cause, precisely the event class that preceded every identity-layer incident I have worked. The budget holds because CT volume for a corporate namespace is small; at CDN scale the variant must alert on issuer changes per name instead.

## What I would hunt next

Three adjacent surfaces. First, the non-HTTP TLS estates: SBCs, Diameter/TLS interconnects, database replication, MQTT brokers -- all speak TLS with none of the web ecosystem's tooling,. Second, client-side trust stores: pinned roots and injected enterprise CAs on endpoint fleets decide which mis-issuance succeeds, and nobody inventories them. Third, post-quantum rollout drift: hybrid X25519+ML-KEM deployments are arriving asymmetrically across load-balancer fleets, and a mixed estate silently routes some flows through weaker agreement paths.

**The line I will sign: TLS review is not about ciphers -- it is about who can impersonate whom, and every weak configuration is a name the estate lets someone steal.**

## Proof of concept

`v5-poc/ssl-tls-configuration-review-poc.py` is the audit engine: it grades an endpoint from wire facts alone -- protocol floor (any pre-1.2 floor is an automatic F in 2026), cipher markers (RC4/DES/NULL/EXP), and handshake verification -- using only the Python standard library, and it grades captured `openssl s_client -brief` output offline for estates you can only touch from a jump host. The core grader:

```
PROTOCOL_FLOOR = {"TLSv1": "F", "TLSv1.1": "F", "TLSv1.2": "B", "TLSv1.3": "A"}

floor = PROTOCOL_FLOOR.get(result.get("protocol", ""), "?")
for marker in BAD_CIPHER_MARKERS:
    if marker in result["cipher"].upper():
        result["flags"].append("weak-cipher:" + marker)
        floor = "F"
result["grade"] = floor
```

Expected output: one `[audit]` line per endpoint with protocol, grade, and flags -- the selftest grades a TLS 1.2 handshake B and an RC4/TLSv1 handshake F with `weak-cipher:RC4` -- then `[grade] F endpoints: 1 / 2 graded`.

## The lab

`v5-lab/ssl-tls-configuration-review-lab.yml` stands up two nginx listeners in one command: a strong one (TLS 1.3, modern ciphers) and a deliberately weak one (TLS 1.0/1.1, RC4/3DES, 1024-bit cert expiring in 3 days). Audit ports 8443 and 9443 and watch the grades separate.

---


**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior layer

### Where it breaks at scale
Scanner grade A/B is compliance; the senior surface is *protocol posture under adversarial positions* — the cipher selection that matters when the attacker is on the same link, the renegotiation and session-ticket behaviors that survive in unusual client configurations, and the trust-store decisions (which intermediate CAs, which pinning, what happens when the pinned chain fails). At scale you are reviewing TLS as an identity system, not a checkbox.

### The advanced variant
Three lines past configuration: *mTLS deployments* tested for what they actually authenticate (the client-cert that authenticates the device but authorizes the user, the bypass path when one vhost forgets `ssl_verify_client`), *certificate-lifecycle risk* (the ACME automation whose account compromise is a domain-validation bypass, the wildcard key stored where three teams can read it), and *the downgrade surface* — testing whether the estate's own legacy exceptions (that one API that needs TLS 1.0) are reachable from positions an attacker holds. The advanced artifact is a per-listener decision record: what each listener trusts, and what that trust costs.

### The hand-off
The listener inventory feeds `load-balancer-security-review` and `proxy-waf-assessment-notes`; the management-plane posture pairs with `vpn-assessment-methodology`; the cipher-era crypto literacy connects to `kerberos-attack-cheatsheet`'s etype analysis.
