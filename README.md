# SSL/TLS Configuration Review: the scan is ten percent of the job

TLS review is the most deceptively simple work in network pentesting: anyone can run testssl.sh, and almost nobody converts the output into decisions a client can act on. My position after years of reviewing configurations across web farms, load balancers, VPN gateways, SBCs, and management planes is that the scan is ten percent of the job -- the value is in what you scan, what reference you judge the results against, and which endpoints you deliberately saved for last. A cipher-grade report is a checklist; a TLS review is an argument about where the client's cryptographic trust actually ends.

## Where the scan fails -- the estate nobody registered

The classic failure is scanning what the asset register claims exists. The real TLS estate always contains hosts the register does not: appliance admin interfaces, database replication endpoints, legacy management cards on PDUs and UPSes, and the second listener on the load balancer nobody touched after the migration. I find the interesting TLS findings by scanning edges, not front doors -- take the IP inventory from the segmentation work and TLS-fingerprint every management and service port, not just 443. The second failure is trusting the scanner's letter grade: A+ and B collapse decisions the client needs separated, because a host can rate fine on ciphers while shipping a certificate with a shared 2048-bit RSA key across a dozen hosts, an OCSP URL that no longer resolves, and a SAN that leaks internal hostnames. Report the grade as one line and spend the space on the decisions behind it. The third failure is scanning only the external surface: the most exploitable TLS weaknesses I find -- cleartext replication protocols, TLS with client certificate validation disabled, ancient protocol versions on a backup VPN -- are internal, reachable only from the position an attacker already wants. The collection pass is mechanical:

```bash
testssl.sh --quiet --severity HIGH --csv tls-findings.csv web01.corp.local
nmap --open -p 443,8443,9443,636,989,992,993,995,5061 10.0.0.0/8 --script ssl-enum-ciphers -oA tls-sweep
```

The meaning underneath: the TLS estate is an identity estate, and nobody inventories identities by scanning only front doors.

## Reference baselines: whose standard are you grading against

Protocol and cipher analysis needs a reference, and the reference must be the client's own adopted standard, not a generic internet grade. If the client has adopted BSI TR-02102 or NIST SP 800-52 as its baseline, findings are deviations from that baseline and remediation has an owner. If they have no baseline, that absence is the first finding, because otherwise the report becomes an unsolicited hardening standard and every remediation dies in committee. On telco estates the baseline question has a second layer: national regulatory requirements and interconnect mandates (GSMA FS.11-style guidance for roaming and interconnect security) may dictate TLS properties for specific flows, so the same configuration can be compliant on one segment and a violation on another. The review has to hold both lenses. My discipline is to present protocol-floor, cipher-suite, key-size, and certificate-lifetime findings against the named baseline, ranked by exploitability rather than by scanner severity -- a TLS 1.0 listener on a payment flow outranks an RSA key exchange on an internal monitoring page, even though a scanner may score them similarly.

## Certificates: the identity half of the protocol

Cipher review without certificate review is half an assessment. The certificate findings that matter operationally: wildcard certificates shared across security zones (compromise of any host holding the private key compromises every identity the wildcard can impersonate), private keys sitting on appliances without export controls and with no lifecycle owner, expired or broken revocation infrastructure (the OCSP responder returning errors nobody monitors, the CRL endpoint on a decommissioned host), and long-lived certificates that outlast the staff who know they exist. Internal PKI deserves its own section, and the question that opens it is uncomfortable: who can ask your issuing CA for a certificate, and what stops them? Are intermediate CAs offline or on a domain controller, are ADCS certificate templates constrained against the ESC1-ESC8 abuse classes, does the issuing CA validate the requester at all. A TLS configuration can be modern in every cipher respect and still be anchored to a private CA that will issue a certificate for any name to anyone who asks -- and an attacker with that certificate defeats the client-side trust model the entire cipher suite exists to serve. CurveBall (CVE-2020-0601) demonstrated the class from the other side: a trust-store acceptance flaw in Windows' ECC handling let attacker-controlled parameters impersonate signing CAs, the reminder that the validation code is part of the configuration surface too.

## Protocol history as a map of patch discipline

The TLS findings on an estate are also a timeline of its maintenance culture, and I read them that way. Heartbleed (CVE-2014-0160), POODLE, DROWN (CVE-2016-0800, where SSLv2 anywhere on a host's key undermined TLS), ROBOT's return of Bleichenbacher oracle attacks against RSA key exchange: each era left survivors, and each survivor tells you which upgrade cycles were skipped. A server still offering SSLv3 or TLS 1.0 on a management interface in the current decade is not primarily a cryptographic finding -- it is evidence that a class of hosts has escaped every remediation program for years, and the segmentation team should be told which hosts those are. The review should therefore connect TLS posture to the vulnerability management process explicitly: which fleet percentages still expose legacy protocols, whether the exceptions have owners and expiry dates, and whether the exception register matches what the network actually serves. On the assessments where I have done this correlation, the TLS report became the client's most actionable inventory of unmanaged hosts -- more useful than any scanner-driven asset list they already had.

## Renegotiation, session resumption, and the interactions nobody tests

Between ciphers and certificates sits a layer that grades ignore and attackers do not: renegotiation behavior (insecure client-initiated renegotiation is a cheap DoS lever on servers that allow it), session ticket key management (TLS 1.2 session tickets whose keys never rotate on a farm silently extend forward secrecy's lifetime to the ticket key's lifetime, and identical ticket keys across a farm mean one host's key memory decrypts every host's sessions), and OCSP stapling state. None of these appear as red rows in a grade; all of them change what a compromise of one component actually buys. The economics table that frames the whole report:

| Weakness | Attacker cost to exploit | Remediation cost | Priority logic |
|---|---|---|---|
| TLS 1.0/1.1 enabled | downgrade tooling, minutes | config line plus test | high on sensitive flows, low elsewhere |
| RSA key exchange (no PFS) | requires key compromise or oracle | cipher policy change | medium, future-proofing |
| Shared wildcard key across zones | one host compromise | per-zone re-issue automation | high -- blast radius |
| No revocation checking on internal mTLS | on-path with stolen cert | CRL/OCSP infrastructure | high on management planes |
| EOL protocol on management interface | trivial interception | retire or segment the host | highest -- signals unmanaged estate |

What the table says: remediation priority is a function of who can reach the endpoint and what the identity authorizes, not of the protocol weakness in the abstract -- which is why the same finding gets a different rating on three segments of the same network. The certificate inventory half of that table comes from the wire, not from the asset register:

```bash
for h in web01.corp.local vpn.corp.local sbc.corp.local; do
  echo | openssl s_client -connect $h:443 -servername $h 2>/dev/null \
   | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
done   # issuer, validity window, and SAN leakage in three lines per host
```

## What I actually recommend

Prescriptive outputs beat advisory outputs here. Recommend a specific protocol floor (TLS 1.2 minimum with TLS 1.3 preferred), a concrete cipher policy built on AEAD suites with forward secrecy (ECDHE with AES-GCM or ChaCha20-Poly1305), ECDSA or sufficiently large RSA keys, certificate lifetimes aligned with the automation the client actually runs, and -- the recommendation that changes outcomes -- certificate and key inventory as a maintained asset class with owners, not a spreadsheet refreshed before audits. For the internal estate, the single control that changes the most is mTLS or at minimum certificate validation on management and replication planes, because those flows are where an on-path attacker does the most damage and where opportunistic TLS (the internal default) protects nothing. I close the review by re-testing the remediated listeners after the client's change window; TLS hardening is one of the few finding classes where verification is cheap and clients actually do the work, and the retest usually surfaces the forgotten listener on some appliance the first pass missed.

## What the defender still sees

Even where TLS does its job, the protocol leaves telemetry: handshake metadata (JA3 and JA4 fingerprints of clients, which flag hostile tooling that impersonates browsers badly), certificate transparency logs (every certificate issued for your names, including ones you did not request -- CT monitoring is the early-warning system for the internal CA being abused), and OCSP/CRL request volumes (a revocation-check spike against your responders from unexpected sources is reconnaissance or compromise of clients). Concrete identifiers: alert on CT log entries for your domains from unregistered issuers; alert on TLS handshakes offering SSLv3/TLS 1.0 on segments declared modern (evidence of drift or of a hidden legacy host); track session ticket key rotation age and certificate expiry dates as monitored metrics with ownerless-certificates-as-incidents policy. The pattern that recurs: on three estates, CT monitoring found certificates for hostnames nobody owned up to -- one was a forgotten wildcard issued by the internal CA to a contractor's automation, still valid. The internal CA never appears in a cipher scan, and it is the single most powerful TLS component in the building.

The line I will sign: TLS review is not about ciphers -- it is about who can impersonate whom, and every weak configuration is a name the estate lets someone steal.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
