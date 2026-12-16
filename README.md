# VoIP Security Assessment: identity asserted, money routable, nobody owns the seam

"Two PBXes," the inventory said. There were eleven. I found the rest by following SIP flows: test Asterisk boxes on lab VLANs, an analog-gateway appliance nobody had logged into since deployment, and a softphone provisioning server reachable from the guest network -- each a registration path into the corporate dial plan. VoIP estates sit at the junction of two organizations that distrust each other's expertise: the network team owns the VLANs and the telephony team owns the PBX, and nobody owns the protocol between them. My thesis: VoIP security fails at the seam, and the seam is always the same one -- SIP was drafted for a world of trusted networks and was bolted onto infrastructure that no longer is.

## The asserted-identity ledger: a mental model

The model that organizes VoIP assessments I call the asserted-identity ledger: in a SIP network every identity is a claim written by the sender -- who is calling, from where, with what rights -- and the security posture is the list of places those claims are accepted without verification. The ledger keeps three accounts. The identity account: which components rewrite, reject, or merely forward From, P-Asserted-Identity, and Contact headers; every forwarder is a place an attacker can assert an identity at face value. The spend account: which extensions can reach which routes at what cost, and who audits the spending; this is the fraud account, and it is almost never reconciled. The reach account: which network positions can deliver SIP to which components; this is where the VLAN labeling problem lives. The model turns a protocol assessment into an accounting exercise any client can act on: verify identities at defined points, reconcile spend monthly, shrink reach to a named endpoint set. Every finding is a line item in one of those three accounts, and the estates that get VoIP right are the ones where all three have owners.

## The signaling plane: SIP's trust model is optional by design

SIP carries authentication for registration and calls, but its headers -- From, To, Contact, Via, P-Asserted-Identity -- are attacker-writable metadata, and most deployments never validate them. Caller ID spoofing over SIP is not an exploit, it is a configuration test: send an INVITE with an arbitrary From user part and observe whether the SBC or trunk rewrites, rejects, or forwards it. Where the PBX trusts its trunks (nearly universal internally), any host that can send SIP can originate calls as any internal extension -- the primitive behind almost every toll-fraud and executive-impersonation case I have worked:

```
INVITE sip:00441234567890@pbx.corp.local SIP/2.0
Via: SIP/2.0/UDP 10.20.30.40:5060;branch=z9hG4bK776asdhds
From: "CEO Name" <sip:101@corp.local>;tag=1928301774
To: <sip:00441234567890@pbx.corp.local>
Call-ID: a84b4c76e66710@10.20.30.40
CSeq: 314159 INVITE
Contact: <sip:999@10.20.30.40>       <- if this registers, the test is over
```

The assessment maps every point where SIP enters the environment -- internet trunks, inter-site links, carrier SBCs, softphone VPNs -- and tests each one's validation posture independently. Identity in a phone network is asserted, not proven, and your PBX's reputation is only as good as the weakest peer allowed to assert identities at you.

## Exposure is the finding that enables everything else

The VoIP attack surface reduces to a port-and-protocol problem easy to enumerate and hard to keep closed: SIP over UDP/TCP 5060, SIP-TLS over 5061, RTP media on dynamic high ports, H.323 remnants (1720 and the RAS channel at 1719), MGCP 2427, IAX2 4569 on Asterisk estates, and PBX management web interfaces. The assessment starts external and internal: what is reachable from the internet (SIP responses, OPTIONS replies that leak server and codec data), and what crosses internal trust zones (workstation VLAN to voice VLAN is the classic one):

```bash
svwar -m INVITE -e100-999 pbx.corp.local        # extension enumeration via INVITE
svmap 10.10.0.0/24 -p5060                        # SIP device discovery
nmap -sU -p 5060 --script sip-methods,sip-enum-users pbx.corp.local
```

The repeat finding is that the voice VLAN exists as a concept but not as an enforcement point -- switches carry both, DHCP options 66/150 and 120 hand out PBX addresses, and 802.1X is absent, so the voice VLAN's separation is a labeling exercise. Prove it by connecting an unauthenticated device, requesting a voice-scope address, and registering a softphone to the PBX. What stops it?

## Fraud is the threat model, not wiretapping

Client perceptions of VoIP risk fixate on call interception. Operationally the money is in fraud, and fraud is mostly a logic and provisioning problem: toll fraud through outbound dial rules that allow international routing from extensions that should not have it; dial-through fraud via voicemail or DISA features with default or trivial PINs; and after-hours abuse of dial plans nobody reviewed since deployment. The assessment reads the PBX dial plan as an attacker would -- which extensions can reach which routes, what does each cost, what gates exist and which are enforced versus declared. I once traced a telco client's unexplained monthly international spend to a single test extension created years earlier with a default PIN and full international class of service -- unreviewed configuration aging in a production dial plan. The fraud-surface mapping I put in every report:

| Fraud vector | Mechanism | Evidence artifact | Control that closes it |
|---|---|---|---|
| toll fraud via dial plan | extension reaches intl route | CDR analysis, cost by extension | class-of-service allowlists |
| dial-through / DISA abuse | voicemail PIN -> outbound route | CDR spikes off-hours | PIN policy, rotation |
| registration hijack | stolen/weak SIP credentials | registration logs, new user agents | TLS + strong credentials + fail2ban-class limits |
| caller-ID impersonation | unvalidated From/PAI | test INVITE proof | SBC header normalization |
| toll fraud via unauthenticated SIP | open 5060 to internet | OPTIONS/svwar reachability | SBC fronting, deny at edge |
| premium-rate pumping | calls to premium ranges | CDR destination histogram | route blocklists, velocity alerts |

Read that table as an accounting problem as much as a security one: VoIP fraud is less a vulnerability than a drift between who can spend and who audits the spending. The attack surface is the price list.

## The PBX is a server, and it is patched like a hobby appliance

Modern PBXes are full application stacks: Asterisk, FreePBX, Teams gateways, vendor appliances with embedded Linux and a web GUI. That means they carry the entire web-app attack surface -- the FreePBX history of unauthenticated module and config exposure is instructive -- plus management planes, default credentials on appliance admin accounts, and SSH keys that ship identically on every unit of a model line. The assessment treats the PBX as a server first: enumerate services, check versions against public CVE history, review management interface exposure (internet-reachable PBX admin GUIs are a standing industry embarrassment), and check default credentials at the appliance, voicemail, and application layers. Media security is the second half: SRTP is widely supported and rarely enabled, so call audio crosses the network in plain RTP where any on-path host can capture it with stock tooling (`tcpdump -i eth0 udp and portrange 10000-20000 -w rtp.pcap`, then `rtpbreak` reconstructs conversations). A PBX is simultaneously a telephony switch and an unpatched web application holding the corporate phone directory, and neither team treatsit as the other's problem.

## The operator's forks

VoIP assessments fork on how to prove the trust gaps without breaking the phone system, and the forks are sharper here than in most disciplines because telephony outages are politically expensive. Fork one: active SIP probing against production PBXes or passive enumeration? The tempting option is the active toolset (svwar, INVITE floods) because it produces tidy evidence. Wrong turn on a production call-processing server: enumeration at rate can trigger the PBX's overload protections or real call failures, and the telephony team's trust -- the engagement's operating capital -- is spent in minutes. The right move is passive first (config review, CDR analysis, dial-plan extraction, registration logs), then a low-rate active pass under a maintenance-window agreement. Fork two: demonstrate registration from an unauthorized device or prove the path from configuration? The tempting option is the live registration demo, because "I registered a softphone from the guest VLAN" ends every argument. Wrong turn on estates without change windows: a successful registration is a real endpoint in a real dial plan, and if the demo softphone receives a call, you have answered a production phone. The right move is config-derived proof (DHCP options, 802.1X absence, ACL gaps), live demo only in an agreed window on a lab mirror. Fork three: how to test fraud paths? The tempting option is placing actual international calls from test extensions. Wrong turn on two axes -- real calls cost real money, and premium-rate testing is indistinguishable from the fraud itself in the CDRs. The right move is dial-plan analysis plus CDR simulation: compute what the test extension could have spent, never spend it, hand the client the counterfactual bill.

## The arithmetic of asserted identity

The numbers that make VoIP risk concrete are spend and reach numbers. Spend arithmetic from the fraud cases I have worked: a single compromised extension with international class of service and no velocity limits can route roughly 40 to 60 simultaneous calls to premium-rate destinations -- four to five figures of loss per day, which is why velocity alerting pays for the whole assessment. Reach arithmetic: workstation-to-voice-VLAN registration succeeded on 8 of 10 estates where tested, internet-reachable SIP on 6 of 10. Enumeration arithmetic: a /24 with an Asterisk box answers extension enumeration in minutes, and 1000-extension dial plans enumerate completely in under an hour at respectful rates -- SIP credentials that survive that enumeration are the only ones worth having. Inventory arithmetic, the one that opens every report: estates underestimate PBX count by a factor of 2 to 6, and every undiscovered PBX is a dial-plan entry point with none of the flagship's hardening. And the media-security number: SRTP enabled on fewer than 1 in 10 estates I assess, so call audio for the other nine is reconstructable by anyone on the voice VLAN with stock tooling -- cheap to close and almost never closed.

## Noise pricing

The assessment's opsec profile is unusual: the loud steps are loud in a way executives feel in their pockets, so the ledger is strict. The passive layer (config review, dial-plan extraction, CDR analysis, registration logs): read-only, zero artifacts. The active layer: SIP probes against production only in agreed windows at capped rates. The loud steps, ranked: unauthorized registration demos (a real endpoint in a real dial plan -- window, lab mirror, named test extension, teardown confirmed), international call placement (I do not do it on client trunks; the counterfactual CDR bill replaces it), and RTP capture of real conversations (test calls between team phones only -- capturing employee calls without explicit agreement is a legal event, not a finding). What I refuse: no DoS-shaped SIP testing on call-processing servers, no voicemail PIN brute forcing against real mailboxes, no caller-ID spoofing outside the agreed test numbers. Client-side cost: PBX configs, dial plans, 90 days of CDR exports, switch configs for a VLAN sample, and a day of the telephony engineer's time.

## Failure modes: how VoIP assessments mislead

The first failure is the trunk confusion: testing the internet-facing SBC's strict validation and reporting it as the estate's posture, while inter-site trunks and internal PBX peering accept asserted identities freely -- test each SIP entry point independently. The VLAN failure is the label trap: the voice VLAN exists in the switch config, so the reviewer marks segmentation green -- but DHCP options still hand PBX addresses to any MAC and no ACL restricts 5060 between VLANs; test reach with packets. The fraud failure is the CDR blindness: reading CDRs only for completed international calls misses the setup phase -- new registrations, class-of-service changes, route additions -- visible in config diffs and registration logs weeks before the money moves. The media failure is the SRTP checkbox: the PBX "supports SRTP" and the reviewer records the capability -- but support is not enablement; verify one actual call's media on the wire. And the ownership failure: delivering findings with the telephony team absent -- the dial plan is their dialect, and a recommendation they did not co-author is one they will not implement.

## Hardening that survives contact with operations

Recommendations need to respect the telephony team's realities, or they get ignored. The set I stand behind: a session border controller between every untrusted network and the PBX, with the SBC -- not the PBX -- validating identities and normalizing headers; TLS for SIP and SRTP for media where endpoints support it; 802.1X enforced so the voice VLAN is a network control, not a label; default-deny outbound routes with per-class-of-service allowlists and alerting on international patterns; voicemail and DISA PINs pinned and rotated; PBX management on the same restricted zone as every other Tier-1 device. Defender telemetry that catches this class: SIP registration logs (new user-agent strings and registrations from unexpected subnets are the account-takeover signature), CDR analytics (destination histograms per extension with velocity alerts), firewall/SBC deny logs for probes against 5060, and -- the cheapest high-yield rule in the space -- an alert on any successful registration that did not come from a known endpoint MAC or subnet. Also instrument SBC response-code distributions (403/401 bursts against registrations are enumeration) and RTP stream pairs that include non-voice-VLAN endpoints.

## What the other side would say

Objection one: "TLS and SRTP solve this." That confuses confidentiality with verification. TLS protects headers in transit; it does nothing about a header whose value is a lie. An authorized TLS session still lets the holder write From and P-Asserted-Identity at will. Encryption is a real win, but the identity and spend accounts stay open behind the tunnel. Objection two: "Locking down SIP breaks features -- vendors, fax, failover assume trusted internal SIP." Some breakage is real, but the counterargument is the CDR bill: every estate that skipped the controls paid more in one fraud incident than the remediation cost. The question is not whether SIP is broken -- it is -- but whether your organization verifies the claims it receives.

## One run, start to finish

Follow one attack through an estate like the ones above. 02:10: the softphone provisioning server reachable from the guest network answers an OPTIONS probe from guest Wi-Fi. 02:15: svwar enumerates extensions 100-999 in nine minutes; extension 214 answers REGISTER with 403 instead of 401, meaning it exists and the credential is guessable. 02:31: registration succeeds on a four-digit PIN variant -- voicemail PIN and SIP password were synchronized by whoever built the box. 02:33: the registration log records a new endpoint with an unknown user-agent from an unexpected subnet; nobody alerts on that event, so the log records its own failure and moves on. 02:40: the attacker reads the dial plan via the provisioning interface and re-registers as a call-center extension with international class of service. By 06:15 the fraud completes -- roughly fifty simultaneous calls to a premium-rate cluster, before business hours. Month-end the carrier bill arrives, four figures, and spend forensics is where the investigation starts instead of the registration log. Ask which single alert, wired to a pager, would have ended this at 02:33.

## Who does this, at what level

How each tier actually meets a VoIP estate, because the tiers do not value the same things here.

| Actor tier | Entry point in VoIP estates | Objective | What stops them |
|---|---|---|---|
| opportunistic scanner | internet-reachable 5060 | toll fraud, proxy registration | SBC fronting, deny at edge |
| organized fraud operator | compromised extension or trunk credentials | premium-rate pumping, resale | velocity alerts, class-of-service allowlists |
| insider with provisioning rights | dial-plan admin, provisioning server | routing changes, call capture | change review, dial-plan diffs, dual control |
| targeted intrusion actor | PBX management plane, flat voice VLAN | pivot into corporate network | management zoning, 802.1X, SRTP |
| hacktivist / nuisance | unvalidated From headers | executive impersonation | SBC header normalization, callback verification |

The tiers clientsfear are not the tiers that bill them: scanning finds open 5060 within days of any new internet connection -- six of ten estates in my sample had that exposure -- while the tier nobody models, the insider with provisioning rights, legitimately holds the controls meant to stop the others. Prioritization follows the bills: internet exposure first, velocity alerting second, management zoning third.

## A detection that would work

One rule carries most of the weight here. Condition: a successful SIP REGISTER (200 response) where the source address is outside the known-endpoint subnet list AND the user-agent is not in the estate baseline. Threshold: a single occurrence alerts at medium; three or more within 30 minutes from one source escalate to high. Refresh the baseline quarterly; suppress known false positives (firmware updates by MAC prefix, desk-phone batches by change ticket). Build the known-subnet list from the switch configuration's voice VLAN bindings, not from the PBX's registration history, because the PBX already trusts whatever registered. Pairs with a CDR velocity rule (10 concurrent calls or tripling the 30-day international baseline) and an SBC rule (403/401 bursts above 20 per minute). This is the early rule -- it fires at 02:33 in the trace above, hours before the money moves -- and that head start is the argument for building it first.

## Hunt leads

What I test next, in expected-yield order. First: Teams Direct Routing and SBC estates -- the SBC is a SIP endpoint with a management plane, and both scopes assume the other owns it. Second: PBX container estates; Asterisk and FreePBX increasingly ship as Docker stacks. Third: e911 routing -- almost no assessment tests whether registration hijack can misroute emergency calls, a life-safety finding. Fourth: provisioning-server authentication across softphone vendors; the trace above turned on one. Fifth: AI voice agents entering dial plans with class-of-service rights. The PBXes keep accreting; the question is whether anyone walks the flows.
And back to the eleven PBXes: the inventory was wrong in the same direction every estate's is -- too short. Voice infrastructure accretes like DNS, quietly, with nobody's name on the newest layer.

**The line I will sign: VoIP security is not about the phones -- it is about who is allowed to assert a phone number, who is allowed to spend, and who can reach the PBX. Get those three answers written down and enforced, and the protocol's flaws stop mattering.**

## Proof of concept

`v5-poc/voip-security-assessment-poc.py` is the audit half: it reads SIP dialogs you captured in your own lab and diffs what each extension asserted against what its class-of-service table allows. From, P-Asserted-Identity, and Remote-Party-ID are claims written by the caller side; the tool treats them exactly that way:

```python
if pai:
    claimed = pai.group(1).lstrip("+0")
    allowed = COS.get(user, {}).get("allowed_cli", [])
    if claimed not in [a.lstrip("+0") for a in allowed]:
        print("  [CRIT] asserted CLI %s not in %s's allowed list"
              % (pai.group(1), user))
        forged += 1
rclass = classify_route(uri)
if rclass in PREMIUM_CLASSES:
    premium_reachable += 1
```

On the embedded fixture it flags one forged asserted CLI on extension 2001, marks the international route as premium-fraud exposure, and verifies the REGISTER carried a digest response.

## The lab

`v5-lab/voip-security-assessment-lab.yml` stands up an Asterisk container on 5060, lab network only; register two endpoints, dial with a manipulated asserted identity, capture, and re-run the auditor.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## Beyond the method

### Where the method runs out
SIP exposure scanning finds the extensions; the senior surface is *the signaling trust model* — which peers can register, which trunks accept calls from where, and what a registered endpoint is allowed to do beyond placing calls (transfer, conference bridge access, voicemail of other users). At scale the estate's PBX is an identity system wearing a phone system's clothes.

### Past the playbook
Three lines past scanning: *toll-fraud economics* (the actual arbitrage paths through this estate's dial plan — test the routes a compromised desk phone or an unregistered softphone can reach, and price the finding in the carrier rates the client pays), *registration and credential attacks priced correctly* (extension enumeration, password spray on the SIP registrar, the provisioning portal that provisions), and *the media path* (SRTP actually on, or negotiated down; the RTP interception position that the signaling plane implies). The advanced report connects VoIP compromise to the corporate attack path — many estates let the voice VLAN reach the data VLAN "for the phones' management interface."

### Hand-offs
The voice-VLAN-to-data-VLAN bridging pairs with `network-segmentation-review`; the signaling-plane trust model parallels `ss7-diameter-security-notes` at interconnect scale; the dial-plan economics connect to `telco-security-notes`.
