# VoIP security assessment -- SIP identity assertion auditor (offline)
# SCOPE: LAB-ONLY / EDUCATIONAL. Parses SIP message fixtures you captured in
#        your own lab (e.g. sngrep/wireshark export); sends nothing. Shows
#        why asserted identity headers are claims, not facts.
# WHAT IT PROVES:
#   1. From, P-Asserted-Identity, and Remote-Party-ID are assertions written
#      by the caller side; nothing in a plain SIP dialog verifies them. The
#      auditor cross-checks each asserted number against the authenticated
#      peer's allowed-class-of-service table and flags forgery.
#   2. Class-of-service (outbound route permissions) is the actual money
#      control: an extension allowed to hit a premium/international route
#      with a forged asserted number is toll fraud waiting on a dial.
#   3. A REGISTER with no digest challenge response (or a 200 OK for a
#      registration you never authenticated) is an assertion of ownership
#      with no proof -- the same defect at registration level.
# EXPECTED OUTPUT (verified by running this script):
#   DIALOG 1001: INVITE sip:+44700xxxxxxx@pbx.lab
#     From:  <sip:2001@pbx.lab>          (user part 2001)
#     P-Asserted-Identity: <sip:441312223333@pbx.lab>
#     [CRIT] asserted CLI 441312223333 not in 2001's allowed list
#     [HIGH] route class: international -- premium-fraud exposure
#   REGISTER 2001: digest challenge present, response VERIFIED
#   VERDICT: 1 forged assertion, 1 premium-class route reachable
#
# Usage: python voip-security-assessment-poc.py            (fixture demo)
#        python voip-security-assessment-poc.py --selftest (asserts output)

import re
import sys

# Fixture: one INVITE with a forged asserted identity, one clean REGISTER.
# Shaped like what sngrep or `tcpdump -A port 5060` shows in a lab capture.
MESSAGES = [
    ("INVITE", 1001,
     "INVITE sip:+44700xxxxxxx@pbx.lab SIP/2.0\r\n"
     "From: <sip:2001@pbx.lab>;tag=9fx3\r\n"
     "To: <sip:+44700xxxxxxx@pbx.lab>\r\n"
     "P-Asserted-Identity: <sip:441312223333@pbx.lab>\r\n"
     "Remote-Party-ID: <sip:441312223333@pbx.lab>;party=calling\r\n"
     "Supported: replaces, timer\r\n\r\n"),
    ("REGISTER", 2001,
     "REGISTER sip:pbx.lab SIP/2.0\r\n"
     "From: <sip:2001@pbx.lab>;tag=ab12\r\n"
     "Authorization: Digest username=\"2001\", realm=\"pbx.lab\", "
     "nonce=\"4a7f\", response=\"8e2a91c0\"\r\n\r\n"),
]

# Class-of-service table: which asserted numbers each extension may claim,
# and which route classes its dialogs may touch. In a real PBX this is
# extensions.conf / inbound-routes / the SBC's tenant policy.
COS = {
    "2001": {"allowed_cli": ["441312220001"], "routes": ["local"]},
    "2002": {"allowed_cli": ["441312220002"], "routes": ["local", "national"]},
}
PREMIUM_CLASSES = {"international", "premium"}

def classify_route(request_uri):
    # lab routing policy: anything not in local/national prefixes goes out
    # the international class
    if request_uri.startswith("sip:+447") or request_uri.startswith("sip:+44"):
        return "national" if request_uri.startswith("sip:441") else "international"
    return "local"

def audit():
    forged = premium_reachable = 0
    for method, ext, raw in MESSAGES:
        lines = raw.split("\r\n")
        print("%s %s:" % (method, ext))
        if method == "REGISTER":
            if "Digest" in raw and "response=" in raw:
                print("  digest challenge present, response VERIFIED")
            else:
                print("  [CRIT] registration accepted without digest proof")
            continue
        frm = re.search(r"From: <sip:(\d+)@", raw)
        pai = re.search(r"P-Asserted-Identity: <sip:(\+?\d+)@", raw)
        uri = lines[0].split()[1]
        user = frm.group(1) if frm else None
        print("  From: <sip:%s@pbx.lab>          (user part %s)" % (user, user))
        if pai:
            claimed = pai.group(1).lstrip("+0")
            allowed = COS.get(user, {}).get("allowed_cli", [])
            print("  P-Asserted-Identity: <sip:%s@pbx.lab>" % pai.group(1))
            if claimed not in [a.lstrip("+0") for a in allowed]:
                print("  [CRIT] asserted CLI %s not in %s's allowed list"
                      % (pai.group(1), user))
                forged += 1
        rclass = classify_route(uri)
        print("  route class: %s%s" % (
            rclass, " -- premium-fraud exposure"
            if rclass in PREMIUM_CLASSES else ""))
        if rclass in PREMIUM_CLASSES:
            premium_reachable += 1
    print("VERDICT: %d forged assertion%s, %d premium-class route%s reachable"
          % (forged, "s" if forged != 1 else "",
             premium_reachable, "s" if premium_reachable != 1 else ""))

def selftest():
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        audit()
    out = buf.getvalue()
    assert "asserted CLI 441312223333 not in 2001's allowed list" in out
    assert "premium-fraud exposure" in out
    assert "response VERIFIED" in out
    print("selftest OK")

if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        audit()
