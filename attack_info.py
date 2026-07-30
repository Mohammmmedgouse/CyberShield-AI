"""
Attack Knowledge Base
=====================
Plain-language explanation, likely cause, and precautions for every
category the ML model can output. These are the ACTUAL 10 classes
the model is trained on (from the UNSW-NB15 dataset's attack_cat
column). "Brute Force" is not one of them, so it is intentionally
left out here rather than faked — Brute Force attempts in this
dataset mostly fall under Exploits / DoS / Reconnaissance instead.
"""

ATTACK_INFO = {

    "Normal": {
        "explanation": "This traffic looks like ordinary, expected network activity with no signs of an attack.",
        "reason": "The connection pattern, packet sizes, and timing all match normal day-to-day usage.",
        "precautions": [
            "No action required.",
            "Continue routine monitoring.",
            "Keep logging enabled for future reference."
        ]
    },

    "DoS": {
        "explanation": "A Denial of Service (DoS) attempt — the attacker is trying to overwhelm a system so it can't respond to real users.",
        "reason": "Unusually high volume of traffic or repeated requests were sent in a short time window.",
        "precautions": [
            "Enable rate limiting on the affected service.",
            "Block or throttle the source IP address.",
            "Turn on DoS protection at the firewall or load balancer.",
            "Monitor server load and scale resources if needed."
        ]
    },

    "Exploits": {
        "explanation": "An attempt to take advantage of a known vulnerability or software bug to gain unauthorized access or control.",
        "reason": "The traffic pattern matches a known exploit signature targeting a service or application flaw.",
        "precautions": [
            "Patch and update the affected software immediately.",
            "Check for signs of unauthorized access.",
            "Restrict exposed services to trusted networks.",
            "Review vendor security advisories for the affected system."
        ]
    },

    "Fuzzers": {
        "explanation": "The attacker is sending random or malformed data to a system to find weaknesses or make it crash.",
        "reason": "Repeated malformed or unexpected input was detected being sent to a service.",
        "precautions": [
            "Validate and sanitize all incoming input.",
            "Update input-handling libraries and frameworks.",
            "Monitor for repeated crashes or unusual service restarts.",
            "Apply Web Application Firewall (WAF) rules if applicable."
        ]
    },

    "Backdoor": {
        "explanation": "Signs of a hidden entry point that lets an attacker bypass normal authentication and access the system later.",
        "reason": "Traffic matches patterns associated with backdoor/remote-access malware communication.",
        "precautions": [
            "Isolate the affected system from the network immediately.",
            "Run a full malware and rootkit scan.",
            "Reset all credentials on the affected machine.",
            "Review startup programs and scheduled tasks for unknown entries."
        ]
    },

    "Reconnaissance": {
        "explanation": "Someone is scanning or probing the network to gather information before a possible future attack.",
        "reason": "Repeated probing behavior such as port scans or service enumeration was detected.",
        "precautions": [
            "Block the scanning IP address.",
            "Enable intrusion detection/prevention alerts for scan patterns.",
            "Hide unnecessary open ports and services.",
            "Review firewall rules to limit exposed surface area."
        ]
    },

    "Generic": {
        "explanation": "A generic attack pattern — traffic that matches broad attack signatures without fitting a more specific category.",
        "reason": "The traffic triggered general attack-detection rules rather than a single specific technique.",
        "precautions": [
            "Investigate the flagged connection manually.",
            "Cross-check against firewall and IDS logs.",
            "Apply general security hardening (updates, strong passwords, MFA).",
            "Monitor the source for repeated flagged activity."
        ]
    },

    "Analysis": {
        "explanation": "Traffic associated with attempts to analyze or map the target system, such as scanning web ports or spam-based probing.",
        "reason": "The system observed probing behavior aimed at understanding the target's structure or software.",
        "precautions": [
            "Review web server and application logs closely.",
            "Restrict access to administrative interfaces.",
            "Keep web software and plugins updated.",
            "Apply rate limiting to public-facing endpoints."
        ]
    },

    "Shellcode": {
        "explanation": "The traffic contains code designed to give an attacker direct command-line control over the target machine.",
        "reason": "A payload pattern consistent with shellcode/remote code execution was detected.",
        "precautions": [
            "Disconnect the affected system from the network immediately.",
            "Run endpoint detection and response (EDR) / antivirus scans.",
            "Patch the vulnerability that allowed code execution.",
            "Report the incident and preserve logs for investigation."
        ]
    },

    "Worms": {
        "explanation": "Self-replicating malware activity that spreads automatically from system to system without user action.",
        "reason": "Traffic matches a pattern of automatic propagation to other hosts on the network.",
        "precautions": [
            "Isolate infected systems immediately to stop the spread.",
            "Patch the vulnerability the worm uses to propagate.",
            "Update antivirus/EDR signatures and run full scans network-wide.",
            "Segment the network to slow any further spread."
        ]
    },

}


def get_attack_info(attack_cat: str) -> dict:
    """Return knowledge-base info for a category, with a safe fallback."""
    return ATTACK_INFO.get(attack_cat, {
        "explanation": "Unrecognized category returned by the model.",
        "reason": "This category was not found in the knowledge base.",
        "precautions": ["Review this prediction manually."]
    })
