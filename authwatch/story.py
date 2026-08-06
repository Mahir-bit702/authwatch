"""Turn explainable alerts into correlated, human-readable incidents."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from itertools import groupby

from .analyzer import Alert


@dataclass(frozen=True)
class RuleProfile:
    title: str
    act: str
    narrative: str
    tactic: str
    technique_id: str | None
    technique_name: str | None
    recommendations: tuple[str, ...]


RULE_PROFILES: dict[str, RuleProfile] = {
    "BRUTE_FORCE": RuleProfile(
        title="The Lock Was Tested",
        act="ACT I — THE PROBE",
        narrative="Repeated authentication failures suggest an actor was testing credentials or password strength.",
        tactic="Credential Access",
        technique_id="T1110",
        technique_name="Brute Force",
        recommendations=(
            "Confirm whether the account owner recognizes the activity.",
            "Temporarily block or rate-limit the source IP.",
            "Reset exposed credentials and enforce multi-factor authentication.",
        ),
    ),
    "KNOWN_MALICIOUS_IP": RuleProfile(
        title="A Known Shadow Returned",
        act="ACT I — THE SIGNAL",
        narrative="The source matched a supplied threat-intelligence blocklist and deserves immediate validation.",
        tactic="Threat Intelligence",
        technique_id=None,
        technique_name=None,
        recommendations=(
            "Validate the indicator against current threat intelligence.",
            "Search other security logs for the same source IP.",
            "Block the indicator if organizational policy permits.",
        ),
    ),
    "NEW_COUNTRY": RuleProfile(
        title="A New Border Was Crossed",
        act="ACT II — THE IDENTITY SHIFT",
        narrative="The account authenticated from a country not previously observed in this dataset.",
        tactic="Initial Access",
        technique_id="T1078",
        technique_name="Valid Accounts",
        recommendations=(
            "Ask the account owner to confirm the location.",
            "Review device, session, and multi-factor authentication records.",
            "Revoke active sessions if the location is not recognized.",
        ),
    ),
    "IMPOSSIBLE_TRAVEL": RuleProfile(
        title="Two Places, One Identity",
        act="ACT II — THE IMPOSSIBLE JOURNEY",
        narrative="Successful logins occurred too far apart in time and distance to represent normal travel.",
        tactic="Initial Access",
        technique_id="T1078",
        technique_name="Valid Accounts",
        recommendations=(
            "Revoke the account's active sessions.",
            "Reset credentials and verify multi-factor authentication enrollment.",
            "Compare device fingerprints and source network ownership.",
        ),
    ),
    "ADMIN_LOGIN": RuleProfile(
        title="The Privileged Door Opened",
        act="ACT III — THE PRIVILEGED MOVE",
        narrative="A privileged account authenticated successfully and should be matched to an approved change or task.",
        tactic="Privilege Escalation",
        technique_id="T1078",
        technique_name="Valid Accounts",
        recommendations=(
            "Confirm the administrator login with the account owner.",
            "Review actions performed during the privileged session.",
            "Require phishing-resistant multi-factor authentication for administrators.",
        ),
    ),
}


@dataclass(frozen=True)
class Incident:
    incident_id: str
    started_at: datetime
    severity: str
    risk_score: int
    username: str
    source_ip: str
    title: str
    act: str
    narrative: str
    rules: tuple[str, ...]
    tactics: tuple[str, ...]
    techniques: tuple[dict[str, str], ...]
    recommendations: tuple[str, ...]
    evidence: tuple[Alert, ...]

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "started_at": self.started_at.isoformat(),
            "severity": self.severity,
            "risk_score": self.risk_score,
            "username": self.username,
            "source_ip": self.source_ip,
            "title": self.title,
            "act": self.act,
            "narrative": self.narrative,
            "rules": list(self.rules),
            "tactics": list(self.tactics),
            "techniques": list(self.techniques),
            "recommendations": list(self.recommendations),
            "evidence": [alert.to_dict() for alert in self.evidence],
        }


def build_incidents(alerts: list[Alert] | tuple[Alert, ...]) -> list[Incident]:
    """Group signals from the same login moment into explainable incidents."""
    ordered = sorted(alerts, key=lambda item: (item.timestamp, item.username, item.source_ip, item.rule))
    incidents: list[Incident] = []
    key = lambda item: (item.timestamp, item.username, item.source_ip)
    for (timestamp, username, source_ip), grouped in groupby(ordered, key=key):
        evidence = tuple(grouped)
        profiles = [RULE_PROFILES.get(alert.rule, _fallback_profile(alert.rule)) for alert in evidence]
        primary_index = max(range(len(evidence)), key=lambda index: evidence[index].risk_score)
        primary = profiles[primary_index]
        score = min(100, max(alert.risk_score for alert in evidence) + (len(evidence) - 1) * 4)
        rules = tuple(dict.fromkeys(alert.rule for alert in evidence))
        tactics = tuple(dict.fromkeys(profile.tactic for profile in profiles))
        techniques = tuple(
            {
                "id": profile.technique_id,
                "name": profile.technique_name,
                "tactic": profile.tactic,
            }
            for profile in _unique_techniques(profiles)
        )
        recommendations = tuple(
            dict.fromkeys(
                recommendation
                for profile in profiles
                for recommendation in profile.recommendations
            )
        )
        narratives = " ".join(dict.fromkeys(profile.narrative for profile in profiles))
        if len(evidence) > 1:
            narratives = f"Multiple independent signals converged on this login. {narratives}"
        digest = hashlib.sha256(
            f"{timestamp.isoformat()}|{username}|{source_ip}|{'|'.join(rules)}".encode("utf-8")
        ).hexdigest()[:12].upper()
        incidents.append(
            Incident(
                incident_id=f"AW-{digest}",
                started_at=timestamp,
                severity=_severity(score),
                risk_score=score,
                username=username,
                source_ip=source_ip,
                title=primary.title,
                act=primary.act,
                narrative=narratives,
                rules=rules,
                tactics=tactics,
                techniques=techniques,
                recommendations=recommendations,
                evidence=evidence,
            )
        )
    return sorted(incidents, key=lambda incident: incident.started_at, reverse=True)


def _unique_techniques(profiles: list[RuleProfile]) -> list[RuleProfile]:
    result: list[RuleProfile] = []
    seen: set[str] = set()
    for profile in profiles:
        if profile.technique_id and profile.technique_id not in seen:
            seen.add(profile.technique_id)
            result.append(profile)
    return result


def _severity(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def _fallback_profile(rule: str) -> RuleProfile:
    readable = rule.replace("_", " ").title()
    return RuleProfile(
        title=readable,
        act="UNCLASSIFIED SIGNAL",
        narrative="AuthWatch observed an authentication signal that requires analyst review.",
        tactic="Unclassified",
        technique_id=None,
        technique_name=None,
        recommendations=("Review the underlying authentication evidence.",),
    )
