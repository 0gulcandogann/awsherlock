"""Compare the IDs an answer cites with what the session's scans reported."""

from dataclasses import dataclass
import re

from awsherlock.agent.session import AgentSession
from awsherlock.leads import CORRELATION_RULES, investigation_leads

_CHECK_ID = re.compile(r"\bAWSH-[A-Z0-9]+-[0-9]+\b", re.IGNORECASE)
_PATTERNS = {rule.pattern_id for rule in CORRELATION_RULES}


@dataclass(frozen=True)
class Citations:
    unbacked: tuple[str, ...]
    explained_only: tuple[str, ...]


def check_citations(answer: str, session: AgentSession) -> Citations:
    upper = answer.upper()
    cited = {match.upper() for match in _CHECK_ID.findall(answer)}
    patterns = {pattern for pattern in _PATTERNS if pattern in upper}
    reported = {finding.id for scan in session.scans.values() for finding in scan.report.findings}
    reported |= session.workflow_checks
    if session.loads:
        from awsherlock.load.rules import evaluate

        reported |= {
            finding.check.identifier
            for measurement in session.loads.values()
            for finding in evaluate(measurement)
        }
    if patterns:
        reported |= {
            lead["pattern_id"]
            for scan in session.scans.values()
            for lead in investigation_leads(scan.snapshot, report=scan.report)["leads"]
        }
    missing = (cited | patterns) - reported
    return Citations(
        unbacked=tuple(sorted(missing - session.explained)),
        explained_only=tuple(sorted(missing & session.explained)),
    )
