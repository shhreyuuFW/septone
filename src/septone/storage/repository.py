"""Repository operations for scans, findings, and persistent triage records."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from septone.core.config import SafetyProfile
from septone.models.finding import (
    Confidence,
    ControlReference,
    Evidence,
    Finding,
    Severity,
    TriageState,
)
from septone.models.operation import ProtocolType
from septone.models.scan import ScanResult
from septone.security.redactor import PIIRedactor
from septone.storage.models import FindingRecord, ScanRecord, TriageRecord


class ScanSummary(BaseModel):
    """Lightweight metadata summary for a stored scan."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    target_base_url: str
    safety_profile: SafetyProfile
    started_at: datetime
    completed_at: datetime
    operations_scanned: int
    finding_count: int


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class ScanRepository:
    """Persists and retrieves scans with PII redaction and triage overlays."""

    def __init__(
        self,
        session: AsyncSession,
        *,
        redactor: PIIRedactor | None = None,
    ) -> None:
        self._session = session
        self._redactor = redactor or PIIRedactor()

    async def save_scan_result(self, result: ScanResult) -> None:
        """Redact and persist a ScanResult and its associated findings."""
        finding_records: list[FindingRecord] = []
        for raw_finding in result.findings:
            redacted = self._redactor.redact_finding(raw_finding)
            finding_records.append(
                FindingRecord(
                    scan_id=result.scan_id,
                    fingerprint=redacted.fingerprint,
                    rule_id=redacted.rule_id,
                    title=redacted.title,
                    description=redacted.description,
                    severity=redacted.severity.value,
                    confidence=redacted.confidence.value,
                    operation_id=redacted.operation_id,
                    endpoint=redacted.endpoint,
                    method=redacted.method,
                    protocol=redacted.protocol.value,
                    evidence_json=redacted.evidence.model_dump(mode="json"),
                    remediation=redacted.remediation,
                    cwe_id=redacted.cwe_id,
                    control_references_json=[
                        ref.model_dump(mode="json") for ref in redacted.control_references
                    ],
                    cvss_vector=redacted.cvss_vector,
                    cvss_score=redacted.cvss_score,
                    triage_state=redacted.triage_state.value,
                    detected_at=_ensure_utc(redacted.detected_at),
                )
            )

        scan_record = ScanRecord(
            scan_id=result.scan_id,
            target_base_url=result.target_base_url,
            safety_profile=result.safety_profile.value,
            started_at=_ensure_utc(result.started_at),
            completed_at=_ensure_utc(result.completed_at),
            operations_scanned=result.operations_scanned,
            errors_json=list(result.errors),
            findings=finding_records,
        )
        self._session.add(scan_record)
        await self._session.flush()

    async def get_triage_map(
        self,
        fingerprints: Sequence[str] | None = None,
    ) -> dict[str, TriageState]:
        """Load persistent triage states keyed by finding fingerprint."""
        if fingerprints is not None and len(fingerprints) == 0:
            return {}

        stmt = select(TriageRecord)
        if fingerprints is not None:
            stmt = stmt.where(TriageRecord.fingerprint.in_(list(fingerprints)))

        rows = (await self._session.scalars(stmt)).all()
        return {row.fingerprint: TriageState(row.triage_state) for row in rows}

    async def set_triage_state(
        self,
        fingerprint: str,
        state: TriageState,
        *,
        reason: str = "",
        updated_by: str = "local-user",
    ) -> TriageRecord:
        """Create or update persistent triage state for a finding fingerprint."""
        now = datetime.now(UTC)
        existing = await self._session.get(TriageRecord, fingerprint)
        if existing is None:
            record = TriageRecord(
                fingerprint=fingerprint,
                triage_state=state.value,
                reason=reason,
                updated_by=updated_by,
                updated_at=now,
            )
            self._session.add(record)
        else:
            existing.triage_state = state.value
            existing.reason = reason
            existing.updated_by = updated_by
            existing.updated_at = now
            record = existing

        await self._session.execute(
            update(FindingRecord)
            .where(FindingRecord.fingerprint == fingerprint)
            .values(triage_state=state.value)
        )
        await self._session.flush()
        return record

    async def get_scan_result(self, scan_id: str) -> ScanResult | None:
        """Fetch a persisted ScanResult and overlay persistent triage decisions."""
        stmt = (
            select(ScanRecord)
            .options(selectinload(ScanRecord.findings))
            .where(ScanRecord.scan_id == scan_id)
        )
        scan = await self._session.scalar(stmt)
        if scan is None:
            return None

        fingerprints = [row.fingerprint for row in scan.findings]
        triage_map = await self.get_triage_map(fingerprints)

        findings: list[Finding] = []
        for row in scan.findings:
            triage_state = triage_map.get(row.fingerprint, TriageState(row.triage_state))
            findings.append(
                Finding(
                    rule_id=row.rule_id,
                    title=row.title,
                    description=row.description,
                    severity=Severity(row.severity),
                    confidence=Confidence(row.confidence),
                    operation_id=row.operation_id,
                    endpoint=row.endpoint,
                    method=row.method,
                    protocol=ProtocolType(row.protocol),
                    evidence=Evidence.model_validate(row.evidence_json),
                    remediation=row.remediation,
                    cwe_id=row.cwe_id,
                    control_references=tuple(
                        ControlReference.model_validate(item)
                        for item in row.control_references_json
                    ),
                    cvss_vector=row.cvss_vector,
                    cvss_score=row.cvss_score,
                    triage_state=triage_state,
                    fingerprint=row.fingerprint,
                    detected_at=_ensure_utc(row.detected_at),
                )
            )

        return ScanResult(
            scan_id=scan.scan_id,
            target_base_url=scan.target_base_url,
            safety_profile=SafetyProfile(scan.safety_profile),
            started_at=_ensure_utc(scan.started_at),
            completed_at=_ensure_utc(scan.completed_at),
            operations_scanned=scan.operations_scanned,
            findings=findings,
            errors=list(scan.errors_json),
        )

    async def list_scans(self, *, limit: int = 50, offset: int = 0) -> list[ScanSummary]:
        """List stored scans ordered newest-first with finding counts."""
        stmt = (
            select(
                ScanRecord.scan_id,
                ScanRecord.target_base_url,
                ScanRecord.safety_profile,
                ScanRecord.started_at,
                ScanRecord.completed_at,
                ScanRecord.operations_scanned,
                func.count(FindingRecord.id).label("finding_count"),
            )
            .outerjoin(FindingRecord, FindingRecord.scan_id == ScanRecord.scan_id)
            .group_by(ScanRecord.scan_id)
            .order_by(ScanRecord.started_at.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(stmt)).all()
        return [
            ScanSummary(
                scan_id=row.scan_id,
                target_base_url=row.target_base_url,
                safety_profile=SafetyProfile(row.safety_profile),
                started_at=_ensure_utc(row.started_at),
                completed_at=_ensure_utc(row.completed_at),
                operations_scanned=row.operations_scanned,
                finding_count=int(row.finding_count),
            )
            for row in rows
        ]

    async def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan and its cascading findings, preserving triage memory."""
        scan = await self._session.get(ScanRecord, scan_id)
        if scan is None:
            return False
        await self._session.delete(scan)
        await self._session.flush()
        return True
