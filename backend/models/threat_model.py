"""
Threat data model and in-memory persistence layer.

In production this layer would be backed by a database and blockchain ledger;
the current implementation uses an in-memory store with sample seed data.
"""

from __future__ import annotations

import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class Threat:
    """
    Represents a cyber threat intelligence record shared on the platform.

    Attributes:
        id: Unique threat identifier (e.g. TH001).
        organization: Name of the reporting organization.
        threat_type: Category of the indicator (IP, domain, hash, etc.).
        threat_value: The indicator value itself.
        severity: Impact level (Low, Medium, High, Critical).
        description: Human-readable context about the threat.
        timestamp: ISO 8601 UTC creation timestamp.
        verification_status: Current verification state on the blockchain.
    """

    organization: str
    threat_type: str
    threat_value: str
    severity: str
    description: str
    id: str = ""
    timestamp: str = field(default_factory=_utc_now_iso)
    verification_status: str = "Pending"

    def to_dict(self) -> dict[str, Any]:
        """
        Serialize the threat record to a JSON-compatible dictionary.

        Returns:
            Dictionary representation of the threat.
        """
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Threat:
        """
        Create a Threat instance from a dictionary payload.

        Args:
            data: Raw dictionary containing threat field values.

        Returns:
            Populated Threat instance.
        """
        return cls(
            id=data.get("id", ""),
            organization=data["organization"],
            threat_type=data["threat_type"],
            threat_value=data["threat_value"],
            severity=data["severity"],
            description=data.get("description", ""),
            timestamp=data.get("timestamp", _utc_now_iso()),
            verification_status=data.get("verification_status", "Pending"),
        )


class ThreatRepository:
    """
    Thread-safe in-memory repository for threat intelligence records.

    Provides CRUD operations and auto-incrementing ID generation.
    """

    def __init__(self) -> None:
        """Initialize an empty threat store with a thread lock."""
        self._threats: dict[str, Threat] = {}
        self._lock = threading.Lock()
        self._counter = 0

    def _generate_id(self) -> str:
        """
        Generate the next sequential threat identifier.

        Returns:
            Identifier string in TH### format.
        """
        self._counter += 1
        return f"TH{self._counter:03d}"

    def seed_sample_data(self) -> None:
        """
        Populate the repository with sample threat intelligence records.

        Used for development, demos, and integration testing.
        """
        samples = [
            {
                "organization": "OrgA",
                "threat_type": "Malicious IP",
                "threat_value": "185.100.50.20",
                "severity": "High",
                "description": "Known botnet C2 server",
                "timestamp": "2026-06-17T12:00:00Z",
                "verification_status": "Pending",
            },
            {
                "organization": "OrgB",
                "threat_type": "Phishing Domain",
                "threat_value": "secure-login-update.com",
                "severity": "Critical",
                "description": "Credential harvesting site impersonating a major bank",
                "timestamp": "2026-06-16T09:30:00Z",
                "verification_status": "Verified",
            },
            {
                "organization": "OrgC",
                "threat_type": "Malware Hash",
                "threat_value": "a1b2c3d4e5f6789012345678901234567890abcd",
                "severity": "Medium",
                "description": "Ransomware payload SHA-256 hash",
                "timestamp": "2026-06-15T18:45:00Z",
                "verification_status": "Pending",
            },
        ]

        with self._lock:
            for sample in samples:
                threat_id = self._generate_id()
                self._threats[threat_id] = Threat(id=threat_id, **sample)

    def create(self, data: dict[str, Any]) -> Threat:
        """
        Insert a new threat record into the repository.

        Args:
            data: Validated threat field values (without id/timestamp).

        Returns:
            Newly created Threat with generated id and timestamp.
        """
        with self._lock:
            threat_id = self._generate_id()
            threat = Threat(
                id=threat_id,
                organization=data["organization"],
                threat_type=data["threat_type"],
                threat_value=data["threat_value"],
                severity=data["severity"],
                description=data.get("description", ""),
            )
            self._threats[threat_id] = threat
            return threat

    def get_all(self) -> list[Threat]:
        """
        Retrieve all threat records ordered by id.

        Returns:
            List of all Threat instances in the repository.
        """
        with self._lock:
            return list(self._threats.values())

    def get_by_id(self, threat_id: str) -> Threat | None:
        """
        Look up a single threat by its identifier.

        Args:
            threat_id: Unique threat id (e.g. TH001).

        Returns:
            Threat if found, otherwise None.
        """
        with self._lock:
            return self._threats.get(threat_id)

    def update(self, threat_id: str, updates: dict[str, Any]) -> Threat | None:
        """
        Apply partial updates to an existing threat record.

        Args:
            threat_id: Identifier of the threat to update.
            updates: Dictionary of fields to change.

        Returns:
            Updated Threat if found, otherwise None.
        """
        with self._lock:
            threat = self._threats.get(threat_id)
            if threat is None:
                return None

            for key, value in updates.items():
                setattr(threat, key, value)

            return threat

    def delete(self, threat_id: str) -> bool:
        """
        Remove a threat record from the repository.

        Args:
            threat_id: Identifier of the threat to delete.

        Returns:
            True if the record was deleted, False if not found.
        """
        with self._lock:
            if threat_id in self._threats:
                del self._threats[threat_id]
                return True
            return False

    def reset(self) -> None:
        """Clear all records and reset the ID counter (used in tests)."""
        with self._lock:
            self._threats.clear()
            self._counter = 0


# Shared repository instance used across the application
threat_repository = ThreatRepository()
