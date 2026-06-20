"""
Business logic and validation for cyber threat intelligence operations.
"""

from __future__ import annotations

from typing import Any

from config import Config
from models.threat_model import Threat, threat_repository
from utils.logger import get_logger

logger = get_logger("cti_platform.service")


class ValidationError(Exception):
    """Raised when incoming threat data fails validation rules."""

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


class ThreatNotFoundError(Exception):
    """Raised when a requested threat id does not exist."""

    def __init__(self, threat_id: str) -> None:
        self.threat_id = threat_id
        self.message = "Threat not found"
        super().__init__(self.message)


class ThreatService:
    """
    Service layer encapsulating threat CRUD operations and validation.

    Controllers delegate to this class to keep HTTP concerns separate
    from business rules and data access.
    """

    def __init__(self, config: type[Config] | None = None) -> None:
        """
        Initialize the threat service.

        Args:
            config: Optional configuration class override (used in tests).
        """
        self._config = config or Config
        self._repository = threat_repository

    def _validate_required_fields(self, data: dict[str, Any], fields: list[str]) -> None:
        """
        Ensure all required fields are present and non-empty.

        Args:
            data: Incoming request payload.
            fields: List of field names that must be provided.

        Raises:
            ValidationError: If any required field is missing or blank.
        """
        missing = [
            field
            for field in fields
            if field not in data or not str(data[field]).strip()
        ]
        if missing:
            raise ValidationError(f"Missing required field(s): {', '.join(missing)}")

    def _validate_severity(self, severity: str) -> None:
        """
        Validate that severity is one of the allowed values.

        Args:
            severity: Severity string from the request payload.

        Raises:
            ValidationError: If severity is not Low/Medium/High/Critical.
        """
        if severity not in self._config.VALID_SEVERITIES:
            allowed = ", ".join(sorted(self._config.VALID_SEVERITIES))
            raise ValidationError(
                f"Invalid severity '{severity}'. Allowed values: {allowed}"
            )

    def create_threat(self, data: dict[str, Any]) -> Threat:
        """
        Validate and persist a new threat intelligence record.

        Args:
            data: Request body containing threat attributes.

        Returns:
            Newly created Threat instance.

        Raises:
            ValidationError: If required fields or severity are invalid.
        """
        self._validate_required_fields(
            data,
            ["organization", "threat_type", "threat_value", "severity"],
        )
        self._validate_severity(data["severity"])

        threat = self._repository.create(data)
        logger.info(
            "Threat created successfully | id=%s | org=%s | type=%s",
            threat.id,
            threat.organization,
            threat.threat_type,
        )
        return threat

    def get_all_threats(self) -> list[Threat]:
        """
        Retrieve every threat record in the repository.

        Returns:
            List of all Threat instances.
        """
        threats = self._repository.get_all()
        logger.info("Retrieved %d threat record(s)", len(threats))
        return threats

    def get_threat_by_id(self, threat_id: str) -> Threat:
        """
        Fetch a single threat by its unique identifier.

        Args:
            threat_id: Threat id string (e.g. TH001).

        Returns:
            Matching Threat instance.

        Raises:
            ThreatNotFoundError: If no record exists for the given id.
        """
        threat = self._repository.get_by_id(threat_id)
        if threat is None:
            logger.warning("Threat lookup failed | id=%s", threat_id)
            raise ThreatNotFoundError(threat_id)

        logger.info("Threat retrieved | id=%s", threat_id)
        return threat

    def update_threat(self, threat_id: str, data: dict[str, Any]) -> Threat:
        """
        Update allowed fields on an existing threat record.

        Only severity, description, and verification_status may be changed.

        Args:
            threat_id: Identifier of the threat to update.
            data: Partial update payload.

        Returns:
            Updated Threat instance.

        Raises:
            ValidationError: If no valid fields provided or severity is invalid.
            ThreatNotFoundError: If the threat id does not exist.
        """
        if not data:
            raise ValidationError("No update fields provided")

        invalid_fields = set(data.keys()) - self._config.UPDATABLE_FIELDS
        if invalid_fields:
            allowed = ", ".join(sorted(self._config.UPDATABLE_FIELDS))
            raise ValidationError(
                f"Cannot update field(s): {', '.join(sorted(invalid_fields))}. "
                f"Allowed fields: {allowed}"
            )

        if "severity" in data:
            self._validate_severity(data["severity"])

        threat = self._repository.update(threat_id, data)
        if threat is None:
            logger.warning("Threat update failed | id=%s | reason=not_found", threat_id)
            raise ThreatNotFoundError(threat_id)

        logger.info("Threat updated successfully | id=%s", threat_id)
        return threat

    def delete_threat(self, threat_id: str) -> None:
        """
        Permanently remove a threat record from the repository.

        Args:
            threat_id: Identifier of the threat to delete.

        Raises:
            ThreatNotFoundError: If the threat id does not exist.
        """
        deleted = self._repository.delete(threat_id)
        if not deleted:
            logger.warning("Threat delete failed | id=%s | reason=not_found", threat_id)
            raise ThreatNotFoundError(threat_id)

        logger.info("Threat deleted successfully | id=%s", threat_id)
