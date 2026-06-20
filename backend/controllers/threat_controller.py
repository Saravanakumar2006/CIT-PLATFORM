"""
HTTP request handlers for threat intelligence API endpoints.

Translates Flask-RESTful requests into service calls and formats
standardized JSON responses for the client.
"""

from __future__ import annotations

from typing import Any

from flask import request
from services.threat_service import (
    ThreatNotFoundError,
    ThreatService,
    ValidationError,
)
from utils.logger import get_logger

logger = get_logger("cti_platform.controller")


class ThreatController:
    """
    Controller layer for threat CRUD operations.

    Handles request parsing, delegates to ThreatService, and builds
    consistent success/error response payloads.
    """

    def __init__(self, service: ThreatService | None = None) -> None:
        """
        Initialize the controller with an optional service override.

        Args:
            service: ThreatService instance (defaults to new instance).
        """
        self._service = service or ThreatService()

    @staticmethod
    def _error_response(message: str, status_code: int) -> tuple[dict[str, Any], int]:
        """
        Build a standardized error JSON response.

        Args:
            message: Human-readable error description.
            status_code: HTTP status code to return.

        Returns:
            Tuple of (response dict, HTTP status code).
        """
        return {"success": False, "message": message}, status_code

    @staticmethod
    def _get_json_body() -> dict[str, Any]:
        """
        Safely extract JSON body from the current Flask request.

        Returns:
            Parsed JSON dictionary, or empty dict if body is absent/invalid.
        """
        return request.get_json(silent=True) or {}

    def create_threat(self) -> tuple[dict[str, Any], int]:
        """
        Handle POST /api/threats — create a new threat record.

        Returns:
            Success response with created threat data, or error response.
        """
        data = self._get_json_body()
        logger.info(
            "API request | method=POST | path=/api/threats | org=%s",
            data.get("organization", "N/A"),
        )

        try:
            threat = self._service.create_threat(data)
            return {
                "message": "Threat created successfully",
                "data": threat.to_dict(),
            }, 201
        except ValidationError as exc:
            logger.error("Validation error on create | error=%s", exc.message)
            return self._error_response(exc.message, 400)

    def get_all_threats(self) -> tuple[dict[str, Any], int]:
        """
        Handle GET /api/threats — list all threat records.

        Returns:
            Success response with threat list.
        """
        logger.info("API request | method=GET | path=/api/threats")

        threats = self._service.get_all_threats()
        return {
            "success": True,
            "message": "Threats retrieved successfully",
            "data": [t.to_dict() for t in threats],
            "count": len(threats),
        }, 200

    def get_threat_by_id(self, threat_id: str) -> tuple[dict[str, Any], int]:
        """
        Handle GET /api/threats/<id> — retrieve a single threat.

        Args:
            threat_id: Unique threat identifier from the URL path.

        Returns:
            Success response with threat data, or 404 error response.
        """
        logger.info(
            "API request | method=GET | path=/api/threats/%s",
            threat_id,
        )

        try:
            threat = self._service.get_threat_by_id(threat_id)
            return {
                "success": True,
                "message": "Threat retrieved successfully",
                "data": threat.to_dict(),
            }, 200
        except ThreatNotFoundError as exc:
            logger.error("Threat not found | id=%s", threat_id)
            return self._error_response(exc.message, 404)

    def update_threat(self, threat_id: str) -> tuple[dict[str, Any], int]:
        """
        Handle PUT /api/threats/<id> — update severity, description, or status.

        Args:
            threat_id: Unique threat identifier from the URL path.

        Returns:
            Success response with updated threat, or error response.
        """
        data = self._get_json_body()
        logger.info(
            "API request | method=PUT | path=/api/threats/%s | fields=%s",
            threat_id,
            list(data.keys()),
        )

        try:
            threat = self._service.update_threat(threat_id, data)
            return {
                "success": True,
                "message": "Threat updated successfully",
                "data": threat.to_dict(),
            }, 200
        except ValidationError as exc:
            logger.error(
                "Validation error on update | id=%s | error=%s",
                threat_id,
                exc.message,
            )
            return self._error_response(exc.message, 400)
        except ThreatNotFoundError as exc:
            logger.error("Threat not found on update | id=%s", threat_id)
            return self._error_response(exc.message, 404)

    def delete_threat(self, threat_id: str) -> tuple[dict[str, Any], int]:
        """
        Handle DELETE /api/threats/<id> — remove a threat record.

        Args:
            threat_id: Unique threat identifier from the URL path.

        Returns:
            Success confirmation or 404 error response.
        """
        logger.info(
            "API request | method=DELETE | path=/api/threats/%s",
            threat_id,
        )

        try:
            self._service.delete_threat(threat_id)
            return {
                "success": True,
                "message": "Threat deleted successfully",
            }, 200
        except ThreatNotFoundError as exc:
            logger.error("Threat not found on delete | id=%s", threat_id)
            return self._error_response(exc.message, 404)
