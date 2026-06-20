"""
Integration tests for the CTI Platform threat API endpoints.
"""

import json

import pytest

from app import create_app
from models.threat_model import threat_repository


@pytest.fixture
def app():
    """
    Create a Flask test application with an isolated in-memory store.

    Yields:
        Flask app configured for testing without sample seed data.
    """
    threat_repository.reset()
    application = create_app({"TESTING": True})
    yield application
    threat_repository.reset()


@pytest.fixture
def client(app):
    """
    Provide a Flask test client for making HTTP requests.

    Args:
        app: Flask application fixture.

    Returns:
        Flask test client instance.
    """
    return app.test_client()


SAMPLE_THREAT = {
    "organization": "OrgA",
    "threat_type": "Malicious IP",
    "threat_value": "185.100.50.20",
    "severity": "High",
    "description": "Known botnet C2 server",
}


class TestHealthEndpoint:
    """Tests for the /health monitoring endpoint."""

    def test_health_check_returns_200(self, client):
        """Health endpoint should return 200 with success flag."""
        response = client.get("/health")
        assert response.status_code == 200
        data = json.loads(response.data)
        assert data["success"] is True


class TestCreateThreat:
    """Tests for POST /api/threats."""

    def test_create_threat_success(self, client):
        """Valid payload should create a threat and return 201."""
        response = client.post(
            "/api/threats",
            data=json.dumps(SAMPLE_THREAT),
            content_type="application/json",
        )
        assert response.status_code == 201
        data = json.loads(response.data)
        assert data["message"] == "Threat created successfully"
        assert data["data"]["id"] == "TH001"
        assert data["data"]["organization"] == "OrgA"
        assert data["data"]["verification_status"] == "Pending"

    def test_create_threat_missing_required_field(self, client):
        """Missing organization should return 400 validation error."""
        payload = {k: v for k, v in SAMPLE_THREAT.items() if k != "organization"}
        response = client.post(
            "/api/threats",
            data=json.dumps(payload),
            content_type="application/json",
        )
        assert response.status_code == 400
        data = json.loads(response.data)
        assert data["success"] is False
        assert "organization" in data["message"]

    def test_create_threat_invalid_severity(self, client):
        """Invalid severity value should return 400."""
        payload = {**SAMPLE_THREAT, "severity": "Extreme"}
        response = client.post(
            "/api/threats",
            data=json.dumps(payload),
            content_type="application/json",
        )
        assert response.status_code == 400
        data = json.loads(response.data)
        assert data["success"] is False


class TestGetThreats:
    """Tests for GET /api/threats and GET /api/threats/<id>."""

    def test_get_all_threats_empty(self, client):
        """Empty repository should return an empty list."""
        response = client.get("/api/threats")
        assert response.status_code == 200
        data = json.loads(response.data)
        assert data["success"] is True
        assert data["count"] == 0

    def test_get_all_threats_with_data(self, client):
        """Created threats should appear in the list response."""
        client.post(
            "/api/threats",
            data=json.dumps(SAMPLE_THREAT),
            content_type="application/json",
        )
        response = client.get("/api/threats")
        data = json.loads(response.data)
        assert data["count"] == 1

    def test_get_threat_by_id(self, client):
        """GET by id should return the matching threat record."""
        create_resp = client.post(
            "/api/threats",
            data=json.dumps(SAMPLE_THREAT),
            content_type="application/json",
        )
        threat_id = json.loads(create_resp.data)["data"]["id"]

        response = client.get(f"/api/threats/{threat_id}")
        assert response.status_code == 200
        data = json.loads(response.data)
        assert data["data"]["id"] == threat_id

    def test_get_threat_not_found(self, client):
        """Unknown id should return 404 with standard error format."""
        response = client.get("/api/threats/TH999")
        assert response.status_code == 404
        data = json.loads(response.data)
        assert data["success"] is False
        assert data["message"] == "Threat not found"


class TestUpdateThreat:
    """Tests for PUT /api/threats/<id>."""

    def _create_threat(self, client):
        """Helper to create a threat and return its id."""
        resp = client.post(
            "/api/threats",
            data=json.dumps(SAMPLE_THREAT),
            content_type="application/json",
        )
        return json.loads(resp.data)["data"]["id"]

    def test_update_severity(self, client):
        """Updating severity should persist the new value."""
        threat_id = self._create_threat(client)
        response = client.put(
            f"/api/threats/{threat_id}",
            data=json.dumps({"severity": "Critical"}),
            content_type="application/json",
        )
        assert response.status_code == 200
        data = json.loads(response.data)
        assert data["data"]["severity"] == "Critical"

    def test_update_immutable_field_rejected(self, client):
        """Attempting to update organization should return 400."""
        threat_id = self._create_threat(client)
        response = client.put(
            f"/api/threats/{threat_id}",
            data=json.dumps({"organization": "OrgX"}),
            content_type="application/json",
        )
        assert response.status_code == 400

    def test_update_not_found(self, client):
        """Updating a non-existent threat should return 404."""
        response = client.put(
            "/api/threats/TH999",
            data=json.dumps({"severity": "Low"}),
            content_type="application/json",
        )
        assert response.status_code == 404


class TestDeleteThreat:
    """Tests for DELETE /api/threats/<id>."""

    def test_delete_threat_success(self, client):
        """Deleting an existing threat should return 200."""
        create_resp = client.post(
            "/api/threats",
            data=json.dumps(SAMPLE_THREAT),
            content_type="application/json",
        )
        threat_id = json.loads(create_resp.data)["data"]["id"]

        response = client.delete(f"/api/threats/{threat_id}")
        assert response.status_code == 200
        assert json.loads(response.data)["success"] is True

        get_resp = client.get(f"/api/threats/{threat_id}")
        assert get_resp.status_code == 404

    def test_delete_threat_not_found(self, client):
        """Deleting a non-existent threat should return 404."""
        response = client.delete("/api/threats/TH999")
        assert response.status_code == 404
        data = json.loads(response.data)
        assert data["message"] == "Threat not found"


class TestApiDocs:
    """Tests for the Swagger/OpenAPI documentation endpoint."""

    def test_api_docs_available(self, client):
        """OpenAPI spec should be served at /api/docs."""
        response = client.get("/api/docs")
        assert response.status_code == 200
        data = json.loads(response.data)
        assert data["openapi"] == "3.0.3"
        assert "/api/threats" in data["paths"]
