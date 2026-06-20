"""
Flask Blueprint and RESTful resource definitions for threat endpoints.

Each Resource class maps HTTP methods to controller methods and includes
Swagger-compatible docstrings for OpenAPI documentation generation.
"""

from flask import Blueprint
from flask_restful import Api, Resource

from controllers.threat_controller import ThreatController

# Blueprint groups all threat-related routes under /api/threats
threat_bp = Blueprint("threats", __name__)
api = Api(threat_bp, prefix="/api")

controller = ThreatController()


class ThreatListResource(Resource):
    """
    Threat collection endpoint.

    ---
    tags:
      - Threats
    """

    def get(self):
        """
        List all cyber threat intelligence records.

        ---
        tags:
          - Threats
        summary: Get all threats
        description: Returns every threat record stored on the platform.
        produces:
          - application/json
        responses:
          200:
            description: List of threats retrieved successfully
            schema:
              type: object
              properties:
                success:
                  type: boolean
                message:
                  type: string
                data:
                  type: array
                  items:
                    $ref: '#/definitions/Threat'
                count:
                  type: integer
        """
        return controller.get_all_threats()

    def post(self):
        """
        Create a new cyber threat intelligence record.

        ---
        tags:
          - Threats
        summary: Create a threat
        description: Submit a new threat indicator for sharing and verification.
        consumes:
          - application/json
        produces:
          - application/json
        parameters:
          - in: body
            name: body
            required: true
            schema:
              $ref: '#/definitions/ThreatCreate'
        responses:
          201:
            description: Threat created successfully
            schema:
              type: object
              properties:
                message:
                  type: string
                data:
                  $ref: '#/definitions/Threat'
          400:
            description: Validation error
            schema:
              $ref: '#/definitions/ErrorResponse'
        """
        return controller.create_threat()


class ThreatDetailResource(Resource):
    """
    Single threat resource endpoint.

    ---
    tags:
      - Threats
    """

    def get(self, threat_id: str):
        """
        Retrieve a threat record by its unique identifier.

        ---
        tags:
          - Threats
        summary: Get threat by ID
        produces:
          - application/json
        parameters:
          - in: path
            name: threat_id
            type: string
            required: true
            description: Unique threat identifier (e.g. TH001)
        responses:
          200:
            description: Threat retrieved successfully
            schema:
              type: object
              properties:
                success:
                  type: boolean
                message:
                  type: string
                data:
                  $ref: '#/definitions/Threat'
          404:
            description: Threat not found
            schema:
              $ref: '#/definitions/ErrorResponse'
        """
        return controller.get_threat_by_id(threat_id)

    def put(self, threat_id: str):
        """
        Update an existing threat record.

        ---
        tags:
          - Threats
        summary: Update a threat
        description: >-
          Update severity, description, or verification_status.
          Other fields are immutable after creation.
        consumes:
          - application/json
        produces:
          - application/json
        parameters:
          - in: path
            name: threat_id
            type: string
            required: true
          - in: body
            name: body
            required: true
            schema:
              $ref: '#/definitions/ThreatUpdate'
        responses:
          200:
            description: Threat updated successfully
          400:
            description: Validation error
          404:
            description: Threat not found
        """
        return controller.update_threat(threat_id)

    def delete(self, threat_id: str):
        """
        Delete a threat record from the platform.

        ---
        tags:
          - Threats
        summary: Delete a threat
        produces:
          - application/json
        parameters:
          - in: path
            name: threat_id
            type: string
            required: true
        responses:
          200:
            description: Threat deleted successfully
          404:
            description: Threat not found
        """
        return controller.delete_threat(threat_id)


# Register RESTful resources on the blueprint
api.add_resource(ThreatListResource, "/threats")
api.add_resource(ThreatDetailResource, "/threats/<string:threat_id>")
