"""
iac_templates.py
Simulates Infrastructure as Code operations: ARM template validation,
Bicep-to-ARM transpilation (structural), and PowerShell script management
for Azure landing zone deployments.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# ARM template handling
# ---------------------------------------------------------------------------

REQUIRED_ARM_KEYS = {"$schema", "contentVersion", "resources"}
VALID_ARM_SCHEMA_PREFIXES = (
    "https://schema.management.azure.com/schemas/",
    "http://schema.management.azure.com/schemas/",
)


def validate_arm_template(template: dict[str, Any]) -> tuple[bool, list[str]]:
    """
    Validates the structure of an ARM template.
    Returns (is_valid, list_of_errors).
    """
    errors: list[str] = []

    # Check required top-level keys
    for key in REQUIRED_ARM_KEYS:
        if key not in template:
            errors.append(f"Missing required key: {key}")

    # Validate $schema
    schema = template.get("$schema", "")
    if schema and not any(schema.startswith(p) for p in VALID_ARM_SCHEMA_PREFIXES):
        errors.append(f"Invalid $schema prefix: {schema}")

    # Validate contentVersion semver-like pattern
    cv = template.get("contentVersion", "")
    if cv and not re.match(r"^\d+\.\d+\.\d+\.\d+$", cv):
        errors.append(f"contentVersion must match x.x.x.x pattern, got: {cv}")

    # Validate resources is a list
    resources = template.get("resources")
    if resources is not None and not isinstance(resources, list):
        errors.append("'resources' must be a list")

    # Validate each resource has type and name
    if isinstance(resources, list):
        for i, res in enumerate(resources):
            if not isinstance(res, dict):
                errors.append(f"Resource[{i}] is not an object")
                continue
            if "type" not in res:
                errors.append(f"Resource[{i}] missing 'type'")
            if "name" not in res:
                errors.append(f"Resource[{i}] missing 'name'")
            if "apiVersion" not in res:
                errors.append(f"Resource[{i}] missing 'apiVersion'")

    return (len(errors) == 0, errors)


def extract_arm_parameters(template: dict[str, Any]) -> dict[str, Any]:
    """Extracts the parameters section from an ARM template."""
    return template.get("parameters", {})


def extract_arm_outputs(template: dict[str, Any]) -> dict[str, Any]:
    """Extracts the outputs section from an ARM template."""
    return template.get("outputs", {})


def arm_resource_types(template: dict[str, Any]) -> list[str]:
    """Returns a list of all resource types defined in the template."""
    resources = template.get("resources", [])
    return [r.get("type", "") for r in resources if isinstance(r, dict)]


# ---------------------------------------------------------------------------
# Bicep transpiler (structural simulation)
# ---------------------------------------------------------------------------

@dataclass
class BicepResource:
    resource_type: str
    api_version: str
    symbolic_name: str
    properties: dict[str, Any] = field(default_factory=dict)


def parse_bicep_resource_declaration(line: str) -> BicepResource | None:
    """
    Parses a simplified Bicep resource declaration line.
    Format: resource <symbolic_name> '<type>@<api_version>'
    """
    pattern = r"^resource\s+(\w+)\s+'([^']+)@([^']+)'"
    match = re.match(pattern, line.strip())
    if not match:
        return None
    symbolic_name = match.group(1)
    resource_type = match.group(2)
    api_version = match.group(3)
    return BicepResource(
        resource_type=resource_type,
        api_version=api_version,
        symbolic_name=symbolic_name,
    )


def bicep_to_arm_skeleton(bicep_resources: list[BicepResource]) -> dict[str, Any]:
    """Converts a list of BicepResource objects into an ARM template skeleton."""
    return {
        "$schema": (
            "https://schema.management.azure.com/schemas/"
            "2019-04-01/deploymentTemplate.json#"
        ),
        "contentVersion": "1.0.0.0",
        "parameters": {},
        "resources": [
            {
                "type": r.resource_type,
                "apiVersion": r.api_version,
                "name": r.symbolic_name,
                "properties": r.properties,
            }
            for r in bicep_resources
        ],
        "outputs": {},
    }


# ---------------------------------------------------------------------------
# Azure Landing Zone planner
# ---------------------------------------------------------------------------

@dataclass
class LandingZone:
    name: str
    management_group: str
    subscriptions: list[str] = field(default_factory=list)
    policies: list[str] = field(default_factory=list)
    networking: dict[str, Any] = field(default_factory=dict)


class LandingZoneManager:
    """Simulates Azure Landing Zone structure per Microsoft CAF."""

    CAF_MANAGEMENT_GROUPS = [
        "Platform",
        "Landing Zones",
        "Sandboxes",
        "Decommissioned",
        "Corp",
        "Online",
    ]

    def __init__(self) -> None:
        self._zones: dict[str, LandingZone] = {}

    def create_landing_zone(self, name: str,
                            management_group: str) -> LandingZone:
        if management_group not in self.CAF_MANAGEMENT_GROUPS:
            raise ValueError(
                f"Management group '{management_group}' not in CAF hierarchy"
            )
        lz = LandingZone(name=name, management_group=management_group)
        self._zones[name] = lz
        return lz

    def add_subscription(self, zone_name: str, subscription_id: str) -> bool:
        lz = self._zones.get(zone_name)
        if lz is None:
            return False
        if subscription_id not in lz.subscriptions:
            lz.subscriptions.append(subscription_id)
        return True

    def assign_policy(self, zone_name: str, policy_name: str) -> bool:
        lz = self._zones.get(zone_name)
        if lz is None:
            return False
        if policy_name not in lz.policies:
            lz.policies.append(policy_name)
        return True

    def get_zone(self, name: str) -> LandingZone | None:
        return self._zones.get(name)

    def list_zones(self) -> list[LandingZone]:
        return list(self._zones.values())

    def summary(self) -> dict[str, Any]:
        return {
            "total_zones": len(self._zones),
            "total_subscriptions": sum(
                len(z.subscriptions) for z in self._zones.values()
            ),
            "management_groups_used": list(
                {z.management_group for z in self._zones.values()}
            ),
        }


# ---------------------------------------------------------------------------
# PowerShell script registry
# ---------------------------------------------------------------------------

@dataclass
class PowerShellScript:
    script_id: str
    name: str
    description: str
    content: str
    tags: list[str] = field(default_factory=list)
    tested: bool = False


class PowerShellScriptRegistry:
    """Tracks PowerShell automation scripts used in Azure infrastructure."""

    def __init__(self) -> None:
        self._scripts: dict[str, PowerShellScript] = {}

    def register(self, script: PowerShellScript) -> None:
        self._scripts[script.script_id] = script

    def get(self, script_id: str) -> PowerShellScript | None:
        return self._scripts.get(script_id)

    def search_by_tag(self, tag: str) -> list[PowerShellScript]:
        return [s for s in self._scripts.values() if tag in s.tags]

    def mark_tested(self, script_id: str) -> bool:
        script = self._scripts.get(script_id)
        if script is None:
            return False
        script.tested = True
        return True

    def list_untested(self) -> list[PowerShellScript]:
        return [s for s in self._scripts.values() if not s.tested]

    def count(self) -> int:
        return len(self._scripts)

    def export_registry(self) -> str:
        """Returns a JSON string of script names and tags."""
        data = [
            {"id": s.script_id, "name": s.name, "tags": s.tags, "tested": s.tested}
            for s in self._scripts.values()
        ]
        return json.dumps(data, indent=2, ensure_ascii=False)
