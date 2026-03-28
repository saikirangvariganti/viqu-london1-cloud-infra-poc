"""
azure_identity.py
Simulates Azure AD / Entra ID, Intune device management, and GPO rationalisation
operations as they would appear in a Microsoft cloud transformation programme.
All operations are pure-Python data transformations — no live Azure API calls.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
import re


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class AzureADUser:
    user_principal_name: str
    display_name: str
    object_id: str
    account_enabled: bool = True
    mfa_enabled: bool = False
    hybrid_synced: bool = False
    assigned_licenses: list[str] = field(default_factory=list)
    group_memberships: list[str] = field(default_factory=list)


@dataclass
class IntuneDevice:
    device_id: str
    device_name: str
    os_type: str          # Windows, iOS, Android, macOS
    os_version: str
    compliance_state: str = "Unknown"   # Compliant, NonCompliant, Unknown
    managed: bool = False
    enrolled_user: str = ""
    assigned_profiles: list[str] = field(default_factory=list)


@dataclass
class GPOPolicy:
    gpo_id: str
    name: str
    linked_ous: list[str] = field(default_factory=list)
    settings_count: int = 0
    last_modified: str = ""
    deprecated: bool = False
    intune_equivalent: str = ""


@dataclass
class ConditionalAccessPolicy:
    policy_id: str
    name: str
    state: str          # enabled, disabled, reportOnly
    conditions: dict[str, Any] = field(default_factory=dict)
    grant_controls: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Azure AD user management
# ---------------------------------------------------------------------------

class AzureADManager:
    """Simulates Azure AD / Entra ID user and group operations."""

    def __init__(self) -> None:
        self._users: dict[str, AzureADUser] = {}
        self._groups: dict[str, list[str]] = {}

    # -- User CRUD -----------------------------------------------------------

    def create_user(self, upn: str, display_name: str, object_id: str,
                    hybrid_synced: bool = False) -> AzureADUser:
        if not re.match(r"^[^@]+@[^@]+\.[^@]+$", upn):
            raise ValueError(f"Invalid UPN format: {upn}")
        user = AzureADUser(
            user_principal_name=upn,
            display_name=display_name,
            object_id=object_id,
            hybrid_synced=hybrid_synced,
        )
        self._users[upn] = user
        return user

    def get_user(self, upn: str) -> AzureADUser | None:
        return self._users.get(upn)

    def disable_user(self, upn: str) -> bool:
        user = self._users.get(upn)
        if user is None:
            return False
        user.account_enabled = False
        return True

    def enable_mfa(self, upn: str) -> bool:
        user = self._users.get(upn)
        if user is None:
            return False
        user.mfa_enabled = True
        return True

    def assign_license(self, upn: str, license_sku: str) -> bool:
        user = self._users.get(upn)
        if user is None:
            return False
        if license_sku not in user.assigned_licenses:
            user.assigned_licenses.append(license_sku)
        return True

    def list_users(self) -> list[AzureADUser]:
        return list(self._users.values())

    def list_hybrid_users(self) -> list[AzureADUser]:
        return [u for u in self._users.values() if u.hybrid_synced]

    # -- Group management ----------------------------------------------------

    def create_group(self, group_name: str) -> None:
        if group_name not in self._groups:
            self._groups[group_name] = []

    def add_user_to_group(self, upn: str, group_name: str) -> bool:
        if upn not in self._users:
            return False
        self.create_group(group_name)
        if upn not in self._groups[group_name]:
            self._groups[group_name].append(upn)
            self._users[upn].group_memberships.append(group_name)
        return True

    def get_group_members(self, group_name: str) -> list[str]:
        return self._groups.get(group_name, [])

    # -- Reporting -----------------------------------------------------------

    def mfa_coverage_report(self) -> dict[str, Any]:
        total = len(self._users)
        mfa_enabled = sum(1 for u in self._users.values() if u.mfa_enabled)
        return {
            "total_users": total,
            "mfa_enabled": mfa_enabled,
            "mfa_disabled": total - mfa_enabled,
            "coverage_pct": round(mfa_enabled / total * 100, 2) if total else 0.0,
        }


# ---------------------------------------------------------------------------
# Intune device management
# ---------------------------------------------------------------------------

class IntuneManager:
    """Simulates Microsoft Intune device enrolment and policy management."""

    COMPLIANCE_RULES = {
        "min_os_version": "10.0.19041",   # Windows 10 2004
        "require_encryption": True,
        "require_antivirus": True,
    }

    def __init__(self) -> None:
        self._devices: dict[str, IntuneDevice] = {}
        self._profiles: dict[str, dict[str, Any]] = {}

    def enroll_device(self, device_id: str, device_name: str,
                      os_type: str, os_version: str,
                      enrolled_user: str = "") -> IntuneDevice:
        device = IntuneDevice(
            device_id=device_id,
            device_name=device_name,
            os_type=os_type,
            os_version=os_version,
            managed=True,
            enrolled_user=enrolled_user,
        )
        self._devices[device_id] = device
        device.compliance_state = self._evaluate_compliance(device)
        return device

    def _evaluate_compliance(self, device: IntuneDevice) -> str:
        if device.os_type != "Windows":
            return "Compliant"
        try:
            parts_device = [int(x) for x in device.os_version.split(".")]
            parts_min = [int(x) for x in self.COMPLIANCE_RULES["min_os_version"].split(".")]
            if parts_device >= parts_min:
                return "Compliant"
            return "NonCompliant"
        except ValueError:
            return "Unknown"

    def create_configuration_profile(self, profile_name: str,
                                     settings: dict[str, Any]) -> dict[str, Any]:
        profile = {"name": profile_name, "settings": settings, "assigned_devices": []}
        self._profiles[profile_name] = profile
        return profile

    def assign_profile(self, device_id: str, profile_name: str) -> bool:
        device = self._devices.get(device_id)
        profile = self._profiles.get(profile_name)
        if device is None or profile is None:
            return False
        if profile_name not in device.assigned_profiles:
            device.assigned_profiles.append(profile_name)
        if device_id not in profile["assigned_devices"]:
            profile["assigned_devices"].append(device_id)
        return True

    def get_device(self, device_id: str) -> IntuneDevice | None:
        return self._devices.get(device_id)

    def list_non_compliant(self) -> list[IntuneDevice]:
        return [d for d in self._devices.values() if d.compliance_state == "NonCompliant"]

    def compliance_summary(self) -> dict[str, int]:
        summary: dict[str, int] = {"Compliant": 0, "NonCompliant": 0, "Unknown": 0}
        for d in self._devices.values():
            summary[d.compliance_state] = summary.get(d.compliance_state, 0) + 1
        return summary


# ---------------------------------------------------------------------------
# GPO rationalisation
# ---------------------------------------------------------------------------

class GPORationaliser:
    """Analyses legacy GPO estate and maps policies to Intune equivalents."""

    INTUNE_MAPPINGS = {
        "BitLocker": "Endpoint Security - Disk Encryption",
        "Windows Firewall": "Endpoint Security - Firewall",
        "Windows Update": "Update Rings",
        "Password Policy": "Compliance Policy - Password",
        "Screen Lock": "Device Restrictions - Lock Screen",
        "Software Restriction": "AppLocker / Managed Apps",
    }

    def __init__(self) -> None:
        self._gpos: dict[str, GPOPolicy] = {}

    def register_gpo(self, gpo: GPOPolicy) -> None:
        self._gpos[gpo.gpo_id] = gpo

    def map_to_intune(self, gpo_id: str) -> str | None:
        gpo = self._gpos.get(gpo_id)
        if gpo is None:
            return None
        for keyword, intune_policy in self.INTUNE_MAPPINGS.items():
            if keyword.lower() in gpo.name.lower():
                gpo.intune_equivalent = intune_policy
                return intune_policy
        return "Manual Review Required"

    def mark_deprecated(self, gpo_id: str) -> bool:
        gpo = self._gpos.get(gpo_id)
        if gpo is None:
            return False
        gpo.deprecated = True
        return True

    def rationalisation_report(self) -> dict[str, Any]:
        total = len(self._gpos)
        deprecated = sum(1 for g in self._gpos.values() if g.deprecated)
        mapped = sum(1 for g in self._gpos.values() if g.intune_equivalent)
        return {
            "total_gpos": total,
            "deprecated": deprecated,
            "mapped_to_intune": mapped,
            "pending_review": total - deprecated - mapped,
        }

    def list_deprecated_gpos(self) -> list[GPOPolicy]:
        return [g for g in self._gpos.values() if g.deprecated]


# ---------------------------------------------------------------------------
# Conditional Access policies
# ---------------------------------------------------------------------------

class ConditionalAccessManager:
    """Simulates Azure AD Conditional Access policy management."""

    def __init__(self) -> None:
        self._policies: dict[str, ConditionalAccessPolicy] = {}

    def create_policy(self, policy_id: str, name: str,
                      conditions: dict[str, Any],
                      grant_controls: list[str],
                      state: str = "enabled") -> ConditionalAccessPolicy:
        policy = ConditionalAccessPolicy(
            policy_id=policy_id,
            name=name,
            state=state,
            conditions=conditions,
            grant_controls=grant_controls,
        )
        self._policies[policy_id] = policy
        return policy

    def enable_policy(self, policy_id: str) -> bool:
        p = self._policies.get(policy_id)
        if p is None:
            return False
        p.state = "enabled"
        return True

    def disable_policy(self, policy_id: str) -> bool:
        p = self._policies.get(policy_id)
        if p is None:
            return False
        p.state = "disabled"
        return True

    def list_enabled(self) -> list[ConditionalAccessPolicy]:
        return [p for p in self._policies.values() if p.state == "enabled"]

    def requires_mfa(self, policy_id: str) -> bool:
        p = self._policies.get(policy_id)
        if p is None:
            return False
        return "mfa" in [c.lower() for c in p.grant_controls]
