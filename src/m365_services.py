"""
m365_services.py
Simulates Microsoft 365 service administration: Exchange Online mailbox
management, SharePoint site management, Teams provisioning, and Microsoft
Defender for Cloud alert handling.
No live M365 API calls — pure Python data models.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
import re


# ---------------------------------------------------------------------------
# Exchange Online
# ---------------------------------------------------------------------------

@dataclass
class Mailbox:
    upn: str
    display_name: str
    mailbox_type: str = "UserMailbox"   # UserMailbox, SharedMailbox, RoomMailbox
    quota_gb: int = 50
    archive_enabled: bool = False
    litigation_hold: bool = False
    forwarding_address: str = ""


class ExchangeOnlineManager:
    """Simulates Exchange Online mailbox operations."""

    VALID_TYPES = {"UserMailbox", "SharedMailbox", "RoomMailbox", "EquipmentMailbox"}

    def __init__(self) -> None:
        self._mailboxes: dict[str, Mailbox] = {}

    def create_mailbox(self, upn: str, display_name: str,
                       mailbox_type: str = "UserMailbox",
                       quota_gb: int = 50) -> Mailbox:
        if mailbox_type not in self.VALID_TYPES:
            raise ValueError(f"Invalid mailbox type: {mailbox_type}")
        if not re.match(r"^[^@]+@[^@]+\.[^@]+$", upn):
            raise ValueError(f"Invalid UPN: {upn}")
        mb = Mailbox(
            upn=upn,
            display_name=display_name,
            mailbox_type=mailbox_type,
            quota_gb=quota_gb,
        )
        self._mailboxes[upn] = mb
        return mb

    def enable_archive(self, upn: str) -> bool:
        mb = self._mailboxes.get(upn)
        if mb is None:
            return False
        mb.archive_enabled = True
        return True

    def enable_litigation_hold(self, upn: str) -> bool:
        mb = self._mailboxes.get(upn)
        if mb is None:
            return False
        mb.litigation_hold = True
        return True

    def set_forwarding(self, upn: str, forwarding_address: str) -> bool:
        mb = self._mailboxes.get(upn)
        if mb is None:
            return False
        mb.forwarding_address = forwarding_address
        return True

    def get_mailbox(self, upn: str) -> Mailbox | None:
        return self._mailboxes.get(upn)

    def list_shared_mailboxes(self) -> list[Mailbox]:
        return [m for m in self._mailboxes.values() if m.mailbox_type == "SharedMailbox"]

    def list_litigation_hold(self) -> list[Mailbox]:
        return [m for m in self._mailboxes.values() if m.litigation_hold]

    def mailbox_summary(self) -> dict[str, int]:
        summary: dict[str, int] = {}
        for mb in self._mailboxes.values():
            summary[mb.mailbox_type] = summary.get(mb.mailbox_type, 0) + 1
        return summary


# ---------------------------------------------------------------------------
# SharePoint Online
# ---------------------------------------------------------------------------

@dataclass
class SharePointSite:
    site_id: str
    url: str
    title: str
    site_template: str = "TeamSite"
    storage_quota_gb: int = 1024
    owner: str = ""
    members: list[str] = field(default_factory=list)
    sharing_capability: str = "ExternalUserAndGuestSharing"


class SharePointManager:
    """Simulates SharePoint Online site management."""

    VALID_TEMPLATES = {"TeamSite", "CommunicationSite", "ClassicTeamSite", "Hub"}
    VALID_SHARING = {
        "Disabled",
        "ExistingExternalUserSharingOnly",
        "ExternalUserSharingOnly",
        "ExternalUserAndGuestSharing",
    }

    def __init__(self) -> None:
        self._sites: dict[str, SharePointSite] = {}

    def create_site(self, site_id: str, url: str, title: str,
                    site_template: str = "TeamSite",
                    owner: str = "") -> SharePointSite:
        if site_template not in self.VALID_TEMPLATES:
            raise ValueError(f"Invalid site template: {site_template}")
        site = SharePointSite(
            site_id=site_id, url=url, title=title,
            site_template=site_template, owner=owner,
        )
        self._sites[site_id] = site
        return site

    def set_sharing(self, site_id: str, sharing_capability: str) -> bool:
        site = self._sites.get(site_id)
        if site is None:
            return False
        if sharing_capability not in self.VALID_SHARING:
            raise ValueError(f"Invalid sharing capability: {sharing_capability}")
        site.sharing_capability = sharing_capability
        return True

    def add_member(self, site_id: str, upn: str) -> bool:
        site = self._sites.get(site_id)
        if site is None:
            return False
        if upn not in site.members:
            site.members.append(upn)
        return True

    def get_site(self, site_id: str) -> SharePointSite | None:
        return self._sites.get(site_id)

    def list_sites_by_template(self, template: str) -> list[SharePointSite]:
        return [s for s in self._sites.values() if s.site_template == template]

    def disable_external_sharing(self, site_id: str) -> bool:
        return self.set_sharing(site_id, "Disabled")


# ---------------------------------------------------------------------------
# Microsoft Teams
# ---------------------------------------------------------------------------

@dataclass
class TeamsTeam:
    team_id: str
    display_name: str
    description: str = ""
    visibility: str = "Private"     # Private / Public
    owner: str = ""
    members: list[str] = field(default_factory=list)
    channels: list[str] = field(default_factory=list)
    archived: bool = False


class TeamsManager:
    """Simulates Microsoft Teams provisioning and governance."""

    def __init__(self) -> None:
        self._teams: dict[str, TeamsTeam] = {}

    def create_team(self, team_id: str, display_name: str,
                    description: str = "",
                    visibility: str = "Private",
                    owner: str = "") -> TeamsTeam:
        if visibility not in {"Private", "Public"}:
            raise ValueError(f"visibility must be Private or Public, got: {visibility}")
        team = TeamsTeam(
            team_id=team_id,
            display_name=display_name,
            description=description,
            visibility=visibility,
            owner=owner,
        )
        self._teams[team_id] = team
        return team

    def add_member(self, team_id: str, upn: str) -> bool:
        team = self._teams.get(team_id)
        if team is None:
            return False
        if upn not in team.members:
            team.members.append(upn)
        return True

    def add_channel(self, team_id: str, channel_name: str) -> bool:
        team = self._teams.get(team_id)
        if team is None:
            return False
        if channel_name not in team.channels:
            team.channels.append(channel_name)
        return True

    def archive_team(self, team_id: str) -> bool:
        team = self._teams.get(team_id)
        if team is None:
            return False
        team.archived = True
        return True

    def get_team(self, team_id: str) -> TeamsTeam | None:
        return self._teams.get(team_id)

    def list_active_teams(self) -> list[TeamsTeam]:
        return [t for t in self._teams.values() if not t.archived]

    def member_count(self, team_id: str) -> int:
        team = self._teams.get(team_id)
        return len(team.members) if team else 0


# ---------------------------------------------------------------------------
# Microsoft Defender for Cloud alerts
# ---------------------------------------------------------------------------

@dataclass
class DefenderAlert:
    alert_id: str
    severity: str           # High / Medium / Low / Informational
    resource_id: str
    alert_type: str
    description: str
    status: str = "Active"  # Active / Resolved / Dismissed
    remediation_steps: list[str] = field(default_factory=list)


class DefenderForCloudManager:
    """Simulates Microsoft Defender for Cloud posture and alert management."""

    SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}

    def __init__(self) -> None:
        self._alerts: dict[str, DefenderAlert] = {}

    def ingest_alert(self, alert: DefenderAlert) -> None:
        self._alerts[alert.alert_id] = alert

    def resolve_alert(self, alert_id: str) -> bool:
        alert = self._alerts.get(alert_id)
        if alert is None:
            return False
        alert.status = "Resolved"
        return True

    def dismiss_alert(self, alert_id: str) -> bool:
        alert = self._alerts.get(alert_id)
        if alert is None:
            return False
        alert.status = "Dismissed"
        return True

    def list_active_alerts(self) -> list[DefenderAlert]:
        return [a for a in self._alerts.values() if a.status == "Active"]

    def list_by_severity(self, severity: str) -> list[DefenderAlert]:
        return [a for a in self._alerts.values() if a.severity == severity]

    def high_severity_count(self) -> int:
        return sum(1 for a in self._alerts.values() if a.severity == "High")

    def alert_summary(self) -> dict[str, Any]:
        summary: dict[str, int] = {}
        for a in self._alerts.values():
            summary[a.severity] = summary.get(a.severity, 0) + 1
        return summary

    def sorted_active_alerts(self) -> list[DefenderAlert]:
        active = self.list_active_alerts()
        return sorted(
            active,
            key=lambda a: self.SEVERITY_ORDER.get(a.severity, 99),
        )
