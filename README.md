# viqu-london1-cloud-infra-poc

Proof-of-concept Python project demonstrating cloud infrastructure engineering skills
for the **Senior Cloud Infrastructure Engineer** role at VIQU IT Recruitment (London).

## Project Description

This POC simulates the core technical domains required for the role: Microsoft Azure
identity and device management (Azure AD / Entra ID, Microsoft Intune, GPO
rationalisation), Azure cloud networking (VNets, NSGs, VPN Gateway, ExpressRoute,
Azure Firewall), Infrastructure as Code (ARM templates, Bicep transpilation, Azure
Landing Zones per Microsoft CAF), and Microsoft 365 service administration (Exchange
Online, SharePoint Online, Teams, Defender for Cloud).

All modules are pure-Python data-layer simulations — no live Azure or M365 API calls
are made. Tests use only in-memory state and pytest.

## Tech Stack (from JD)

- **Azure AD / Entra ID** — user lifecycle, hybrid identity, MFA, Conditional Access
- **Microsoft Intune** — device enrolment, compliance evaluation, configuration profiles
- **Group Policy Objects (GPO)** — rationalisation and Intune mapping
- **Azure Networking** — VNets, Subnets, NSGs, VPN Gateway, ExpressRoute, Azure Firewall
- **IaC** — ARM template validation, Bicep-to-ARM transpilation, PowerShell script registry
- **Azure Landing Zones** — Microsoft CAF management group hierarchy
- **Microsoft 365** — Exchange Online, SharePoint Online, Microsoft Teams
- **Microsoft Defender for Cloud** — alert ingestion, triage, severity ordering

## Project Structure

```
viqu-london1-cloud-infra-poc/
├── README.md
├── requirements.txt
├── src/
│   ├── __init__.py
│   ├── azure_identity.py      # Azure AD, Intune, GPO, Conditional Access
│   ├── azure_networking.py    # VNet, NSG, VPN Gateway, ExpressRoute, Firewall
│   ├── iac_templates.py       # ARM validation, Bicep transpiler, Landing Zones, PS registry
│   └── m365_services.py       # Exchange Online, SharePoint, Teams, Defender for Cloud
└── tests/
    ├── __init__.py
    └── test_poc.py            # 90+ pytest test functions
```

## Setup

```bash
pip install -r requirements.txt
```

## Run Tests

```bash
pytest tests/ -v
```

Expected output: **90+ tests passing**, 0 failures.

## GitHub

Repository: https://github.com/saikirangvariganti/viqu-london1-cloud-infra-poc
