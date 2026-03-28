"""
test_poc.py — 90+ pytest tests for viqu-london1-cloud-infra-poc
Covers: Azure AD/Intune/GPO, Azure Networking, IaC Templates, M365 Services
All tests are standalone functions; no live API calls.
"""

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from azure_identity import (
    AzureADManager,
    AzureADUser,
    ConditionalAccessManager,
    GPOPolicy,
    GPORationaliser,
    IntuneDevice,
    IntuneManager,
)
from azure_networking import (
    AzureFirewallManager,
    AzureFirewallRule,
    ExpressRouteManager,
    NSGManager,
    NSGRule,
    VNetManager,
    VPNGatewayManager,
)
from iac_templates import (
    BicepResource,
    LandingZoneManager,
    PowerShellScript,
    PowerShellScriptRegistry,
    arm_resource_types,
    bicep_to_arm_skeleton,
    extract_arm_outputs,
    extract_arm_parameters,
    parse_bicep_resource_declaration,
    validate_arm_template,
)
from m365_services import (
    DefenderAlert,
    DefenderForCloudManager,
    ExchangeOnlineManager,
    SharePointManager,
    TeamsManager,
)


# ===========================================================================
# AZURE AD MANAGER TESTS
# ===========================================================================

def test_create_user_returns_user():
    mgr = AzureADManager()
    user = mgr.create_user("alice@contoso.com", "Alice", "oid-001")
    assert isinstance(user, AzureADUser)


def test_create_user_upn_stored():
    mgr = AzureADManager()
    mgr.create_user("bob@contoso.com", "Bob", "oid-002")
    user = mgr.get_user("bob@contoso.com")
    assert user is not None
    assert user.display_name == "Bob"


def test_create_user_invalid_upn_raises():
    mgr = AzureADManager()
    with pytest.raises(ValueError):
        mgr.create_user("not-an-email", "Bad", "oid-bad")


def test_get_nonexistent_user_returns_none():
    mgr = AzureADManager()
    assert mgr.get_user("ghost@contoso.com") is None


def test_disable_user_sets_flag():
    mgr = AzureADManager()
    mgr.create_user("carol@contoso.com", "Carol", "oid-003")
    result = mgr.disable_user("carol@contoso.com")
    assert result is True
    assert mgr.get_user("carol@contoso.com").account_enabled is False


def test_disable_nonexistent_user_returns_false():
    mgr = AzureADManager()
    assert mgr.disable_user("nobody@contoso.com") is False


def test_enable_mfa_sets_flag():
    mgr = AzureADManager()
    mgr.create_user("dave@contoso.com", "Dave", "oid-004")
    assert mgr.enable_mfa("dave@contoso.com") is True
    assert mgr.get_user("dave@contoso.com").mfa_enabled is True


def test_enable_mfa_nonexistent_returns_false():
    mgr = AzureADManager()
    assert mgr.enable_mfa("ghost@contoso.com") is False


def test_assign_license():
    mgr = AzureADManager()
    mgr.create_user("eve@contoso.com", "Eve", "oid-005")
    result = mgr.assign_license("eve@contoso.com", "ENTERPRISE_PACK")
    assert result is True
    assert "ENTERPRISE_PACK" in mgr.get_user("eve@contoso.com").assigned_licenses


def test_assign_license_idempotent():
    mgr = AzureADManager()
    mgr.create_user("frank@contoso.com", "Frank", "oid-006")
    mgr.assign_license("frank@contoso.com", "ENTERPRISE_PACK")
    mgr.assign_license("frank@contoso.com", "ENTERPRISE_PACK")
    assert mgr.get_user("frank@contoso.com").assigned_licenses.count("ENTERPRISE_PACK") == 1


def test_list_users_returns_all():
    mgr = AzureADManager()
    mgr.create_user("u1@c.com", "U1", "oid-u1")
    mgr.create_user("u2@c.com", "U2", "oid-u2")
    assert len(mgr.list_users()) == 2


def test_list_hybrid_users():
    mgr = AzureADManager()
    mgr.create_user("hybrid@c.com", "H", "oid-h", hybrid_synced=True)
    mgr.create_user("cloud@c.com", "C", "oid-c", hybrid_synced=False)
    hybrid = mgr.list_hybrid_users()
    assert len(hybrid) == 1
    assert hybrid[0].user_principal_name == "hybrid@c.com"


def test_group_membership():
    mgr = AzureADManager()
    mgr.create_user("g1@c.com", "G1", "oid-g1")
    result = mgr.add_user_to_group("g1@c.com", "Admins")
    assert result is True
    assert "g1@c.com" in mgr.get_group_members("Admins")


def test_add_nonexistent_user_to_group_returns_false():
    mgr = AzureADManager()
    assert mgr.add_user_to_group("ghost@c.com", "Admins") is False


def test_mfa_coverage_report_zero_users():
    mgr = AzureADManager()
    report = mgr.mfa_coverage_report()
    assert report["total_users"] == 0
    assert report["coverage_pct"] == 0.0


def test_mfa_coverage_report_partial():
    mgr = AzureADManager()
    mgr.create_user("a@c.com", "A", "oid-a")
    mgr.create_user("b@c.com", "B", "oid-b")
    mgr.enable_mfa("a@c.com")
    report = mgr.mfa_coverage_report()
    assert report["mfa_enabled"] == 1
    assert report["coverage_pct"] == 50.0


# ===========================================================================
# INTUNE MANAGER TESTS
# ===========================================================================

def test_enroll_device_returns_device():
    mgr = IntuneManager()
    device = mgr.enroll_device("dev-001", "LAPTOP-01", "Windows", "10.0.19041")
    assert isinstance(device, IntuneDevice)
    assert device.managed is True


def test_device_compliance_current_os():
    mgr = IntuneManager()
    device = mgr.enroll_device("dev-002", "LAPTOP-02", "Windows", "10.0.22000")
    assert device.compliance_state == "Compliant"


def test_device_non_compliant_old_os():
    mgr = IntuneManager()
    device = mgr.enroll_device("dev-003", "LAPTOP-03", "Windows", "10.0.17763")
    assert device.compliance_state == "NonCompliant"


def test_non_windows_device_compliant():
    mgr = IntuneManager()
    device = mgr.enroll_device("dev-004", "IPHONE-01", "iOS", "16.0")
    assert device.compliance_state == "Compliant"


def test_create_configuration_profile():
    mgr = IntuneManager()
    profile = mgr.create_configuration_profile("BitLockerPolicy", {"encryption": True})
    assert profile["name"] == "BitLockerPolicy"


def test_assign_profile_success():
    mgr = IntuneManager()
    mgr.enroll_device("dev-005", "PC-05", "Windows", "10.0.22000")
    mgr.create_configuration_profile("FirewallPolicy", {})
    result = mgr.assign_profile("dev-005", "FirewallPolicy")
    assert result is True
    assert "FirewallPolicy" in mgr.get_device("dev-005").assigned_profiles


def test_assign_profile_missing_device_returns_false():
    mgr = IntuneManager()
    mgr.create_configuration_profile("Policy", {})
    assert mgr.assign_profile("nonexistent", "Policy") is False


def test_list_non_compliant():
    mgr = IntuneManager()
    mgr.enroll_device("nc-001", "OLD-PC", "Windows", "10.0.17763")
    mgr.enroll_device("c-001", "NEW-PC", "Windows", "10.0.22000")
    nc = mgr.list_non_compliant()
    assert len(nc) == 1
    assert nc[0].device_id == "nc-001"


def test_compliance_summary_keys():
    mgr = IntuneManager()
    mgr.enroll_device("s-001", "PC-A", "Windows", "10.0.22000")
    summary = mgr.compliance_summary()
    assert "Compliant" in summary


# ===========================================================================
# GPO RATIONALISER TESTS
# ===========================================================================

def test_register_gpo():
    r = GPORationaliser()
    gpo = GPOPolicy("gpo-001", "BitLocker Policy", settings_count=5)
    r.register_gpo(gpo)
    assert r._gpos["gpo-001"].name == "BitLocker Policy"


def test_map_to_intune_known_keyword():
    r = GPORationaliser()
    gpo = GPOPolicy("gpo-002", "Windows Firewall Settings")
    r.register_gpo(gpo)
    result = r.map_to_intune("gpo-002")
    assert result == "Endpoint Security - Firewall"


def test_map_to_intune_unknown_returns_manual_review():
    r = GPORationaliser()
    gpo = GPOPolicy("gpo-003", "Custom Legacy Policy")
    r.register_gpo(gpo)
    result = r.map_to_intune("gpo-003")
    assert result == "Manual Review Required"


def test_map_to_intune_nonexistent_returns_none():
    r = GPORationaliser()
    assert r.map_to_intune("nonexistent") is None


def test_mark_deprecated():
    r = GPORationaliser()
    gpo = GPOPolicy("gpo-004", "Old Policy")
    r.register_gpo(gpo)
    assert r.mark_deprecated("gpo-004") is True
    assert r._gpos["gpo-004"].deprecated is True


def test_rationalisation_report():
    r = GPORationaliser()
    r.register_gpo(GPOPolicy("g1", "BitLocker Policy"))
    r.register_gpo(GPOPolicy("g2", "Old Screensaver"))
    r.map_to_intune("g1")
    r.mark_deprecated("g2")
    report = r.rationalisation_report()
    assert report["total_gpos"] == 2
    assert report["deprecated"] == 1
    assert report["mapped_to_intune"] == 1


def test_list_deprecated_gpos():
    r = GPORationaliser()
    r.register_gpo(GPOPolicy("g-dep", "Deprecated One"))
    r.mark_deprecated("g-dep")
    deps = r.list_deprecated_gpos()
    assert len(deps) == 1


# ===========================================================================
# CONDITIONAL ACCESS TESTS
# ===========================================================================

def test_create_conditional_access_policy():
    mgr = ConditionalAccessManager()
    policy = mgr.create_policy("cap-001", "Require MFA All Users",
                                conditions={"users": "all"},
                                grant_controls=["mfa"])
    assert policy.state == "enabled"


def test_disable_policy():
    mgr = ConditionalAccessManager()
    mgr.create_policy("cap-002", "Block Legacy Auth",
                       conditions={}, grant_controls=["block"])
    assert mgr.disable_policy("cap-002") is True
    assert mgr.list_enabled() == []


def test_enable_policy():
    mgr = ConditionalAccessManager()
    mgr.create_policy("cap-003", "Policy3", conditions={},
                       grant_controls=[], state="disabled")
    mgr.enable_policy("cap-003")
    assert len(mgr.list_enabled()) == 1


def test_requires_mfa_true():
    mgr = ConditionalAccessManager()
    mgr.create_policy("cap-004", "MFA Policy", conditions={},
                       grant_controls=["MFA", "compliant_device"])
    assert mgr.requires_mfa("cap-004") is True


def test_requires_mfa_false():
    mgr = ConditionalAccessManager()
    mgr.create_policy("cap-005", "No MFA", conditions={},
                       grant_controls=["compliant_device"])
    assert mgr.requires_mfa("cap-005") is False


# ===========================================================================
# VNET MANAGER TESTS
# ===========================================================================

def test_create_vnet():
    mgr = VNetManager()
    vnet = mgr.create_vnet("vnet-001", "hub-vnet", ["10.0.0.0/16"],
                            "uksouth", "rg-network")
    assert vnet.name == "hub-vnet"


def test_create_vnet_invalid_cidr_raises():
    mgr = VNetManager()
    with pytest.raises(ValueError):
        mgr.create_vnet("vnet-bad", "bad", ["not-a-cidr"], "uksouth", "rg")


def test_add_subnet():
    mgr = VNetManager()
    mgr.create_vnet("vnet-002", "spoke-vnet", ["10.1.0.0/16"], "uksouth", "rg")
    subnet = mgr.add_subnet("vnet-002", "AzureFirewallSubnet", "10.1.1.0/24")
    assert subnet.name == "AzureFirewallSubnet"
    assert subnet.cidr == "10.1.1.0/24"


def test_attach_nsg_to_subnet():
    mgr = VNetManager()
    mgr.create_vnet("vnet-003", "v3", ["10.2.0.0/16"], "uksouth", "rg")
    mgr.add_subnet("vnet-003", "workload", "10.2.1.0/24")
    result = mgr.attach_nsg_to_subnet("vnet-003", "workload", "nsg-001")
    assert result is True
    assert mgr.get_vnet("vnet-003").subnets["workload"].nsg_id == "nsg-001"


def test_create_peering():
    mgr = VNetManager()
    mgr.create_vnet("hub", "hub", ["10.0.0.0/16"], "uksouth", "rg")
    mgr.create_vnet("spoke", "spoke", ["10.1.0.0/16"], "uksouth", "rg")
    assert mgr.create_peering("hub", "spoke") is True
    assert "spoke" in mgr.get_vnet("hub").peerings
    assert "hub" in mgr.get_vnet("spoke").peerings


def test_cidr_overlap_check_overlapping():
    mgr = VNetManager()
    assert mgr.cidr_overlap_check("10.0.0.0/16", "10.0.1.0/24") is True


def test_cidr_overlap_check_non_overlapping():
    mgr = VNetManager()
    assert mgr.cidr_overlap_check("10.0.0.0/16", "10.1.0.0/16") is False


def test_set_dns_servers():
    mgr = VNetManager()
    mgr.create_vnet("vnet-dns", "dns-vnet", ["10.3.0.0/16"], "uksouth", "rg")
    mgr.set_dns_servers("vnet-dns", ["10.3.0.4", "10.3.0.5"])
    assert mgr.get_vnet("vnet-dns").dns_servers == ["10.3.0.4", "10.3.0.5"]


# ===========================================================================
# NSG MANAGER TESTS
# ===========================================================================

def test_create_nsg():
    mgr = NSGManager()
    nsg = mgr.create_nsg("nsg-001", "workload-nsg", "uksouth")
    assert nsg.name == "workload-nsg"


def test_add_nsg_rule():
    mgr = NSGManager()
    mgr.create_nsg("nsg-002", "test-nsg", "uksouth")
    rule = NSGRule("AllowHTTPS", 100, "Inbound", "Allow", "TCP",
                   "*", "*", "443")
    result = mgr.add_rule("nsg-002", rule)
    assert result is True


def test_duplicate_priority_raises():
    mgr = NSGManager()
    mgr.create_nsg("nsg-003", "dup-nsg", "uksouth")
    rule1 = NSGRule("R1", 100, "Inbound", "Allow", "TCP", "*", "*", "443")
    rule2 = NSGRule("R2", 100, "Inbound", "Allow", "TCP", "*", "*", "80")
    mgr.add_rule("nsg-003", rule1)
    with pytest.raises(ValueError):
        mgr.add_rule("nsg-003", rule2)


def test_get_effective_rules_sorted():
    mgr = NSGManager()
    mgr.create_nsg("nsg-004", "sorted-nsg", "uksouth")
    mgr.add_rule("nsg-004", NSGRule("R200", 200, "Inbound", "Allow", "TCP", "*", "*", "80"))
    mgr.add_rule("nsg-004", NSGRule("R100", 100, "Inbound", "Allow", "TCP", "*", "*", "443"))
    rules = mgr.get_effective_rules("nsg-004", "Inbound")
    assert rules[0].priority == 100


def test_deny_all_inbound():
    mgr = NSGManager()
    mgr.create_nsg("nsg-005", "deny-nsg", "uksouth")
    mgr.deny_all_inbound("nsg-005")
    rules = mgr.get_effective_rules("nsg-005", "Inbound")
    assert any(r.access == "Deny" for r in rules)


# ===========================================================================
# VPN GATEWAY TESTS
# ===========================================================================

def test_create_vpn_gateway():
    mgr = VPNGatewayManager()
    gw = mgr.create_gateway("gw-001", "hub-vpn-gw", "vnet-hub", "VpnGw1")
    assert gw.sku == "VpnGw1"


def test_invalid_vpn_sku_raises():
    mgr = VPNGatewayManager()
    with pytest.raises(ValueError):
        mgr.create_gateway("gw-bad", "bad-gw", "vnet-x", "InvalidSKU")


def test_add_vpn_connection():
    mgr = VPNGatewayManager()
    mgr.create_gateway("gw-002", "gw2", "vnet-hub")
    conn = {"name": "onprem-conn", "type": "IPsec", "sharedKey": "test"}
    result = mgr.add_connection("gw-002", conn)
    assert result is True
    assert len(mgr.list_connections("gw-002")) == 1


def test_list_connections_empty_for_unknown_gw():
    mgr = VPNGatewayManager()
    assert mgr.list_connections("unknown") == []


# ===========================================================================
# EXPRESSROUTE TESTS
# ===========================================================================

def test_create_expressroute_circuit():
    mgr = ExpressRouteManager()
    circuit = mgr.create_circuit("er-001", "er-london", "BT", "London", 1000)
    assert circuit.bandwidth_mbps == 1000


def test_expressroute_invalid_bandwidth_raises():
    mgr = ExpressRouteManager()
    with pytest.raises(ValueError):
        mgr.create_circuit("er-bad", "er", "BT", "London", -100)


def test_expressroute_update_bandwidth():
    mgr = ExpressRouteManager()
    mgr.create_circuit("er-002", "er2", "BT", "London", 500)
    result = mgr.update_bandwidth("er-002", 2000)
    assert result is True
    assert mgr.get_circuit("er-002").bandwidth_mbps == 2000


def test_disable_expressroute_circuit():
    mgr = ExpressRouteManager()
    mgr.create_circuit("er-003", "er3", "BT", "London", 500)
    mgr.disable_circuit("er-003")
    assert mgr.get_circuit("er-003").state == "Disabled"


# ===========================================================================
# AZURE FIREWALL TESTS
# ===========================================================================

def test_add_firewall_rule():
    mgr = AzureFirewallManager()
    rule = AzureFirewallRule("AllowHTTPS", "Network", ["10.0.0.0/16"],
                              ["*"], ["443"], "Allow", ["TCP"])
    mgr.add_rule(rule)
    assert len(mgr.list_rules()) == 1


def test_allow_outbound_https():
    mgr = AzureFirewallManager()
    rule = mgr.allow_outbound_https("10.0.0.0/16")
    assert rule.action == "Allow"
    assert "443" in rule.destination_ports


def test_deny_all_outbound():
    mgr = AzureFirewallManager()
    mgr.deny_all_outbound()
    deny_rules = [r for r in mgr.list_rules() if r.action == "Deny"]
    assert len(deny_rules) == 1


def test_count_allow_and_deny_rules():
    mgr = AzureFirewallManager()
    mgr.allow_outbound_https("10.0.0.0/8")
    mgr.deny_all_outbound()
    assert mgr.count_allow_rules() == 1
    assert mgr.count_deny_rules() == 1


def test_list_rules_by_type():
    mgr = AzureFirewallManager()
    mgr.add_rule(AzureFirewallRule("R1", "Network", ["*"], ["*"], ["80"], "Allow"))
    mgr.add_rule(AzureFirewallRule("R2", "Application", ["*"], ["*"], ["443"], "Allow"))
    assert len(mgr.list_rules("Network")) == 1
    assert len(mgr.list_rules("Application")) == 1


# ===========================================================================
# ARM TEMPLATE TESTS
# ===========================================================================

def _valid_arm_template():
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "resources": [
            {
                "type": "Microsoft.Network/virtualNetworks",
                "apiVersion": "2023-04-01",
                "name": "myVNet",
                "properties": {},
            }
        ],
        "parameters": {"location": {"type": "string"}},
        "outputs": {},
    }


def test_validate_arm_template_valid():
    is_valid, errors = validate_arm_template(_valid_arm_template())
    assert is_valid is True
    assert errors == []


def test_validate_arm_template_missing_resources():
    t = {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
         "contentVersion": "1.0.0.0"}
    is_valid, errors = validate_arm_template(t)
    assert is_valid is False
    assert any("resources" in e for e in errors)


def test_validate_arm_template_invalid_schema():
    t = _valid_arm_template()
    t["$schema"] = "http://invalid.example.com/schema"
    is_valid, errors = validate_arm_template(t)
    assert is_valid is False


def test_validate_arm_template_bad_content_version():
    t = _valid_arm_template()
    t["contentVersion"] = "1.0"
    is_valid, errors = validate_arm_template(t)
    assert is_valid is False


def test_validate_arm_resource_missing_type():
    t = _valid_arm_template()
    t["resources"] = [{"name": "noType", "apiVersion": "2023-01-01"}]
    is_valid, errors = validate_arm_template(t)
    assert is_valid is False
    assert any("type" in e for e in errors)


def test_extract_arm_parameters():
    params = extract_arm_parameters(_valid_arm_template())
    assert "location" in params


def test_extract_arm_outputs():
    outputs = extract_arm_outputs(_valid_arm_template())
    assert isinstance(outputs, dict)


def test_arm_resource_types():
    types = arm_resource_types(_valid_arm_template())
    assert "Microsoft.Network/virtualNetworks" in types


def test_arm_resource_types_empty():
    t = _valid_arm_template()
    t["resources"] = []
    assert arm_resource_types(t) == []


# ===========================================================================
# BICEP TRANSPILER TESTS
# ===========================================================================

def test_parse_bicep_resource_declaration():
    line = "resource myVNet 'Microsoft.Network/virtualNetworks@2023-04-01' = {"
    res = parse_bicep_resource_declaration(line)
    assert res is not None
    assert res.symbolic_name == "myVNet"
    assert res.resource_type == "Microsoft.Network/virtualNetworks"
    assert res.api_version == "2023-04-01"


def test_parse_bicep_invalid_line_returns_none():
    line = "param location string"
    res = parse_bicep_resource_declaration(line)
    assert res is None


def test_bicep_to_arm_skeleton_schema():
    bicep_resources = [BicepResource("Microsoft.Network/virtualNetworks",
                                      "2023-04-01", "myVNet")]
    arm = bicep_to_arm_skeleton(bicep_resources)
    assert "schema.management.azure.com" in arm["$schema"]


def test_bicep_to_arm_skeleton_resources_count():
    resources = [
        BicepResource("Microsoft.Network/virtualNetworks", "2023-04-01", "vnet1"),
        BicepResource("Microsoft.Compute/virtualMachines", "2023-04-01", "vm1"),
    ]
    arm = bicep_to_arm_skeleton(resources)
    assert len(arm["resources"]) == 2


def test_bicep_to_arm_valid_after_transpile():
    bicep_resources = [BicepResource("Microsoft.Network/virtualNetworks",
                                      "2023-04-01", "myVNet")]
    arm = bicep_to_arm_skeleton(bicep_resources)
    is_valid, errors = validate_arm_template(arm)
    assert is_valid is True


# ===========================================================================
# LANDING ZONE TESTS
# ===========================================================================

def test_create_landing_zone():
    mgr = LandingZoneManager()
    lz = mgr.create_landing_zone("Corp-LZ-01", "Corp")
    assert lz.name == "Corp-LZ-01"


def test_create_landing_zone_invalid_mg_raises():
    mgr = LandingZoneManager()
    with pytest.raises(ValueError):
        mgr.create_landing_zone("invalid-lz", "NonExistentMG")


def test_add_subscription_to_zone():
    mgr = LandingZoneManager()
    mgr.create_landing_zone("Online-LZ-01", "Online")
    result = mgr.add_subscription("Online-LZ-01", "sub-aaaa-1111")
    assert result is True
    assert "sub-aaaa-1111" in mgr.get_zone("Online-LZ-01").subscriptions


def test_assign_policy_to_zone():
    mgr = LandingZoneManager()
    mgr.create_landing_zone("Platform-LZ", "Platform")
    result = mgr.assign_policy("Platform-LZ", "Deny-PublicIP")
    assert result is True


def test_landing_zone_summary():
    mgr = LandingZoneManager()
    mgr.create_landing_zone("LZ1", "Corp")
    mgr.add_subscription("LZ1", "sub-001")
    summary = mgr.summary()
    assert summary["total_zones"] == 1
    assert summary["total_subscriptions"] == 1


# ===========================================================================
# POWERSHELL SCRIPT REGISTRY TESTS
# ===========================================================================

def test_register_ps_script():
    registry = PowerShellScriptRegistry()
    script = PowerShellScript("ps-001", "Deploy-VNet.ps1",
                               "Deploys a VNet", "# content", ["azure", "network"])
    registry.register(script)
    assert registry.count() == 1


def test_get_ps_script():
    registry = PowerShellScriptRegistry()
    script = PowerShellScript("ps-002", "Set-IntunePolicy.ps1",
                               "Sets Intune", "# content", ["intune"])
    registry.register(script)
    assert registry.get("ps-002").name == "Set-IntunePolicy.ps1"


def test_search_by_tag():
    registry = PowerShellScriptRegistry()
    registry.register(PowerShellScript("ps-003", "A.ps1", "", "", ["azure", "ad"]))
    registry.register(PowerShellScript("ps-004", "B.ps1", "", "", ["intune"]))
    azure_scripts = registry.search_by_tag("azure")
    assert len(azure_scripts) == 1


def test_mark_tested():
    registry = PowerShellScriptRegistry()
    registry.register(PowerShellScript("ps-005", "C.ps1", "", "", []))
    assert registry.mark_tested("ps-005") is True
    assert registry.get("ps-005").tested is True


def test_list_untested():
    registry = PowerShellScriptRegistry()
    registry.register(PowerShellScript("ps-006", "D.ps1", "", "", []))
    registry.register(PowerShellScript("ps-007", "E.ps1", "", "", []))
    registry.mark_tested("ps-006")
    untested = registry.list_untested()
    assert len(untested) == 1
    assert untested[0].script_id == "ps-007"


def test_export_registry_json():
    registry = PowerShellScriptRegistry()
    registry.register(PowerShellScript("ps-008", "F.ps1", "Desc", "# code", ["tag1"]))
    exported = registry.export_registry()
    data = json.loads(exported)
    assert data[0]["name"] == "F.ps1"


# ===========================================================================
# EXCHANGE ONLINE TESTS
# ===========================================================================

def test_create_mailbox():
    mgr = ExchangeOnlineManager()
    mb = mgr.create_mailbox("user@contoso.com", "User One")
    assert mb.mailbox_type == "UserMailbox"


def test_create_shared_mailbox():
    mgr = ExchangeOnlineManager()
    mb = mgr.create_mailbox("shared@contoso.com", "Shared Inbox", "SharedMailbox")
    assert mb.mailbox_type == "SharedMailbox"


def test_create_mailbox_invalid_type_raises():
    mgr = ExchangeOnlineManager()
    with pytest.raises(ValueError):
        mgr.create_mailbox("x@c.com", "X", "InvalidType")


def test_enable_archive():
    mgr = ExchangeOnlineManager()
    mgr.create_mailbox("arch@contoso.com", "Archive User")
    assert mgr.enable_archive("arch@contoso.com") is True
    assert mgr.get_mailbox("arch@contoso.com").archive_enabled is True


def test_enable_litigation_hold():
    mgr = ExchangeOnlineManager()
    mgr.create_mailbox("lit@contoso.com", "Lit User")
    mgr.enable_litigation_hold("lit@contoso.com")
    assert mgr.get_mailbox("lit@contoso.com").litigation_hold is True


def test_set_forwarding():
    mgr = ExchangeOnlineManager()
    mgr.create_mailbox("src@contoso.com", "Source")
    mgr.set_forwarding("src@contoso.com", "dst@contoso.com")
    assert mgr.get_mailbox("src@contoso.com").forwarding_address == "dst@contoso.com"


def test_mailbox_summary():
    mgr = ExchangeOnlineManager()
    mgr.create_mailbox("u1@c.com", "U1", "UserMailbox")
    mgr.create_mailbox("u2@c.com", "U2", "SharedMailbox")
    summary = mgr.mailbox_summary()
    assert summary["UserMailbox"] == 1
    assert summary["SharedMailbox"] == 1


def test_list_shared_mailboxes():
    mgr = ExchangeOnlineManager()
    mgr.create_mailbox("shared2@c.com", "Shared", "SharedMailbox")
    mgr.create_mailbox("user@c.com", "User", "UserMailbox")
    shared = mgr.list_shared_mailboxes()
    assert len(shared) == 1


# ===========================================================================
# SHAREPOINT MANAGER TESTS
# ===========================================================================

def test_create_sharepoint_site():
    mgr = SharePointManager()
    site = mgr.create_site("sp-001", "https://contoso.sharepoint.com/sites/IT",
                            "IT Team", "TeamSite")
    assert site.title == "IT Team"


def test_invalid_site_template_raises():
    mgr = SharePointManager()
    with pytest.raises(ValueError):
        mgr.create_site("sp-bad", "https://x.com/s", "Bad", "WikiSite")


def test_set_sharing():
    mgr = SharePointManager()
    mgr.create_site("sp-002", "https://contoso.sharepoint.com/sites/HR", "HR")
    result = mgr.set_sharing("sp-002", "Disabled")
    assert result is True
    assert mgr.get_site("sp-002").sharing_capability == "Disabled"


def test_invalid_sharing_raises():
    mgr = SharePointManager()
    mgr.create_site("sp-003", "https://x.com/s", "X")
    with pytest.raises(ValueError):
        mgr.set_sharing("sp-003", "BadSharing")


def test_add_member_to_site():
    mgr = SharePointManager()
    mgr.create_site("sp-004", "https://x.com/s", "Finance")
    mgr.add_member("sp-004", "finance@contoso.com")
    assert "finance@contoso.com" in mgr.get_site("sp-004").members


def test_list_sites_by_template():
    mgr = SharePointManager()
    mgr.create_site("sp-005", "https://x.com/a", "A", "TeamSite")
    mgr.create_site("sp-006", "https://x.com/b", "B", "CommunicationSite")
    assert len(mgr.list_sites_by_template("TeamSite")) == 1


def test_disable_external_sharing():
    mgr = SharePointManager()
    mgr.create_site("sp-007", "https://x.com/s", "Public")
    mgr.disable_external_sharing("sp-007")
    assert mgr.get_site("sp-007").sharing_capability == "Disabled"


# ===========================================================================
# TEAMS MANAGER TESTS
# ===========================================================================

def test_create_team():
    mgr = TeamsManager()
    team = mgr.create_team("t-001", "Infrastructure Team",
                            visibility="Private", owner="admin@contoso.com")
    assert team.visibility == "Private"


def test_create_team_invalid_visibility_raises():
    mgr = TeamsManager()
    with pytest.raises(ValueError):
        mgr.create_team("t-bad", "Bad", visibility="Internal")


def test_add_member_to_team():
    mgr = TeamsManager()
    mgr.create_team("t-002", "Networking Team")
    mgr.add_member("t-002", "eng@contoso.com")
    assert mgr.member_count("t-002") == 1


def test_add_channel():
    mgr = TeamsManager()
    mgr.create_team("t-003", "DevOps Team")
    mgr.add_channel("t-003", "Azure-Migrations")
    assert "Azure-Migrations" in mgr.get_team("t-003").channels


def test_archive_team():
    mgr = TeamsManager()
    mgr.create_team("t-004", "Old Project")
    mgr.archive_team("t-004")
    assert mgr.get_team("t-004").archived is True


def test_list_active_teams():
    mgr = TeamsManager()
    mgr.create_team("t-005", "Active Team")
    mgr.create_team("t-006", "Archived Team")
    mgr.archive_team("t-006")
    active = mgr.list_active_teams()
    assert len(active) == 1
    assert active[0].team_id == "t-005"


# ===========================================================================
# DEFENDER FOR CLOUD TESTS
# ===========================================================================

def test_ingest_defender_alert():
    mgr = DefenderForCloudManager()
    alert = DefenderAlert("alert-001", "High", "/subscriptions/xxx/vms/vm1",
                           "VM_MaliciousConnection", "Suspicious outbound traffic")
    mgr.ingest_alert(alert)
    assert len(mgr.list_active_alerts()) == 1


def test_resolve_alert():
    mgr = DefenderForCloudManager()
    mgr.ingest_alert(DefenderAlert("alert-002", "Medium", "/rg/vm", "VM_Scan", "Scan"))
    assert mgr.resolve_alert("alert-002") is True
    assert len(mgr.list_active_alerts()) == 0


def test_dismiss_alert():
    mgr = DefenderForCloudManager()
    mgr.ingest_alert(DefenderAlert("alert-003", "Low", "/rg/vm", "FalsePositive", "FP"))
    mgr.dismiss_alert("alert-003")
    active = mgr.list_active_alerts()
    assert len(active) == 0


def test_list_by_severity():
    mgr = DefenderForCloudManager()
    mgr.ingest_alert(DefenderAlert("a1", "High", "/r", "T1", "D"))
    mgr.ingest_alert(DefenderAlert("a2", "Low", "/r", "T2", "D"))
    highs = mgr.list_by_severity("High")
    assert len(highs) == 1


def test_high_severity_count():
    mgr = DefenderForCloudManager()
    mgr.ingest_alert(DefenderAlert("h1", "High", "/r", "T", "D"))
    mgr.ingest_alert(DefenderAlert("h2", "High", "/r", "T", "D"))
    mgr.ingest_alert(DefenderAlert("m1", "Medium", "/r", "T", "D"))
    assert mgr.high_severity_count() == 2


def test_sorted_active_alerts_order():
    mgr = DefenderForCloudManager()
    mgr.ingest_alert(DefenderAlert("low1", "Low", "/r", "T", "D"))
    mgr.ingest_alert(DefenderAlert("high1", "High", "/r", "T", "D"))
    mgr.ingest_alert(DefenderAlert("med1", "Medium", "/r", "T", "D"))
    sorted_alerts = mgr.sorted_active_alerts()
    assert sorted_alerts[0].severity == "High"
    assert sorted_alerts[1].severity == "Medium"
    assert sorted_alerts[2].severity == "Low"


def test_alert_summary():
    mgr = DefenderForCloudManager()
    mgr.ingest_alert(DefenderAlert("s1", "High", "/r", "T", "D"))
    mgr.ingest_alert(DefenderAlert("s2", "High", "/r", "T", "D"))
    mgr.ingest_alert(DefenderAlert("s3", "Low", "/r", "T", "D"))
    summary = mgr.alert_summary()
    assert summary["High"] == 2
    assert summary["Low"] == 1


# ===========================================================================
# PARAMETRIZED EDGE CASE TESTS
# ===========================================================================

@pytest.mark.parametrize("upn", [
    "admin@contoso.com",
    "first.last@domain.co.uk",
    "user+tag@example.org",
])
def test_valid_upn_formats(upn):
    mgr = AzureADManager()
    user = mgr.create_user(upn, "Test User", f"oid-{upn}")
    assert user.user_principal_name == upn


@pytest.mark.parametrize("bad_upn", [
    "notanemail",
    "missing@domain",
    "@nodomain.com",
])
def test_invalid_upn_formats(bad_upn):
    mgr = AzureADManager()
    with pytest.raises(ValueError):
        mgr.create_user(bad_upn, "Bad", "oid-bad")


@pytest.mark.parametrize("cidr", [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/24",
])
def test_valid_cidr_blocks(cidr):
    mgr = VNetManager()
    vnet = mgr.create_vnet(f"vnet-{cidr}", "test", [cidr], "uksouth", "rg")
    assert vnet.address_space[0] == cidr


@pytest.mark.parametrize("sku", ["VpnGw1", "VpnGw2", "VpnGw3"])
def test_valid_vpn_skus(sku):
    mgr = VPNGatewayManager()
    gw = mgr.create_gateway(f"gw-{sku}", f"gw-{sku}", "vnet-x", sku)
    assert gw.sku == sku


@pytest.mark.parametrize("bandwidth", [100, 500, 1000, 10000])
def test_valid_er_bandwidths(bandwidth):
    mgr = ExpressRouteManager()
    circuit = mgr.create_circuit(f"er-{bandwidth}", "er", "BT", "London", bandwidth)
    assert circuit.bandwidth_mbps == bandwidth


@pytest.mark.parametrize("mailbox_type", [
    "UserMailbox", "SharedMailbox", "RoomMailbox", "EquipmentMailbox"
])
def test_valid_mailbox_types(mailbox_type):
    mgr = ExchangeOnlineManager()
    mb = mgr.create_mailbox(f"mb_{mailbox_type}@c.com", "MB", mailbox_type)
    assert mb.mailbox_type == mailbox_type


@pytest.mark.parametrize("mg", [
    "Platform", "Landing Zones", "Sandboxes", "Corp", "Online"
])
def test_valid_caf_management_groups(mg):
    lz_mgr = LandingZoneManager()
    lz = lz_mgr.create_landing_zone(f"lz-{mg}", mg)
    assert lz.management_group == mg


@pytest.mark.parametrize("severity", ["High", "Medium", "Low", "Informational"])
def test_alert_severities(severity):
    mgr = DefenderForCloudManager()
    mgr.ingest_alert(DefenderAlert(f"a-{severity}", severity, "/r", "T", "D"))
    alerts = mgr.list_by_severity(severity)
    assert len(alerts) == 1
