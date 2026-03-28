"""
azure_networking.py
Simulates Azure networking components: VNets, Subnets, NSGs, VPN Gateway,
ExpressRoute, Azure Firewall, and DNS — for a Microsoft cloud transformation POC.
No live Azure API calls; all state is maintained in Python dicts.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class Subnet:
    name: str
    cidr: str
    nsg_id: str = ""
    route_table_id: str = ""
    delegations: list[str] = field(default_factory=list)


@dataclass
class VirtualNetwork:
    vnet_id: str
    name: str
    address_space: list[str]
    location: str
    resource_group: str
    subnets: dict[str, Subnet] = field(default_factory=dict)
    dns_servers: list[str] = field(default_factory=list)
    peerings: list[str] = field(default_factory=list)  # peer vnet_ids
    tags: dict[str, str] = field(default_factory=dict)


@dataclass
class NSGRule:
    name: str
    priority: int
    direction: str          # Inbound / Outbound
    access: str             # Allow / Deny
    protocol: str           # TCP / UDP / *
    source_address: str
    destination_address: str
    destination_port: str


@dataclass
class NetworkSecurityGroup:
    nsg_id: str
    name: str
    location: str
    rules: list[NSGRule] = field(default_factory=list)


@dataclass
class VPNGateway:
    gateway_id: str
    name: str
    vnet_id: str
    sku: str = "VpnGw1"
    vpn_type: str = "RouteBased"
    connections: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ExpressRouteCircuit:
    circuit_id: str
    name: str
    service_provider: str
    peering_location: str
    bandwidth_mbps: int
    sku_tier: str = "Standard"
    state: str = "Enabled"


@dataclass
class AzureFirewallRule:
    rule_name: str
    rule_type: str          # Network / Application
    source_addresses: list[str]
    destination_addresses: list[str]
    destination_ports: list[str]
    action: str = "Allow"   # Allow / Deny
    protocols: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# VNet manager
# ---------------------------------------------------------------------------

class VNetManager:
    """Manages Azure Virtual Networks and their subnets."""

    def __init__(self) -> None:
        self._vnets: dict[str, VirtualNetwork] = {}

    def create_vnet(self, vnet_id: str, name: str, address_space: list[str],
                    location: str, resource_group: str,
                    tags: dict[str, str] | None = None) -> VirtualNetwork:
        self._validate_cidrs(address_space)
        vnet = VirtualNetwork(
            vnet_id=vnet_id,
            name=name,
            address_space=address_space,
            location=location,
            resource_group=resource_group,
            tags=tags or {},
        )
        self._vnets[vnet_id] = vnet
        return vnet

    def _validate_cidrs(self, cidrs: list[str]) -> None:
        for cidr in cidrs:
            ipaddress.ip_network(cidr, strict=False)  # raises ValueError if invalid

    def add_subnet(self, vnet_id: str, subnet_name: str, cidr: str) -> Subnet:
        vnet = self._get_vnet(vnet_id)
        self._validate_cidrs([cidr])
        subnet = Subnet(name=subnet_name, cidr=cidr)
        vnet.subnets[subnet_name] = subnet
        return subnet

    def attach_nsg_to_subnet(self, vnet_id: str, subnet_name: str,
                              nsg_id: str) -> bool:
        vnet = self._get_vnet(vnet_id)
        subnet = vnet.subnets.get(subnet_name)
        if subnet is None:
            return False
        subnet.nsg_id = nsg_id
        return True

    def set_dns_servers(self, vnet_id: str, dns_servers: list[str]) -> None:
        vnet = self._get_vnet(vnet_id)
        vnet.dns_servers = dns_servers

    def create_peering(self, vnet_id_a: str, vnet_id_b: str) -> bool:
        vnet_a = self._vnets.get(vnet_id_a)
        vnet_b = self._vnets.get(vnet_id_b)
        if vnet_a is None or vnet_b is None:
            return False
        if vnet_id_b not in vnet_a.peerings:
            vnet_a.peerings.append(vnet_id_b)
        if vnet_id_a not in vnet_b.peerings:
            vnet_b.peerings.append(vnet_id_a)
        return True

    def get_vnet(self, vnet_id: str) -> VirtualNetwork | None:
        return self._vnets.get(vnet_id)

    def list_vnets(self) -> list[VirtualNetwork]:
        return list(self._vnets.values())

    def _get_vnet(self, vnet_id: str) -> VirtualNetwork:
        vnet = self._vnets.get(vnet_id)
        if vnet is None:
            raise KeyError(f"VNet not found: {vnet_id}")
        return vnet

    def cidr_overlap_check(self, cidr_a: str, cidr_b: str) -> bool:
        """Returns True if the two CIDR blocks overlap."""
        net_a = ipaddress.ip_network(cidr_a, strict=False)
        net_b = ipaddress.ip_network(cidr_b, strict=False)
        return net_a.overlaps(net_b)


# ---------------------------------------------------------------------------
# NSG manager
# ---------------------------------------------------------------------------

class NSGManager:
    """Manages Network Security Groups and their rules."""

    def __init__(self) -> None:
        self._nsgs: dict[str, NetworkSecurityGroup] = {}

    def create_nsg(self, nsg_id: str, name: str, location: str) -> NetworkSecurityGroup:
        nsg = NetworkSecurityGroup(nsg_id=nsg_id, name=name, location=location)
        self._nsgs[nsg_id] = nsg
        return nsg

    def add_rule(self, nsg_id: str, rule: NSGRule) -> bool:
        nsg = self._nsgs.get(nsg_id)
        if nsg is None:
            return False
        # Priorities must be unique per direction
        existing_priorities = {
            r.priority for r in nsg.rules if r.direction == rule.direction
        }
        if rule.priority in existing_priorities:
            raise ValueError(
                f"Priority {rule.priority} already exists for direction {rule.direction}"
            )
        nsg.rules.append(rule)
        return True

    def get_nsg(self, nsg_id: str) -> NetworkSecurityGroup | None:
        return self._nsgs.get(nsg_id)

    def get_effective_rules(self, nsg_id: str, direction: str) -> list[NSGRule]:
        nsg = self._nsgs.get(nsg_id)
        if nsg is None:
            return []
        rules = [r for r in nsg.rules if r.direction == direction]
        return sorted(rules, key=lambda r: r.priority)

    def deny_all_inbound(self, nsg_id: str) -> bool:
        rule = NSGRule(
            name="DenyAllInbound",
            priority=4096,
            direction="Inbound",
            access="Deny",
            protocol="*",
            source_address="*",
            destination_address="*",
            destination_port="*",
        )
        return self.add_rule(nsg_id, rule)


# ---------------------------------------------------------------------------
# VPN Gateway manager
# ---------------------------------------------------------------------------

class VPNGatewayManager:
    """Simulates Azure VPN Gateway provisioning and connection management."""

    VALID_SKUS = {"Basic", "VpnGw1", "VpnGw2", "VpnGw3", "VpnGw4", "VpnGw5"}

    def __init__(self) -> None:
        self._gateways: dict[str, VPNGateway] = {}

    def create_gateway(self, gateway_id: str, name: str,
                       vnet_id: str, sku: str = "VpnGw1") -> VPNGateway:
        if sku not in self.VALID_SKUS:
            raise ValueError(f"Invalid VPN Gateway SKU: {sku}")
        gw = VPNGateway(gateway_id=gateway_id, name=name, vnet_id=vnet_id, sku=sku)
        self._gateways[gateway_id] = gw
        return gw

    def add_connection(self, gateway_id: str, connection: dict[str, Any]) -> bool:
        gw = self._gateways.get(gateway_id)
        if gw is None:
            return False
        gw.connections.append(connection)
        return True

    def get_gateway(self, gateway_id: str) -> VPNGateway | None:
        return self._gateways.get(gateway_id)

    def list_connections(self, gateway_id: str) -> list[dict[str, Any]]:
        gw = self._gateways.get(gateway_id)
        return gw.connections if gw else []


# ---------------------------------------------------------------------------
# ExpressRoute manager
# ---------------------------------------------------------------------------

class ExpressRouteManager:
    """Simulates Azure ExpressRoute circuit management."""

    def __init__(self) -> None:
        self._circuits: dict[str, ExpressRouteCircuit] = {}

    def create_circuit(self, circuit_id: str, name: str,
                       service_provider: str, peering_location: str,
                       bandwidth_mbps: int, sku_tier: str = "Standard") -> ExpressRouteCircuit:
        if bandwidth_mbps <= 0:
            raise ValueError("Bandwidth must be positive")
        circuit = ExpressRouteCircuit(
            circuit_id=circuit_id,
            name=name,
            service_provider=service_provider,
            peering_location=peering_location,
            bandwidth_mbps=bandwidth_mbps,
            sku_tier=sku_tier,
        )
        self._circuits[circuit_id] = circuit
        return circuit

    def get_circuit(self, circuit_id: str) -> ExpressRouteCircuit | None:
        return self._circuits.get(circuit_id)

    def update_bandwidth(self, circuit_id: str, new_bandwidth: int) -> bool:
        circuit = self._circuits.get(circuit_id)
        if circuit is None or new_bandwidth <= 0:
            return False
        circuit.bandwidth_mbps = new_bandwidth
        return True

    def disable_circuit(self, circuit_id: str) -> bool:
        circuit = self._circuits.get(circuit_id)
        if circuit is None:
            return False
        circuit.state = "Disabled"
        return True


# ---------------------------------------------------------------------------
# Azure Firewall manager
# ---------------------------------------------------------------------------

class AzureFirewallManager:
    """Simulates Azure Firewall rule collection management."""

    def __init__(self) -> None:
        self._rules: list[AzureFirewallRule] = []

    def add_rule(self, rule: AzureFirewallRule) -> None:
        self._rules.append(rule)

    def list_rules(self, rule_type: str | None = None) -> list[AzureFirewallRule]:
        if rule_type is None:
            return list(self._rules)
        return [r for r in self._rules if r.rule_type == rule_type]

    def allow_outbound_https(self, source_prefix: str) -> AzureFirewallRule:
        rule = AzureFirewallRule(
            rule_name=f"Allow-HTTPS-{source_prefix.replace('/', '-')}",
            rule_type="Network",
            source_addresses=[source_prefix],
            destination_addresses=["*"],
            destination_ports=["443"],
            action="Allow",
            protocols=["TCP"],
        )
        self.add_rule(rule)
        return rule

    def deny_all_outbound(self) -> AzureFirewallRule:
        rule = AzureFirewallRule(
            rule_name="DenyAllOutbound",
            rule_type="Network",
            source_addresses=["*"],
            destination_addresses=["*"],
            destination_ports=["*"],
            action="Deny",
            protocols=["*"],
        )
        self.add_rule(rule)
        return rule

    def count_allow_rules(self) -> int:
        return sum(1 for r in self._rules if r.action == "Allow")

    def count_deny_rules(self) -> int:
        return sum(1 for r in self._rules if r.action == "Deny")
