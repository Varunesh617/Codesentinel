from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Optional

import requests

from codesentinel.cloud.base import CloudProvider
from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.utils.logger import logger


class DigitalOceanProvider(CloudProvider):
    name = "digitalocean"

    SENSITIVE_PORTS: dict[int, str] = {
        22: "SSH",
        3389: "RDP",
        3306: "MySQL",
        5432: "PostgreSQL",
        6379: "Redis",
        9200: "Elasticsearch",
        27017: "MongoDB",
    }

    def __init__(
        self,
        checks: Optional[list[str]] = None,
    ) -> None:
        self.checks = checks or ["droplet", "kubernetes", "firewall", "loadbalancer", "vpc", "cdn"]
        self._token: str = ""
        self._headers: dict[str, str] = {}
        self._init_client()

    def _init_client(self) -> None:
        self._token = os.environ.get("DO_API_TOKEN", "")
        if self._token:
            self._headers = {
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
            }

    def is_available(self) -> bool:
        if not self._token:
            return False
        try:
            resp = requests.get(
                "https://api.digitalocean.com/v2/account",
                headers=self._headers,
                timeout=10,
            )
            return resp.status_code == 200
        except requests.RequestException as e:
            logger.debug("DO API not available: %s", e)
            return False

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        if not self.is_available():
            logger.warning("DigitalOcean provider not available (set DO_API_TOKEN)")
            return findings

        if "droplet" in self.checks:
            try:
                findings.extend(self._check_droplets())
            except Exception as e:
                logger.debug("DO droplet check failed: %s", e)

        if "kubernetes" in self.checks:
            try:
                findings.extend(self._check_kubernetes())
            except Exception as e:
                logger.debug("DO kubernetes check failed: %s", e)

        if "firewall" in self.checks:
            try:
                findings.extend(self._check_firewalls())
            except Exception as e:
                logger.debug("DO firewall check failed: %s", e)

        if "loadbalancer" in self.checks:
            try:
                findings.extend(self._check_load_balancers())
            except Exception as e:
                logger.debug("DO load balancer check failed: %s", e)

        if "vpc" in self.checks:
            try:
                findings.extend(self._check_vpcs())
            except Exception as e:
                logger.debug("DO VPC check failed: %s", e)

        if "cdn" in self.checks:
            try:
                findings.extend(self._check_cdn())
            except Exception as e:
                logger.debug("DO CDN check failed: %s", e)

        return findings

    def _get(self, path: str) -> dict[str, Any]:
        url = f"https://api.digitalocean.com/v2{path}"
        resp = requests.get(url, headers=self._headers, timeout=15)
        resp.raise_for_status()
        return resp.json()

    def _finding(
        self,
        title: str,
        severity: Severity,
        resource: str,
        description: str,
        evidence: str = "",
        cwe: str = "",
    ) -> Finding:
        return Finding(
            title=title,
            severity=severity,
            confidence=Confidence.HIGH,
            file=resource,
            line=0,
            description=description,
            evidence=evidence,
            category=Category.CLOUD,
            cwe=cwe,
        )

    # ── Droplets ──────────────────────────────────────────────────────────

    def _check_droplets(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            data = self._get("/droplets")
        except requests.RequestException as e:
            logger.debug("Cannot list droplets: %s", e)
            return findings

        for d in data.get("droplets", []):
            name = d.get("name", "unknown")
            did = d.get("id", 0)
            urn = f"do:droplet:{did}"

            features = d.get("features", [])
            if "backups" not in features:
                findings.append(self._finding(
                    title="Droplet Without Backups",
                    severity=Severity.MEDIUM,
                    resource=urn,
                    description=f"Droplet {name} ({did}) does not have backups enabled",
                    evidence=f"Droplet {name} features: {features}",
                    cwe="CWE-778",
                ))

            for net in d.get("networks", {}).get("v4", []):
                if net.get("type") == "public":
                    ip = net.get("ip_address", "")
                    findings.append(self._finding(
                        title="Droplet Has Public IP Address",
                        severity=Severity.MEDIUM,
                        resource=urn,
                        description=f"Droplet {name} ({did}) has a public IPv4 address {ip}",
                        evidence=f"Public IP: {ip} on {name}",
                        cwe="CWE-284",
                    ))
                    break

        return findings

    # ── Kubernetes ────────────────────────────────────────────────────────

    def _check_kubernetes(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            data = self._get("/kubernetes/clusters")
        except requests.RequestException as e:
            logger.debug("Cannot list k8s clusters: %s", e)
            return findings

        for cluster in data.get("kubernetes_clusters", []):
            name = cluster.get("name", "unknown")
            cid = cluster.get("id", "")
            urn = f"do:kubernetes:{cid}"

            if not cluster.get("auto_upgrade", False):
                findings.append(self._finding(
                    title="Kubernetes Cluster Without Auto-Upgrade",
                    severity=Severity.HIGH,
                    resource=urn,
                    description=f"K8s cluster {name} ({cid}) does not have auto-upgrade enabled",
                    evidence=f"auto_upgrade=False on {name}",
                    cwe="CWE-1104",
                ))

            for np in cluster.get("node_pools", []):
                pool_name = np.get("name", "unknown")
                if not np.get("auto_scale", False):
                    findings.append(self._finding(
                        title="K8s Node Pool Without Auto-Scaling",
                        severity=Severity.MEDIUM,
                        resource=urn,
                        description=f"Node pool {pool_name} in cluster {name} does not have auto-scaling enabled",
                        evidence=f"auto_scale=False for pool {pool_name}",
                        cwe="CWE-665",
                    ))

        return findings

    # ── Firewalls ─────────────────────────────────────────────────────────

    def _check_firewalls(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            data = self._get("/firewalls")
        except requests.RequestException as e:
            logger.debug("Cannot list firewalls: %s", e)
            return findings

        for fw in data.get("firewalls", []):
            fw_name = fw.get("name", "unknown")
            fw_id = fw.get("id", "")
            urn = f"do:firewall:{fw_id}"

            for inbound in fw.get("inbound_rules", []):
                ports_str = inbound.get("ports", "")
                port = self._parse_port(ports_str)
                if port is None or port not in self.SENSITIVE_PORTS:
                    continue
                sources = inbound.get("sources", {})
                for addr in sources.get("addresses", []):
                    if addr == "0.0.0.0/0":
                        service = self.SENSITIVE_PORTS[port]
                        findings.append(self._finding(
                            title=f"Firewall Allows Open {service} Access",
                            severity=Severity.HIGH if port != 22 else Severity.CRITICAL,
                            resource=urn,
                            description=f"Firewall {fw_name} ({fw_id}) allows {service} (port {port}) from 0.0.0.0/0",
                            evidence=f"Port {port} ({service}) open to 0.0.0.0/0 in {fw_name}",
                            cwe="CWE-284",
                        ))

        return findings

    @staticmethod
    def _parse_port(ports_str: str) -> Optional[int]:
        try:
            if "-" in ports_str:
                return int(ports_str.split("-")[0])
            return int(ports_str)
        except (ValueError, TypeError):
            return None

    # ── Load Balancers ────────────────────────────────────────────────────

    def _check_load_balancers(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            data = self._get("/load_balancers")
        except requests.RequestException as e:
            logger.debug("Cannot list load balancers: %s", e)
            return findings

        for lb in data.get("load_balancers", []):
            lb_name = lb.get("name", "unknown")
            lb_id = lb.get("id", "")
            urn = f"do:loadbalancer:{lb_id}"

            if not lb.get("health_check", {}).get("protocol"):
                findings.append(self._finding(
                    title="Load Balancer Without Health Check",
                    severity=Severity.MEDIUM,
                    resource=urn,
                    description=f"Load balancer {lb_name} ({lb_id}) does not have health checks configured",
                    evidence=f"No health check protocol on {lb_name}",
                    cwe="CWE-665",
                ))

            for rule in lb.get("forwarding_rules", []):
                entry_proto = rule.get("entry_protocol", "")
                if entry_proto == "http":
                    findings.append(self._finding(
                        title="Load Balancer Forwards HTTP Without TLS",
                        severity=Severity.HIGH,
                        resource=urn,
                        description=f"Load balancer {lb_name} ({lb_id}) forwards HTTP traffic, not HTTPS",
                        evidence=f"Entry protocol: {entry_proto} on {lb_name}",
                        cwe="CWE-319",
                    ))
                    break

        return findings

    # ── VPCs ──────────────────────────────────────────────────────────────

    def _check_vpcs(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            data = self._get("/vpcs")
        except requests.RequestException as e:
            logger.debug("Cannot list VPCs: %s", e)
            return findings

        for vpc in data.get("vpcs", []):
            vpc_name = vpc.get("name", "unknown")
            vpc_id = vpc.get("id", "")
            urn = f"do:vpc:{vpc_id}"

            if vpc.get("default", False):
                findings.append(self._finding(
                    title="Default VPC In Use",
                    severity=Severity.LOW,
                    resource=urn,
                    description=f"VPC {vpc_name} ({vpc_id}) is the default VPC; resource isolation may be weaker",
                    evidence=f"Default VPC: {vpc_name}",
                    cwe="CWE-665",
                ))

        return findings

    # ── CDN / Spaces ──────────────────────────────────────────────────────

    def _check_cdn(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            data = self._get("/cdn/endpoints")
        except requests.RequestException as e:
            logger.debug("Cannot list CDN endpoints: %s", e)
            return findings

        for ep in data.get("endpoints", []):
            ep_id = ep.get("id", "")
            origin = ep.get("origin", "")
            urn = f"do:cdn:{ep_id}"

            if not ep.get("certificate_id"):
                findings.append(self._finding(
                    title="CDN Endpoint Without Custom HTTPS",
                    severity=Severity.HIGH,
                    resource=urn,
                    description=f"CDN endpoint {ep_id} (origin: {origin}) does not have a custom HTTPS certificate",
                    evidence=f"No certificate_id on {ep_id}",
                    cwe="CWE-319",
                ))

        return findings
