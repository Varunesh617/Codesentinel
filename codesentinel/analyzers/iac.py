from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.utils.logger import logger


class IacAnalyzer:
    def analyze(self, file_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return findings

        rel = str(file_path)

        if file_path.suffix == ".tf":
            findings.extend(self._analyze_terraform(content, rel))
        elif file_path.suffix == ".tf.json":
            findings.extend(self._analyze_terraform_json(content, rel))

        return findings

    def _analyze_terraform(self, content: str, rel: str) -> list[Finding]:
        findings: list[Finding] = []

        resources = self._parse_resources(content)
        provider_configs = self._parse_provider_configs(content)
        variables = self._parse_variables(content)

        for name, block, start_line in resources:
            findings.extend(self._check_s3_bucket(block, name, rel, start_line))
            findings.extend(self._check_security_group(block, name, rel, start_line))
            findings.extend(self._check_rds(block, name, rel, start_line))
            findings.extend(self._check_iam_policy(block, name, rel, start_line))

        for name, block, start_line in provider_configs:
            findings.extend(self._check_provider_creds(block, name, rel, start_line))

        for var_name, var_block, start_line in variables:
            findings.extend(self._check_hardcoded_variable(var_name, var_block, rel, start_line))

        return findings

    def _analyze_terraform_json(self, content: str, rel: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            import json
            data = json.loads(content)
        except Exception:
            return findings

        resources = data.get("resource", {})
        for resource_type, instances in resources.items():
            if isinstance(instances, dict):
                for name, block in instances.items():
                    findings.extend(self._check_s3_bucket_json(resource_type, block, name, rel))
                    findings.extend(self._check_security_group_json(resource_type, block, name, rel))
                    findings.extend(self._check_rds_json(resource_type, block, name, rel))

        provider_config = data.get("provider", {})
        if isinstance(provider_config, dict):
            for name, block in provider_config.items():
                findings.extend(self._check_provider_creds_json(block, name, rel))

        return findings

    def _parse_resources(self, content: str) -> list[tuple[str, str, int]]:
        resources: list[tuple[str, str, int]] = []
        pattern = re.compile(r'resource\s+"(\w+)"\s+"(\w+)"\s*\{')
        for m in pattern.finditer(content):
            resource_type = m.group(1)
            resource_name = m.group(2)
            key = f"{resource_type}.{resource_name}"
            block = self._extract_block(content, m.start())
            if block:
                line = content[:m.start()].count("\n") + 1
                resources.append((key, block, line))
        return resources

    def _parse_provider_configs(self, content: str) -> list[tuple[str, str, int]]:
        configs: list[tuple[str, str, int]] = []
        pattern = re.compile(r'provider\s+"(\w+)"\s*\{')
        for m in pattern.finditer(content):
            name = m.group(1)
            block = self._extract_block(content, m.start())
            if block:
                line = content[:m.start()].count("\n") + 1
                configs.append((name, block, line))
        return configs

    def _parse_variables(self, content: str) -> list[tuple[str, str, int]]:
        variables: list[tuple[str, str, int]] = []
        pattern = re.compile(r'variable\s+"(\w+)"\s*\{')
        for m in pattern.finditer(content):
            name = m.group(1)
            block = self._extract_block(content, m.start())
            if block:
                line = content[:m.start()].count("\n") + 1
                variables.append((name, block, line))
        return variables

    def _extract_block(self, content: str, start: int) -> str:
        depth = 0
        in_block = False
        for i in range(start, len(content)):
            if content[i] == "{":
                depth += 1
                in_block = True
            elif content[i] == "}":
                depth -= 1
                if in_block and depth == 0:
                    return content[start:i+1]
        return ""

    def _check_s3_bucket(self, block: str, name: str, rel: str, start_line: int) -> list[Finding]:
        findings: list[Finding] = []
        if "aws_s3_bucket" not in block.split("\n")[0]:
            return findings

        if "server_side_encryption_configuration" not in block:
            findings.append(self._finding(
                "Unencrypted S3 Bucket", Severity.HIGH,
                f"S3 bucket '{name}' has no server-side encryption configured", rel, start_line,
                "Add server_side_encryption_configuration block with aws:kms or AES256",
            ))

        has_acl_public = re.search(r'acl\s*=\s*"(public-read|public-read-write)"', block)
        if has_acl_public:
            findings.append(self._finding(
                "Public S3 Bucket", Severity.HIGH,
                f"S3 bucket '{name}' has public ACL: {has_acl_public.group(1)}", rel, start_line,
                "Remove public ACL or restrict access with bucket policies",
            ))

        if "versioning" not in block or "enabled = true" not in block:
            findings.append(self._finding(
                "S3 Versioning Disabled", Severity.MEDIUM,
                f"S3 bucket '{name}' does not have versioning enabled", rel, start_line,
                "Add versioning { enabled = true } to protect against accidental deletion",
            ))

        return findings

    def _check_security_group(self, block: str, name: str, rel: str, start_line: int) -> list[Finding]:
        findings: list[Finding] = []
        if "aws_security_group" not in block.split("\n")[0] and "aws_security_group_rule" not in block.split("\n")[0]:
            return findings

        sensitive_ports = {"22": "SSH", "3306": "MySQL", "5432": "PostgreSQL", "3389": "RDP", "6379": "Redis"}

        cidr_blocks = re.findall(r'cidr_blocks\s*=\s*\[?"?0\.0\.0\.0/0"?\]?', block)
        if cidr_blocks:
            from_port = re.search(r'from_port\s*=\s*(\d+)', block)
            to_port = re.search(r'to_port\s*=\s*(\d+)', block)
            port_str = from_port.group(1) if from_port else (to_port.group(1) if to_port else "")
            service = sensitive_ports.get(port_str, f"port {port_str}") if port_str else "0.0.0.0/0"

            if port_str in sensitive_ports or not port_str:
                findings.append(self._finding(
                    "Open Security Group", Severity.HIGH,
                    f"Security group '{name}' allows 0.0.0.0/0 on {service}", rel, start_line,
                    "Restrict CIDR blocks to specific IPs or VPC range",
                ))

        return findings

    def _check_rds(self, block: str, name: str, rel: str, start_line: int) -> list[Finding]:
        findings: list[Finding] = []
        if "aws_db_instance" not in block.split("\n")[0]:
            return findings

        if "storage_encrypted" not in block or "storage_encrypted = true" not in block:
            findings.append(self._finding(
                "Unencrypted RDS Instance", Severity.HIGH,
                f"RDS instance '{name}' does not have storage encryption enabled", rel, start_line,
                "Set storage_encrypted = true and specify kms_key_id",
            ))

        if "backup_retention_period" not in block:
            findings.append(self._finding(
                "RDS Backups Disabled", Severity.MEDIUM,
                f"RDS instance '{name}' has no backup retention configured", rel, start_line,
                "Set backup_retention_period to at least 7 days",
            ))

        publicly_accessible = re.search(r'publicly_accessible\s*=\s*true', block)
        if publicly_accessible:
            findings.append(self._finding(
                "Publicly Accessible RDS", Severity.HIGH,
                f"RDS instance '{name}' is publicly accessible", rel, start_line,
                "Set publicly_accessible = false and use private subnets",
            ))

        return findings

    def _check_iam_policy(self, block: str, name: str, rel: str, start_line: int) -> list[Finding]:
        findings: list[Finding] = []
        if "aws_iam_policy" not in block.split("\n")[0] and "aws_iam_role_policy" not in block.split("\n")[0]:
            return findings

        if re.search(r'Effect\s*=\s*"Allow"', block) and re.search(r'Action\s*=\s*"\*"', block) and re.search(r'Resource\s*=\s*"\*"', block):
            findings.append(self._finding(
                "Overly Permissive IAM Policy", Severity.HIGH,
                f"IAM policy '{name}' allows all actions (*) on all resources (*)", rel, start_line,
                "Restrict Action and Resource to the minimum required permissions",
            ))

        return findings

    def _check_provider_creds(self, block: str, name: str, rel: str, start_line: int) -> list[Finding]:
        findings: list[Finding] = []
        if re.search(r'access_key\s*=\s*"', block) or re.search(r'secret_key\s*=\s*"', block):
            findings.append(self._finding(
                "Plaintext Provider Credentials", Severity.CRITICAL,
                f"AWS provider '{name}' has hardcoded access_key or secret_key", rel, start_line,
                "Use environment variables or IAM roles instead of hardcoded credentials",
            ))
        return findings

    def _check_hardcoded_variable(self, var_name: str, block: str, rel: str, start_line: int) -> list[Finding]:
        findings: list[Finding] = []
        sensitive_names = {"password", "secret", "token", "api_key", "access_key", "private_key"}
        if var_name.lower() in sensitive_names:
            default_match = re.search(r'default\s*=\s*"([^"]+)"', block)
            if default_match and default_match.group(1):
                findings.append(self._finding(
                    "Hardcoded Sensitive Variable", Severity.MEDIUM,
                    f"Variable '{var_name}' has a non-empty default value", rel, start_line,
                    "Remove the default value and use environment variables or a secrets manager",
                ))
        return findings

    def _check_s3_bucket_json(self, resource_type: str, block: dict, name: str, rel: str) -> list[Finding]:
        findings: list[Finding] = []
        if resource_type != "aws_s3_bucket":
            return findings
        if "server_side_encryption_configuration" not in block:
            findings.append(self._finding(
                "Unencrypted S3 Bucket", Severity.HIGH,
                f"S3 bucket '{name}' has no server-side encryption", rel, 1,
                "Add server_side_encryption_configuration block",
            ))
        return findings

    def _check_security_group_json(self, resource_type: str, block: dict, name: str, rel: str) -> list[Finding]:
        findings: list[Finding] = []
        if resource_type not in ("aws_security_group", "aws_security_group_rule"):
            return findings
        ingress = block.get("ingress", [])
        for rule in ingress if isinstance(ingress, list) else [ingress]:
            cidr = rule.get("cidr_blocks", [])
            if "0.0.0.0/0" in (cidr if isinstance(cidr, list) else [cidr]):
                findings.append(self._finding(
                    "Open Security Group", Severity.HIGH,
                    f"Security group '{name}' allows 0.0.0.0/0", rel, 1,
                    "Restrict CIDR blocks",
                ))
        return findings

    def _check_rds_json(self, resource_type: str, block: dict, name: str, rel: str) -> list[Finding]:
        findings: list[Finding] = []
        if resource_type != "aws_db_instance":
            return findings
        if not block.get("storage_encrypted"):
            findings.append(self._finding(
                "Unencrypted RDS Instance", Severity.HIGH,
                f"RDS instance '{name}' not encrypted", rel, 1,
                "Set storage_encrypted = true",
            ))
        return findings

    def _check_provider_creds_json(self, block: dict, name: str, rel: str) -> list[Finding]:
        findings: list[Finding] = []
        if block.get("access_key") or block.get("secret_key"):
            findings.append(self._finding(
                "Plaintext Provider Credentials", Severity.CRITICAL,
                f"AWS provider '{name}' has hardcoded credentials", rel, 1,
                "Use environment variables or IAM roles",
            ))
        return findings

    def _finding(self, title: str, severity: Severity, description: str, file: str, line: int, fix: str) -> Finding:
        return Finding(
            title=title,
            severity=severity,
            confidence=Confidence.HIGH,
            file=file,
            line=line,
            description=description,
            fix=fix,
            category=Category.SECURITY,
        )
