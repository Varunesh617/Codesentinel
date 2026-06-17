from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Optional

from codesentinel.cloud.base import CloudProvider
from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.utils.logger import logger


class AWSProvider(CloudProvider):
    name = "aws"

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
        regions: Optional[list[str]] = None,
        checks: Optional[list[str]] = None,
    ) -> None:
        self.regions = regions or []
        self.checks = checks or ["s3", "iam", "ec2", "cloudtrail", "rds"]
        self._session = None
        self._init_session()

    def _init_session(self) -> None:
        try:
            import boto3
            self._session = boto3.Session()
            if not self.regions:
                self.regions = self._session.get_available_regions("ec2")
        except ImportError:
            logger.error("boto3 not installed. Run: pip install codesentinel[cloud]")
        except Exception as e:
            logger.debug("AWS session init failed: %s", e)

    def is_available(self) -> bool:
        if not self._session:
            return False
        try:
            sts = self._session.client("sts")
            sts.get_caller_identity()
            return True
        except Exception as e:
            logger.debug("AWS not available: %s", e)
            return False

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        if not self.is_available():
            logger.warning("AWS provider not available (check credentials)")
            return findings

        if "s3" in self.checks:
            try:
                findings.extend(self._check_s3())
            except Exception as e:
                logger.debug("S3 check failed: %s", e)

        if "iam" in self.checks:
            try:
                findings.extend(self._check_iam())
            except Exception as e:
                logger.debug("IAM check failed: %s", e)

        if "ec2" in self.checks:
            try:
                findings.extend(self._check_ec2())
            except Exception as e:
                logger.debug("EC2 check failed: %s", e)

        if "cloudtrail" in self.checks:
            try:
                findings.extend(self._check_cloudtrail())
            except Exception as e:
                logger.debug("CloudTrail check failed: %s", e)

        if "rds" in self.checks:
            try:
                findings.extend(self._check_rds())
            except Exception as e:
                logger.debug("RDS check failed: %s", e)

        return findings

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

    # ── S3 ──────────────────────────────────────────────────────────────

    def _check_s3(self) -> list[Finding]:
        import boto3
        findings: list[Finding] = []
        s3 = self._session.client("s3")

        try:
            buckets = s3.list_buckets().get("Buckets", [])
        except Exception as e:
            logger.debug("Cannot list S3 buckets: %s", e)
            return findings

        for bucket in buckets:
            name = bucket["Name"]
            arn = f"arn:aws:s3:::{name}"

            # Public access via bucket policy
            try:
                policy_status = s3.get_bucket_policy_status(Bucket=name)
                if policy_status.get("PolicyStatus", {}).get("IsPublic"):
                    findings.append(self._finding(
                        title="S3 Bucket Publicly Accessible",
                        severity=Severity.CRITICAL,
                        resource=arn,
                        description=f"S3 bucket {name} allows public access via bucket policy",
                        evidence="Bucket policy has Public: * access",
                        cwe="CWE-284",
                    ))
            except Exception:
                pass

            # No encryption
            try:
                s3.get_bucket_encryption(Bucket=name)
            except Exception:
                findings.append(self._finding(
                    title="S3 Bucket Without Encryption",
                    severity=Severity.HIGH,
                    resource=arn,
                    description=f"S3 bucket {name} does not have default encryption enabled",
                    evidence="No bucket encryption policy found",
                    cwe="CWE-311",
                ))

            # No versioning
            try:
                versioning = s3.get_bucket_versioning(Bucket=name)
                if versioning.get("Status") != "Enabled":
                    findings.append(self._finding(
                        title="S3 Bucket Without Versioning",
                        severity=Severity.MEDIUM,
                        resource=arn,
                        description=f"S3 bucket {name} does not have versioning enabled",
                        evidence=f"Versioning status: {versioning.get('Status', 'Not set')}",
                        cwe="CWE-778",
                    ))
            except Exception:
                pass

            # No logging
            try:
                logging = s3.get_bucket_logging(Bucket=name)
                if not logging.get("LoggingEnabled"):
                    findings.append(self._finding(
                        title="S3 Bucket Without Access Logging",
                        severity=Severity.MEDIUM,
                        resource=arn,
                        description=f"S3 bucket {name} does not have access logging enabled",
                        evidence="No LoggingEnabled configuration found",
                        cwe="CWE-778",
                    ))
            except Exception:
                pass

        return findings

    # ── IAM ──────────────────────────────────────────────────────────────

    def _check_iam(self) -> list[Finding]:
        findings: list[Finding] = []
        iam = self._session.client("iam")

        # Root account MFA
        try:
            summary = iam.get_account_summary()
            if not summary.get("SummaryMap", {}).get("AccountMFAEnabled", 0):
                findings.append(self._finding(
                    title="AWS Root Account Has No MFA",
                    severity=Severity.CRITICAL,
                    resource="arn:aws:iam::root",
                    description="Root account does not have MFA enabled",
                    evidence="AccountMFAEnabled is False in account summary",
                    cwe="CWE-308",
                ))
        except Exception as e:
            logger.debug("Root MFA check failed: %s", e)

        # Users with admin access
        try:
            paginator = iam.get_paginator("list_users")
            for page in paginator.paginate():
                for user in page["Users"]:
                    username = user["UserName"]
                    arn = user["Arn"]
                    self._check_user_admin(iam, username, arn, findings)
        except Exception as e:
            logger.debug("IAM user check failed: %s", e)

        return findings

    def _check_user_admin(self, iam, username: str, arn: str, findings: list[Finding]) -> None:
        # Check attached managed policies
        try:
            paginator = iam.get_paginator("list_attached_user_policies")
            for page in paginator.paginate(UserName=username):
                for policy in page["AttachedPolicies"]:
                    if self._is_admin_policy(policy["PolicyName"], policy["PolicyArn"], iam):
                        findings.append(self._finding(
                            title="IAM User Has Admin Access",
                            severity=Severity.CRITICAL,
                            resource=arn,
                            description=f"IAM user {username} has a managed policy with full admin access",
                            evidence=f"Attached policy: {policy['PolicyName']} ({policy['PolicyArn']})",
                            cwe="CWE-732",
                        ))
        except Exception:
            pass

        # Check inline policies
        try:
            paginator = iam.get_paginator("list_user_policies")
            for page in paginator.paginate(UserName=username):
                for policy_name in page["PolicyNames"]:
                    policy_doc = iam.get_user_policy(UserName=username, PolicyName=policy_name)
                    if self._policy_grants_admin(policy_doc.get("PolicyDocument", {})):
                        findings.append(self._finding(
                            title="IAM User Has Admin Access",
                            severity=Severity.CRITICAL,
                            resource=arn,
                            description=f"IAM user {username} has an inline policy with full admin access",
                            evidence=f"Inline policy: {policy_name}",
                            cwe="CWE-732",
                        ))
        except Exception:
            pass

    def _is_admin_policy(self, policy_name: str, policy_arn: str, iam) -> bool:
        if policy_name in ("AdministratorAccess", "PowerUserAccess"):
            return True
        try:
            version = iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
            doc = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version)
            return self._policy_grants_admin(doc["PolicyVersion"].get("Document", {}))
        except Exception:
            return False

    def _policy_grants_admin(self, doc: dict) -> bool:
        statements = doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if stmt.get("Effect") == "Allow":
                action = stmt.get("Action", [])
                if isinstance(action, str):
                    action = [action]
                resource = stmt.get("Resource", [])
                if isinstance(resource, str):
                    resource = [resource]
                if "*" in action and "*" in resource:
                    return True
        return False

    # ── EC2 ──────────────────────────────────────────────────────────────

    def _check_ec2(self) -> list[Finding]:
        findings: list[Finding] = []
        ec2 = self._session.client("ec2")

        for region in self.regions:
            try:
                ec2r = self._session.client("ec2", region_name=region)
                findings.extend(self._check_ec2_security_groups(ec2r, region))
                findings.extend(self._check_ec2_volumes(ec2r, region))
                findings.extend(self._check_ec2_unused_eips(ec2r, region))
            except Exception as e:
                logger.debug("EC2 check failed in %s: %s", region, e)

        return findings

    def _check_ec2_security_groups(self, ec2, region: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            sgs = ec2.describe_security_groups()["SecurityGroups"]
        except Exception:
            return findings

        for sg in sgs:
            sg_id = sg["GroupId"]
            sg_name = sg.get("GroupName", "")
            for perm in sg.get("IpPermissions", []):
                port = perm.get("FromPort", 0)
                if port not in self.SENSITIVE_PORTS:
                    continue
                for ip_range in perm.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        service = self.SENSITIVE_PORTS[port]
                        findings.append(self._finding(
                            title=f"Security Group Allows Open {service} Access",
                            severity=Severity.CRITICAL if port in (22, 3389) else Severity.HIGH,
                            resource=f"arn:aws:ec2:{region}::security-group/{sg_id}",
                            description=f"Security group {sg_name} ({sg_id}) allows {service} (port {port}) from 0.0.0.0/0",
                            evidence=f"Port {port} ({service}) open to 0.0.0.0/0 in {sg_name} ({sg_id})",
                            cwe="CWE-284",
                        ))

        return findings

    def _check_ec2_volumes(self, ec2, region: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            volumes = ec2.describe_volumes()["Volumes"]
        except Exception:
            return findings

        for vol in volumes:
            vol_id = vol["VolumeId"]
            if not vol.get("Encrypted", False):
                findings.append(self._finding(
                    title="EBS Volume Not Encrypted",
                    severity=Severity.HIGH,
                    resource=f"arn:aws:ec2:{region}::volume/{vol_id}",
                    description=f"EBS volume {vol_id} in {region} is not encrypted",
                    evidence=f"Volume {vol_id} has Encryption=False",
                    cwe="CWE-311",
                ))

        return findings

    def _check_ec2_unused_eips(self, ec2, region: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            addresses = ec2.describe_addresses()["Addresses"]
        except Exception:
            return findings

        for addr in addresses:
            if "AssociationId" not in addr:
                public_ip = addr.get("PublicIp", "unknown")
                findings.append(self._finding(
                    title="Unused Elastic IP Address",
                    severity=Severity.MEDIUM,
                    resource=f"eipalloc:{public_ip}",
                    description=f"Elastic IP {public_ip} in {region} is not associated with any instance",
                    evidence=f"Unassociated EIP: {public_ip} in {region}",
                    cwe="CWE-665",
                ))

        return findings

    # ── CloudTrail ───────────────────────────────────────────────────────

    def _check_cloudtrail(self) -> list[Finding]:
        findings: list[Finding] = []
        ct = self._session.client("cloudtrail")

        try:
            trails = ct.describe_trails()["trailList"]
        except Exception as e:
            logger.debug("CloudTrail check failed: %s", e)
            return findings

        if not trails:
            findings.append(self._finding(
                title="CloudTrail Not Configured",
                severity=Severity.HIGH,
                resource="arn:aws:cloudtrail:::",
                description="AWS CloudTrail is not configured in any region",
                evidence="No trails found via describe_trails()",
                cwe="CWE-778",
            ))
            return findings

        has_multi_region = False
        for trail in trails:
            if trail.get("IsMultiRegionTrail"):
                has_multi_region = True
            # Check if logging is enabled
            try:
                status = ct.get_trail_status(Name=trail["TrailARN"])
                if not status.get("IsLogging", False):
                    findings.append(self._finding(
                        title="CloudTrail Not Logging",
                        severity=Severity.HIGH,
                        resource=trail["TrailARN"],
                        description=f"CloudTrail {trail.get('Name', 'unknown')} is not actively logging",
                        evidence=f"Trail {trail['TrailARN']} has IsLogging=False",
                        cwe="CWE-778",
                    ))
            except Exception:
                pass

        if not has_multi_region:
            findings.append(self._finding(
                title="CloudTrail Not Multi-Region",
                severity=Severity.MEDIUM,
                resource="arn:aws:cloudtrail:::",
                description="No multi-region CloudTrail trail configured",
                evidence="IsMultiRegionTrail is False for all trails",
                cwe="CWE-778",
            ))

        return findings

    # ── RDS ──────────────────────────────────────────────────────────────

    def _check_rds(self) -> list[Finding]:
        findings: list[Finding] = []

        for region in self.regions:
            try:
                rds = self._session.client("rds", region_name=region)
                instances = rds.describe_db_instances()["DBInstances"]
            except Exception as e:
                logger.debug("RDS check failed in %s: %s", region, e)
                continue

            for db in instances:
                db_id = db["DBInstanceIdentifier"]
                arn = db.get("DBInstanceArn", f"arn:aws:rds:{region}::db/{db_id}")

                # Publicly accessible
                if db.get("PubliclyAccessible", False):
                    findings.append(self._finding(
                        title="RDS Instance Publicly Accessible",
                        severity=Severity.CRITICAL,
                        resource=arn,
                        description=f"RDS instance {db_id} in {region} is publicly accessible",
                        evidence=f"PubliclyAccessible=True on {db_id}",
                        cwe="CWE-284",
                    ))

                # No encryption
                if not db.get("StorageEncrypted", False):
                    findings.append(self._finding(
                        title="RDS Instance Not Encrypted",
                        severity=Severity.HIGH,
                        resource=arn,
                        description=f"RDS instance {db_id} in {region} does not have storage encryption enabled",
                        evidence=f"StorageEncrypted=False on {db_id}",
                        cwe="CWE-311",
                    ))

                # No backups
                if db.get("BackupRetentionPeriod", 0) == 0:
                    findings.append(self._finding(
                        title="RDS Instance Without Automated Backups",
                        severity=Severity.HIGH,
                        resource=arn,
                        description=f"RDS instance {db_id} in {region} has automated backups disabled",
                        evidence=f"BackupRetentionPeriod=0 on {db_id}",
                        cwe="CWE-778",
                    ))
        return findings
