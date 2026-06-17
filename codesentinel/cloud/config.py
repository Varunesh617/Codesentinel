from __future__ import annotations

from pydantic import BaseModel


class CloudConfig(BaseModel):
    providers: list[str] = []
    aws_regions: list[str] = []
    aws_checks: list[str] = ["s3", "iam", "ec2", "cloudtrail", "rds"]
    do_checks: list[str] = ["droplet", "kubernetes", "firewall", "loadbalancer", "vpc", "cdn"]
