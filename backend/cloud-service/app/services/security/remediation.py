"""
CloudPilot — Non-Destructive Security Remediation Guidance Engine (Phase 3C.3).

Produces structured, advisory-only remediation recommendations explaining:
1. What configuration issue was detected
2. Why it matters (security implication)
3. Specific corrective steps without mutating or executing AWS commands
"""

from typing import Dict


class SecurityRecommendationEngine:
    """Provides deterministic, non-destructive advisory remediation guidance."""

    _STATIC_GUIDANCE: Dict[str, str] = {
        "NET-001": (
            "Issue: Security group permits unrestricted all-traffic ingress (0.0.0.0/0 or ::/0 across all protocols/ports). "
            "Implication: Exposes every listening service on attached workloads to unsolicited internet traffic. "
            "Action: Remove the all-traffic rule and define explicit least-privilege rules specifying exact source CIDRs "
            "or security group references and required application ports only."
        ),
        "NET-002": (
            "Issue: Sensitive administrative or database port is exposed to unrestricted public CIDR ranges. "
            "Implication: Increases brute-force, credential stuffing, and protocol exploitation exposure. "
            "Action: Restrict ingress CIDRs to trusted corporate/VPN IP ranges or replace direct exposure with "
            "AWS Systems Manager Session Manager / private bastion connectivity."
        ),
        "NET-003": (
            "Issue: Security group allows public ingress across a broad port span (>=100 ports). "
            "Implication: Broad port openings expand attack surface beyond intended application listeners. "
            "Action: Narrow port ranges strictly to the specific ports required by the workload and scope source CIDRs."
        ),
        "NET-004": (
            "Issue: Security group permits public internet ingress on web or custom application ports. "
            "Implication: Direct instance/resource listeners accept internet traffic; unauthenticated or non-TLS endpoints may be exposed. "
            "Action: Verify public ingress is intentional; prefer placing workloads behind an ALB/CloudFront with TLS termination "
            "and restricting target security groups to the load balancer security group."
        ),
        "NET-005": (
            "Issue: Security group metadata lacks normalized ingress rule details for automated inspection. "
            "Implication: Rule-level exposure cannot be verified until metadata is refreshed. "
            "Action: Trigger a full or VPC discovery synchronization in CloudPilot to capture complete IpPermissions metadata."
        ),
        "STR-001": (
            "Issue: S3 bucket does not have server-side default encryption configured. "
            "Implication: Objects uploaded without explicit encryption headers may be stored unencrypted at rest. "
            "Action: Enable S3 default bucket encryption (SSE-S3 AES256 or SSE-KMS with customer-managed KMS key) "
            "in the S3 bucket Properties -> Default encryption configuration."
        ),
        "STR-001-DATA": (
            "Issue: CloudPilot could not verify S3 bucket encryption configuration due to AccessDenied or missing metadata. "
            "Implication: Bucket encryption posture is currently unknown (neither confirmed encrypted nor unencrypted). "
            "Action: Ensure the CloudPilot IAM read-only role includes 's3:GetEncryptionConfiguration' and re-run S3 synchronization."
        ),
        "STR-002": (
            "Issue: S3 bucket versioning is disabled or suspended. "
            "Implication: Accidental overwrites, deletions, or ransomware encryption cannot be recovered via prior object versions. "
            "Action: Enable S3 Bucket Versioning and pair with lifecycle expiration rules for noncurrent versions."
        ),
        "STR-002-DATA": (
            "Issue: CloudPilot could not verify S3 bucket versioning due to AccessDenied or missing metadata. "
            "Implication: Object version recovery posture cannot be confirmed. "
            "Action: Grant 's3:GetBucketVersioning' on the CloudPilot IAM read-only role and re-run S3 synchronization."
        ),
        "STR-003": (
            "Issue: S3 Bucket Public Access Block settings are partially or fully disabled. "
            "Implication: Public ACLs or bucket policies could expose stored objects to unauthorized internet access. "
            "Action: Enable all four S3 Block Public Access flags (BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets)."
        ),
        "STR-004": (
            "Issue: S3 bucket policy status indicates public accessibility (IsPublic=true). "
            "Implication: Unauthenticated or broad AWS principals may access bucket contents depending on policy statements. "
            "Action: Audit and tighten the S3 bucket policy principals/conditions to restrict access strictly to intended IAM roles or VPC endpoints."
        ),
        "DB-001": (
            "Issue: RDS DB instance has PubliclyAccessible enabled. "
            "Implication: The database endpoint resolves to a public IP address outside the VPC, increasing internet reachability exposure. "
            "Action: Modify the RDS instance to disable PubliclyAccessible, place it in private subnets, and connect via private VPC routing or VPN/bastion."
        ),
        "DB-002": (
            "Issue: RDS DB instance storage encryption at rest is disabled. "
            "Implication: Database data files, automated backups, and snapshots are stored unencrypted at rest. "
            "Action: Create an encrypted snapshot copy using AWS KMS and restore into a newly encrypted RDS instance, then decommission the unencrypted instance."
        ),
        "DB-003": (
            "Issue: RDS DB instance is associated with a security group permitting unrestricted public ingress (0.0.0.0/0 or ::/0). "
            "Implication: Any internet host can attempt TCP handshakes against the database endpoint if network routing permits. "
            "Action: Update the attached VPC security group so ingress is restricted solely to specific application security groups or private CIDR blocks."
        ),
        "DB-004": (
            "Issue: RDS automated backup retention period is set to 0 days (disabled). "
            "Implication: Automated point-in-time recovery (PITR) is unavailable in the event of accidental data corruption or deletion. "
            "Action: Configure backup_retention_period to at least 7 days (or per organization RPO policy)."
        ),
        "DB-005": (
            "Issue: RDS Auto Minor Version Upgrade is disabled. "
            "Implication: Security patches and engine bug fixes included in minor RDS releases are not applied automatically during maintenance windows. "
            "Action: Enable AutoMinorVersionUpgrade and verify a low-impact preferred maintenance window."
        ),
        "CMP-001": (
            "Issue: Active EC2 instance carries a direct public IP address while attached to an unrestricted public security group rule. "
            "Implication: Combines direct internet IP reachability with permissive ingress rules on sensitive ports or broad ranges. "
            "Action: Remove public ingress rules or move the instance behind a load balancer / private subnet without a direct public IP."
        ),
        "CMP-002": (
            "Issue: Non-terminated EC2 instance is assigned a direct public IPv4 address. "
            "Implication: Increases external exposure footprint compared to private-subnet compute behind load balancers or NAT gateways. "
            "Action: Evaluate whether direct public IP assignment is required; prefer private subnets with ALB ingress or Session Manager access."
        ),
        "CMP-003": (
            "Issue: Active EC2 instance has no recorded Security Group relationship in CloudPilot after VPC discovery. "
            "Implication: Network security enforcement for this compute instance cannot be evaluated accurately. "
            "Action: Run a full synchronization so EC2 instance network interfaces and security groups are reconciled."
        ),
        "CMP-004": (
            "Issue: EC2 instance metadata service does not enforce IMDSv2 (HttpTokens != 'required'). "
            "Implication: Instance identity/role credentials retrieved via IMDSv1 are more susceptible to SSRF-based credential exfiltration. "
            "Action: Enforce IMDSv2 by setting HttpTokens='required' via modify-instance-metadata-options."
        ),
        "CFG-001": (
            "Issue: Active workloads are deployed inside an AWS Default VPC. "
            "Implication: Default VPCs auto-assign public IPs across default subnets and share permissive default network layouts across teams. "
            "Action: Provision dedicated custom VPCs with isolated public/private subnets, explicit routing, and environment segmentation."
        ),
        "INSUFFICIENT-DATA": (
            "Issue: Required configuration metadata is missing or inaccessible for this control. "
            "Implication: Security posture cannot be verified from current discovery data; absence of a failure is not proof of security. "
            "Action: Verify CloudPilot IAM read-only permissions and re-run resource discovery synchronization."
        ),
    }

    @staticmethod
    def for_rule(code: str) -> str:
        return SecurityRecommendationEngine._STATIC_GUIDANCE.get(
            code,
            SecurityRecommendationEngine._STATIC_GUIDANCE["INSUFFICIENT-DATA"],
        )
