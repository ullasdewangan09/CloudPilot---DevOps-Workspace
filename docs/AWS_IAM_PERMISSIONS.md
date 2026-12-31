# CloudPilot AWS IAM Read-Only Role Permissions Guide

CloudPilot connects to customer AWS accounts using cross-account AWS STS `AssumeRole` with an `ExternalId` and `sts:GetCallerIdentity` verification. All operations are strictly read-only—CloudPilot never mutates AWS resources or reads object/database data.

## 1. Core Required Minimum Permissions (Active Discovery & Posture Rules)

Attach the following minimum read-only IAM policy to the customer cross-account IAM role:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudPilotReadOnlyDiscoveryAndPosture",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "ec2:DescribeInstances",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeRouteTables",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeSecurityGroups",
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetBucketTagging",
        "rds:DescribeDBInstances"
      ],
      "Resource": "*"
    }
  ]
}
```

### Permission Justification (Least Privilege)
- `sts:GetCallerIdentity`: Validates the assumed AWS account ID matches the registered account.
- `ec2:DescribeInstances`: Discovers EC2 metadata (`State`, `PublicIpAddress`, `VpcId`, `SubnetId`, `SecurityGroups`, tags). Used by `CMP-001`, `CMP-002`, `CMP-003`.
- `ec2:DescribeVpcs`, `ec2:DescribeSubnets`, `ec2:DescribeRouteTables`, `ec2:DescribeInternetGateways`: Discovers VPC topology and `IsDefault` flags. Used by `CFG-001` and relationship graph construction.
- `ec2:DescribeSecurityGroups`: Discovers normalized `IpPermissions` ingress rules. Used by `NET-001`..`NET-005`, `DB-003`, `CMP-001`.
- `s3:ListAllMyBuckets`, `s3:GetBucketLocation`: Enumerates bucket names and canonical AWS regions without reading any objects.
- `s3:GetEncryptionConfiguration`: Verifies server-side encryption status (`STR-001`). Missing permission safely records `insufficient_data` instead of a false unencrypted finding.
- `s3:GetBucketVersioning`: Verifies bucket versioning posture (`STR-002`). Missing permission safely records `insufficient_data`.
- `s3:GetBucketTagging`: Optional bucket tag enrichment; degrades gracefully if absent.
- `rds:DescribeDBInstances`: Discovers RDS metadata (`PubliclyAccessible`, `StorageEncrypted`, `BackupRetentionPeriod`, `AutoMinorVersionUpgrade`, `VpcSecurityGroups`). Used by `DB-001`..`DB-005`. No passwords or database contents are accessed.

---

## 2. Optional Future Read-Only Permissions (Conditional Security Rules)

The following rules are **registered in CloudPilot as `conditional_on_metadata`** and currently report as `unsupported_checks` unless their corresponding metadata is collected. CloudPilot has **not** silently added these calls to `S3Discovery`:

- `s3:GetBucketPublicAccessBlock` (`STR-003`): Required only if future S3 discovery is extended to retrieve Block Public Access settings (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`).
- `s3:GetBucketPolicyStatus` (`STR-004`): Required only if future S3 discovery is extended to inspect `PolicyStatus.IsPublic`.
- **EC2 IMDSv2 (`CMP-004`)**: Uses `MetadataOptions.HttpTokens` already returned by `ec2:DescribeInstances` (requires zero new IAM permissions once normalized in `ResourceNormalizer.normalize_ec2_instance`).

---

## 3. Cloud Cost Intelligence & FinOps Permissions (Phase 3C.4)

To enable historical AWS Cost Explorer billing ingestion without deploying S3 CUR buckets or Athena pipelines, grant the following single least-privilege read action on the target account (or AWS Organizations management/delegated payer account where applicable):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudPilotFinOpsCostExplorerReadOnly",
      "Effect": "Allow",
      "Action": [
        "ce:GetCostAndUsage"
      ],
      "Resource": "*"
    }
  ]
}
```

- `ce:GetCostAndUsage`: Queries daily and monthly unblended/amortized spending grouped by `SERVICE` and `REGION` from the global `us-east-1` Cost Explorer endpoint. CloudPilot never modifies AWS Budgets or mutates billing/compute resources, and only requests Cost Explorer data when a workspace Owner/Admin triggers `POST /api/v1/cloud/accounts/{account_id}/costs/sync`.
