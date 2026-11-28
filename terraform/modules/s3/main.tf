# terraform/modules/s3/main.tf
#
# SECURITY DECISION SUMMARY: this bucket stores application logs/
# artifacts (not Terraform state - that has its own bucket, see
# terraform/bootstrap). Every control below is required, not optional,
# reflecting how a federally regulated financial institution would
# expect any data-at-rest bucket to be configured by default.

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id

  # The AWS default key policy, written out: the account administers the
  # key and IAM policies decide who may use it. Keeping the account root as
  # administrator is what stops a key policy mistake from locking everyone
  # out of the key.
  kms_admin_statement = {
    Sid       = "EnableAccountAdministration"
    Effect    = "Allow"
    Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
    Action    = "kms:*"
    Resource  = "*"
  }

  # SECURITY DECISION: for the CloudTrail bucket's key, CloudTrail may
  # generate data keys only on behalf of THIS trail (aws:SourceArn) and only
  # with CloudTrail's encryption context for this account, which stops the
  # service from being used as a confused deputy for another trail.
  kms_policy = var.cloudtrail_trail_arn == null ? jsonencode({
    Version   = "2012-10-17"
    Statement = [local.kms_admin_statement]
    }) : jsonencode({
    Version = "2012-10-17"
    Statement = [
      local.kms_admin_statement,
      {
        Sid       = "AllowCloudTrailToEncryptLogs"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:GenerateDataKey*"
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceArn" = var.cloudtrail_trail_arn }
          StringLike   = { "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:aws:cloudtrail:*:${local.account_id}:trail/*" }
        }
      },
      {
        Sid       = "AllowCloudTrailToDescribeKey"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:DescribeKey"
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceArn" = var.cloudtrail_trail_arn }
        }
      },
    ]
  })
}

resource "aws_kms_key" "s3" {
  description             = "KMS key for ${var.bucket_name} server-side encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true # SECURITY DECISION: automatic yearly key rotation without re-encrypting existing data
  policy                  = local.kms_policy

  tags = {
    Name = "${var.bucket_name}-kms-key"
  }
}

resource "aws_kms_alias" "s3" {
  name          = "alias/${var.bucket_name}"
  target_key_id = aws_kms_key.s3.key_id
}

resource "aws_s3_bucket" "this" {
  #checkov:skip=CKV_AWS_144:Single region by design (ca-central-1 data residency). Versioning plus KMS already cover accidental deletion. Replication would double storage cost at portfolio scale.
  #checkov:skip=CKV2_AWS_62:No downstream consumer for S3 event notifications in this project. Access is audited through CloudTrail and server access logs instead.
  bucket = var.bucket_name

  tags = {
    Name = var.bucket_name
  }
}

resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id
  versioning_configuration {
    status = "Enabled"
    # SECURITY DECISION: versioning protects against accidental deletion
    # or overwrite of log/artifact data, and is a prerequisite for
    # object-lock style retention if that's added later.
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.s3.arn
    }
    bucket_key_enabled = true # SECURITY DECISION: reduces KMS request cost/throttling without weakening encryption
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket = aws_s3_bucket.this.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
  # SECURITY DECISION: all four public access block settings enabled -
  # this bucket can never be made public even by a future bucket policy
  # or ACL misconfiguration, short of deliberately removing this resource.
}

resource "aws_s3_bucket_policy" "enforce_tls" {
  count  = var.manage_bucket_policy ? 1 : 0
  bucket = aws_s3_bucket.this.id

  # SECURITY DECISION: explicit deny on any request made without TLS,
  # so data can never be read or written to this bucket in plaintext
  # over the network, regardless of which client or role is used.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource = [
        aws_s3_bucket.this.arn,
        "${aws_s3_bucket.this.arn}/*",
      ]
      Condition = {
        Bool = { "aws:SecureTransport" = "false" }
      }
    }]
  })
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    id     = "expire-old-log-versions"
    status = "Enabled"

    # SECURITY DECISION: noncurrent (superseded) versions are retained
    # for 90 days - long enough for an incident investigation to recover
    # an overwritten/deleted object - then expired, rather than
    # accumulating indefinitely and becoming both a cost and a data-
    # minimization concern.
    noncurrent_version_expiration {
      noncurrent_days = 90
    }

    filter {
      prefix = "app-logs/"
    }
  }

  # SECURITY DECISION: parts of a multipart upload that never completes are
  # invisible in normal listings but still stored and billed. Clean them
  # up after 7 days, bucket-wide (checkov CKV_AWS_300).
  rule {
    id     = "abort-incomplete-multipart-uploads"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_logging" "this" {
  count  = var.enable_access_logging ? 1 : 0
  bucket = aws_s3_bucket.this.id

  target_bucket = var.access_log_bucket_id
  target_prefix = "s3-access-logs/${var.bucket_name}/"
  # SECURITY DECISION: server access logging is opt-in via variable so
  # this module can also be used to create the access-log bucket itself
  # (which cannot log to itself). See README > Terraform Infrastructure.
}
