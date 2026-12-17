# Panda Test AWS - FIXED example. Made up for testing Falcon Scan; every value is fake.
resource "aws_iam_account_password_policy" "panda_test" {
  minimum_password_length   = 14
  password_reuse_prevention = 24
}

resource "aws_s3_bucket" "panda_test_reports" {
  bucket = "panda-test-reports"
}

resource "aws_s3_bucket_versioning" "panda_test_reports" {
  bucket = aws_s3_bucket.panda_test_reports.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_policy" "panda_test_https_only" {
  bucket = aws_s3_bucket.panda_test_reports.id
  policy = jsonencode({ Statement = [{ Effect = "Deny", Principal = { AWS = "arn:aws:iam::000000000000:root" }, Action = "s3:GetObject",
    Resource = "arn:aws:s3:::panda-test-reports/*", Condition = { Bool = { "aws:SecureTransport" = "false" } } }] })
}

resource "aws_db_instance" "panda_test_db" {
  identifier                 = "panda-test-db"
  storage_encrypted          = true
  publicly_accessible        = false
  auto_minor_version_upgrade = true
  deletion_protection        = true
  backup_retention_period    = 14
}

resource "aws_cloudtrail" "panda_test" {
  name                       = "panda-test-trail"
  s3_bucket_name             = aws_s3_bucket.panda_test_reports.id
  is_multi_region_trail      = true
  enable_log_file_validation = true
  kms_key_id                 = aws_kms_key.panda_test.arn
}

resource "aws_kms_key" "panda_test" {
  description         = "panda test key"
  enable_key_rotation = true
}

resource "aws_vpc" "panda_test" {
  cidr_block = "10.20.0.0/16"
}

resource "aws_flow_log" "panda_test" {
  vpc_id       = aws_vpc.panda_test.id
  traffic_type = "ALL"
}

resource "aws_security_group_rule" "panda_test_ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["10.20.0.0/16"]
  security_group_id = "sg-panda-test"
}

resource "aws_instance" "panda_test_web" {
  ami           = "ami-00000000000000000"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "required"
  }
}
