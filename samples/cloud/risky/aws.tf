# Panda Test AWS - RISKY example. Made up for testing Falcon Scan; every value is fake.
# It shows the CIS AWS Foundations recommendations a Terraform file can reveal.
resource "aws_iam_account_password_policy" "panda_test" {
  minimum_password_length   = 8
  password_reuse_prevention = 3
}

resource "aws_iam_access_key" "panda_test_deployer" {
  user = "panda-test-deployer"
}

resource "aws_iam_policy" "panda_test_admin" {
  name   = "panda-test-admin"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}

resource "aws_s3_bucket" "panda_test_reports" {
  bucket = "panda-test-reports"
}

resource "aws_s3_bucket_public_access_block" "panda_test_reports" {
  bucket              = aws_s3_bucket.panda_test_reports.id
  block_public_acls   = false
  block_public_policy = false
}

resource "aws_db_instance" "panda_test_db" {
  identifier                 = "panda-test-db"
  storage_encrypted          = false
  publicly_accessible        = true
  auto_minor_version_upgrade = false
  deletion_protection        = false
  backup_retention_period    = 0
  skip_final_snapshot        = true
}

resource "aws_cloudtrail" "panda_test" {
  name           = "panda-test-trail"
  s3_bucket_name = aws_s3_bucket.panda_test_reports.id
}

resource "aws_kms_key" "panda_test" {
  description = "panda test key"
}

resource "aws_vpc" "panda_test" {
  cidr_block = "10.20.0.0/16"
}

resource "aws_security_group_rule" "panda_test_ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = "sg-panda-test"
}

resource "aws_instance" "panda_test_web" {
  ami           = "ami-00000000000000000"
  instance_type = "t3.micro"
}
