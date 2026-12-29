resource "aws_db_instance" "main" {
  identifier          = "shop-db"
  engine              = "postgres"
  instance_class      = "db.t4g.medium"
  username            = "shop"
  password            = var.db_password
  publicly_accessible = true
}

resource "aws_elasticache_cluster" "sessions" {
  engine          = "redis"
  num_cache_nodes = 1
}

resource "aws_s3_bucket" "invoices" {
  bucket = "shop-invoices"
}

resource "aws_s3_bucket_acl" "invoices" {
  bucket = aws_s3_bucket.invoices.id
  acl    = "public-read"
}

variable "db_password" {
  type      = string
  sensitive = true
}
