# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
resource "aws_s3_bucket" "invoices" {
  bucket = "shop-customer-invoices"
}

resource "aws_s3_bucket_acl" "invoices" {
  bucket = aws_s3_bucket.invoices.id
  acl    = "public-read"
}
