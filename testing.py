import os
import boto3
from botocore.config import Config

s3 = boto3.client(
    "s3",
    endpoint_url="https://s3.tarcin.in",
    region_name="garage",
    aws_access_key_id=os.environ["AWS_ACCESS_KEY_ID"],
    aws_secret_access_key=os.environ["AWS_SECRET_ACCESS_KEY"],
    config=Config(s3={"addressing_style": "path"}, signature_version="s3v4"),
)

BUCKET = os.environ.get("S3_BUCKET", "public-assets")
KEY = "test-gitignore.txt"

# Upload with text/plain Content-Type so browsers render it inline
s3.upload_file(
    ".gitignore",
    BUCKET,
    KEY,
    ExtraArgs={"ContentType": "text/plain; charset=utf-8"},
)

# 1. Permanent public CDN URL (works for website-enabled buckets like `public-assets`)
cdn_url = f"https://s3.tarcin.in/cdn/{BUCKET}/{KEY}"
print("Public CDN URL:", cdn_url)

# 2. Private presigned GET URL (expires in 1 hour; use for private buckets)
presigned_url = s3.generate_presigned_url(
    "get_object",
    Params={"Bucket": BUCKET, "Key": KEY},
    ExpiresIn=3600,
)
print("Presigned URL:", presigned_url)