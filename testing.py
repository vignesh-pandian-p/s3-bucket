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

s3.upload_file(".gitignore", "sample", ".gitignore")
url = s3.generate_presigned_url(
    "get_object",
    Params={"Bucket": "sample", "Key": ".gitignore"},
    ExpiresIn=3600,
)
print(url)