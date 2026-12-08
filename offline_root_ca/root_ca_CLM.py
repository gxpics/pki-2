import boto3
from pathlib import Path

S3_BUCKET = "crl-bucket-pki-lab"
S3_KEY = "root-ca.crl"  # Use the exact key your CRL URL expects.


def upload_crl_to_s3(crl_path: Path) -> None:
    if not crl_path.is_file():
        raise FileNotFoundError(f"CRL not found: {crl_path}")

    s3 = boto3.client("s3")
    s3.upload_file(str(crl_path), S3_BUCKET, S3_KEY)
    print(f"Uploaded {crl_path} to s3://{S3_BUCKET}/{S3_KEY}")