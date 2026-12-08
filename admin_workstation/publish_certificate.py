"""
The publishing step can run on the Windows admin workstation 
after the offline root CA has issued the renewed intermediate 
certificate and you have transferred its file there. 
This script validates that it is a CA certificate, converts 
it from PEM to DER, and uploads it to S3.
"""

import argparse
import subprocess
import sys
from pathlib import Path

import boto3

REGION = "us-east-2"
BUCKET = "crl-bucket-pki-lab"
OBJECT_KEY = "ca-certificates/intermediateCA4.cer"


def openssl_output(*args: str) -> str:
    result = subprocess.run(
        ["openssl", *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def publish_certificate(pem_path: Path) -> str:
    if not pem_path.is_file():
        raise FileNotFoundError(f"Certificate file not found: {pem_path}")

    # Readable summary for the operator, and checks that this is a CA cert.
    print(openssl_output("x509", "-in", str(pem_path), "-noout",
                         "-subject", "-issuer", "-serial", "-dates"))

    constraints = openssl_output(
        "x509", "-in", str(pem_path), "-noout", "-ext", "basicConstraints"
    )
    key_usage = openssl_output(
        "x509", "-in", str(pem_path), "-noout", "-ext", "keyUsage"
    )

    if "CA:TRUE" not in constraints:
        raise ValueError("Certificate does not have CA:TRUE.")
    if "Certificate Sign" not in key_usage:
        raise ValueError("Certificate does not have the keyCertSign usage.")

    # AIA CA Issuers locations commonly serve the certificate in DER form.
    der_bytes = subprocess.run(
        ["openssl", "x509", "-in", str(pem_path), "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout

    if not der_bytes:
        raise ValueError("OpenSSL produced an empty DER certificate.")

    # Uses the AWS credentials available to boto3 on this workstation.
    s3 = boto3.client("s3", region_name=REGION)
    s3.put_object(
        Bucket=BUCKET,
        Key=OBJECT_KEY,
        Body=der_bytes,
        ContentType="application/pkix-cert",
        CacheControl="max-age=300",
    )

    return f"https://{BUCKET}.s3.{REGION}.amazonaws.com/{OBJECT_KEY}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Validate and publish an intermediate CA certificate to S3."
    )
    parser.add_argument("certificate", type=Path, help="PEM certificate file")
    args = parser.parse_args()

    try:
        url = publish_certificate(args.certificate)
        print(f"Published certificate URL: {url}")
    except Exception as exc:
        print(f"Publication failed: {exc}", file=sys.stderr)
        sys.exit(1)

'''
python -m pip install boto3
python publish_ca_certificate.py renewed/intermediateCA4-renewed.crt
'''