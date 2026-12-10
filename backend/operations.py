import logging
import os
import smtplib
import sqlite3
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

logger = logging.getLogger("permitflow.operations")


def send_email(recipient: str, subject: str, body: str) -> None:
    host = os.getenv("PERMITFLOW_SMTP_HOST", "").strip()
    sender = os.getenv("PERMITFLOW_FROM_EMAIL", "").strip()
    username = os.getenv("PERMITFLOW_SMTP_USERNAME", "").strip()
    password = os.getenv("PERMITFLOW_SMTP_PASSWORD", "")
    if not host or not sender:
        logger.warning("Email not sent: configure PERMITFLOW_SMTP_HOST and PERMITFLOW_FROM_EMAIL")
        return
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = sender, recipient, subject
    message.set_content(body)
    port = int(os.getenv("PERMITFLOW_SMTP_PORT", "587"))
    use_tls = os.getenv("PERMITFLOW_SMTP_STARTTLS", "true").lower() == "true"
    try:
        with smtplib.SMTP(host, port, timeout=20) as smtp:
            if use_tls:
                smtp.starttls()
            if username:
                smtp.login(username, password)
            smtp.send_message(message)
    except Exception:
        logger.exception("Email delivery failed for recipient %s", recipient)


def create_database_backup(db_path: Path) -> Path:
    backup_dir = Path(os.getenv("PERMITFLOW_BACKUP_DIR", str(db_path.parent / "backups")))
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_path = backup_dir / f"permitflow-{stamp}.sqlite3"
    with sqlite3.connect(db_path) as source, sqlite3.connect(backup_path) as target:
        source.backup(target)
    retention_days = int(os.getenv("PERMITFLOW_BACKUP_RETENTION_DAYS", "14"))
    cutoff = datetime.now(timezone.utc).timestamp() - retention_days * 86400
    for old_backup in backup_dir.glob("permitflow-*.sqlite3"):
        if old_backup != backup_path and old_backup.stat().st_mtime < cutoff:
            old_backup.unlink(missing_ok=True)
    bucket = os.getenv("PERMITFLOW_BACKUP_S3_BUCKET", "").strip()
    if bucket:
        import boto3
        client_options = {}
        endpoint = os.getenv("PERMITFLOW_BACKUP_S3_ENDPOINT", "").strip()
        region = os.getenv("PERMITFLOW_BACKUP_S3_REGION", "").strip()
        if endpoint:
            client_options["endpoint_url"] = endpoint
        if region:
            client_options["region_name"] = region
        client = boto3.client("s3", **client_options)
        prefix = os.getenv("PERMITFLOW_BACKUP_S3_PREFIX", "permitflow").strip("/")
        key = f"{prefix}/{backup_path.name}" if prefix else backup_path.name
        client.upload_file(str(backup_path), bucket, key, ExtraArgs={"ServerSideEncryption": "AES256"})
        logger.info("Uploaded database backup to s3://%s/%s", bucket, key)
        remote_days = int(os.getenv("PERMITFLOW_BACKUP_S3_RETENTION_DAYS", "30"))
        remote_cutoff = datetime.now(timezone.utc).timestamp() - remote_days * 86400
        prefix_arg = f"{prefix}/" if prefix else ""
        for page in client.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix_arg):
            stale = [{"Key": item["Key"]} for item in page.get("Contents", []) if item["LastModified"].timestamp() < remote_cutoff]
            if stale:
                client.delete_objects(Bucket=bucket, Delete={"Objects": stale})
    else:
        logger.warning("Database backup is local only; configure an S3-compatible bucket for off-site copies")
    return backup_path
