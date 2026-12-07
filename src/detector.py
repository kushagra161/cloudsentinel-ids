"""Lambda: consumes IoT flow records from Kinesis, classifies them, stores + alerts on attacks.

Trigger: Kinesis event source mapping (batch up to 500, ReportBatchItemFailures enabled)
Writes:  DynamoDB table (detections), SNS topic (high-severity alerts), CloudWatch metrics
"""
import base64
import json
import os
import time
from collections import Counter
from decimal import Decimal

import boto3
import joblib
import pandas as pd

MODEL_PATH = os.getenv("MODEL_PATH", "/opt/model/ids_model.joblib")
TABLE = os.getenv("DETECTIONS_TABLE", "cloudsentinel-detections")
TOPIC_ARN = os.getenv("ALERT_TOPIC_ARN", "")
ALERT_THRESHOLD = float(os.getenv("ALERT_CONFIDENCE", "0.80"))
TTL_DAYS = int(os.getenv("TTL_DAYS", "30"))
SEVERITY = {"DDoS": "CRITICAL", "Mirai": "CRITICAL", "DoS": "HIGH", "Web": "HIGH",
            "Spoofing": "MEDIUM", "Recon": "LOW", "Benign": "NONE"}

_model = None  # cached across warm invocations


def get_model():
    global _model
    if _model is None:
        _model = joblib.load(MODEL_PATH)
    return _model


def _aws(service):
    return boto3.client(service, region_name=os.getenv("AWS_REGION", "ap-south-1"))


def decode(record):
    return json.loads(base64.b64decode(record["kinesis"]["data"]))


def handler(event, _context=None):
    model = get_model()
    features = list(model.feature_names_in_)
    records, failures = [], []
    for r in event.get("Records", []):
        try:
            flow = decode(r)
            records.append((r["kinesis"]["sequenceNumber"], flow))
        except (ValueError, KeyError):
            # Poison message: report it so Lambda retries/bisects and finally sends to the DLQ
            failures.append({"itemIdentifier": r["kinesis"]["sequenceNumber"]})

    if not records:
        return {"batchItemFailures": failures}

    X = pd.DataFrame([f["features"] for _, f in records])[features]
    labels = model.predict(X)
    confidence = model.predict_proba(X).max(axis=1)

    ddb = boto3.resource("dynamodb", region_name=os.getenv("AWS_REGION", "ap-south-1")).Table(TABLE)
    sns = _aws("sns") if TOPIC_ARN else None
    now = int(time.time())
    counts = Counter()
    alerts = []
    with ddb.batch_writer() as batch:
        for (seq, flow), label, conf in zip(records, labels, confidence, strict=True):
            counts[label] += 1
            if label == "Benign":
                continue
            item = {
                "device_id": flow.get("device_id", "unknown"), "ts_seq": f"{now}#{seq}",
                "attack": label, "severity": SEVERITY[label],
                "confidence": Decimal(str(round(float(conf), 4))),
                "src_ip": flow.get("src_ip", "-"), "expires_at": now + TTL_DAYS * 86400,
            }
            batch.put_item(Item=item)
            if conf >= ALERT_THRESHOLD and SEVERITY[label] in ("CRITICAL", "HIGH"):
                alerts.append(item)

    if sns and alerts:
        by_device = Counter(a["device_id"] for a in alerts)
        sns.publish(
            TopicArn=TOPIC_ARN,
            Subject=f"[CloudSentinel] {len(alerts)} high-severity IoT attacks detected",
            Message=json.dumps({"top_devices": by_device.most_common(5),
                                "attack_types": Counter(a["attack"] for a in alerts)}, default=str),
        )

    _aws("cloudwatch").put_metric_data(
        Namespace="CloudSentinel",
        MetricData=[{"MetricName": "Detections", "Dimensions": [{"Name": "Attack", "Value": k}],
                     "Value": v, "Unit": "Count"} for k, v in counts.items()],
    )
    return {"batchItemFailures": failures, "processed": len(records), "alerts": len(alerts)}
