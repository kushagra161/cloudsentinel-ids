"""End-to-end test of the Lambda handlers against mocked AWS (moto) — no AWS account needed."""
import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "model" / "artifacts" / "ids_model.joblib"
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "model"))


@pytest.fixture(scope="session", autouse=True)
def trained_model():
    if not MODEL.exists():
        subprocess.run([sys.executable, str(ROOT / "model" / "train.py"), "--synthetic"], check=True)
    os.environ.update(MODEL_PATH=str(MODEL), AWS_REGION="ap-south-1", AWS_DEFAULT_REGION="ap-south-1",
                      AWS_ACCESS_KEY_ID="test", AWS_SECRET_ACCESS_KEY="test")


@pytest.fixture
def aws():
    with mock_aws():
        ddb = boto3.client("dynamodb")
        ddb.create_table(
            TableName="cloudsentinel-detections", BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "device_id", "KeyType": "HASH"},
                       {"AttributeName": "ts_seq", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": "device_id", "AttributeType": "S"},
                                  {"AttributeName": "ts_seq", "AttributeType": "S"}],
        )
        sns = boto3.client("sns")
        topic = sns.create_topic(Name="alerts")["TopicArn"]
        sqs = boto3.client("sqs")
        q = sqs.create_queue(QueueName="alert-inbox")["QueueUrl"]
        q_arn = sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=q_arn)
        os.environ["ALERT_TOPIC_ARN"] = topic
        yield {"sqs": sqs, "queue": q}


def kinesis_event(flows):
    recs = []
    for i, f in enumerate(flows):
        data = f if isinstance(f, bytes) else json.dumps(f, default=float).encode()
        recs.append({"kinesis": {"sequenceNumber": str(1000 + i), "data": base64.b64encode(data).decode()}})
    return {"Records": recs}


def flows_of(label, n, device="iot-001"):
    from train import synthetic
    df = synthetic(n=3000, seed=1)
    rows = df[df.label == label].head(n)
    return [{"device_id": device, "src_ip": "10.0.0.5", "features": r.drop("label").to_dict()}
            for _, r in rows.iterrows()]


def test_attacks_are_stored_and_alerted(aws):
    import importlib

    import detector
    importlib.reload(detector)
    event = kinesis_event(flows_of("DDoS", 20) + flows_of("Benign", 20))
    out = detector.handler(event)
    assert out["processed"] == 40 and out["batchItemFailures"] == []
    assert out["alerts"] >= 15  # most DDoS flows confidently detected

    items = boto3.resource("dynamodb").Table("cloudsentinel-detections").scan()["Items"]
    assert len(items) >= 15 and all(i["attack"] != "Benign" for i in items)
    msgs = aws["sqs"].receive_message(QueueUrl=aws["queue"]).get("Messages", [])
    assert msgs and "high-severity" in json.loads(msgs[0]["Body"])["Subject"]


def test_poison_records_reported_as_partial_failures(aws):
    import detector
    event = kinesis_event([b"not-json"] + flows_of("Benign", 3))
    out = detector.handler(event)
    assert out["batchItemFailures"] == [{"itemIdentifier": "1000"}]
    assert out["processed"] == 3 and out["alerts"] == 0


def test_api_returns_device_detections(aws):
    import api
    import detector
    detector.handler(kinesis_event(flows_of("Mirai", 5, device="cam-7")))
    res = api.handler({"pathParameters": {"device_id": "cam-7"}, "queryStringParameters": {"since": "0"}})
    body = json.loads(res["body"])
    assert res["statusCode"] == 200 and body["count"] >= 4
    assert api.handler({"pathParameters": {}})["statusCode"] == 400
