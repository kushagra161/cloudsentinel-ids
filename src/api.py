"""Lambda behind API Gateway (HTTP API): query detections for a device.

GET /devices/{device_id}/detections?since=<epoch>&limit=50
"""
import json
import os
import time

import boto3
from boto3.dynamodb.conditions import Key

TABLE = os.getenv("DETECTIONS_TABLE", "cloudsentinel-detections")


def _resp(code, body):
    return {"statusCode": code, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(body, default=str)}


def handler(event, _context=None):
    device = (event.get("pathParameters") or {}).get("device_id")
    if not device:
        return _resp(400, {"error": "device_id required"})
    qs = event.get("queryStringParameters") or {}
    try:
        since = int(qs.get("since", int(time.time()) - 3600))
        limit = min(int(qs.get("limit", 50)), 200)
    except ValueError:
        return _resp(400, {"error": "since and limit must be integers"})

    table = boto3.resource("dynamodb", region_name=os.getenv("AWS_REGION", "ap-south-1")).Table(TABLE)
    res = table.query(
        KeyConditionExpression=Key("device_id").eq(device) & Key("ts_seq").gte(str(since)),
        ScanIndexForward=False, Limit=limit,
    )
    return _resp(200, {"device_id": device, "count": res["Count"], "detections": res["Items"]})
