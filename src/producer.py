"""Simulates a fleet of IoT devices streaming flow features into Kinesis.

python src/producer.py --stream cloudsentinel-flows --devices 20 --rate 50 --attack-ratio 0.3
Add --endpoint http://localhost:4566 to use LocalStack (free, no AWS bill).
"""
import argparse
import json
import random
import sys
import time
from pathlib import Path

import boto3

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "model"))
from train import synthetic


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stream", default="cloudsentinel-flows")
    ap.add_argument("--devices", type=int, default=20)
    ap.add_argument("--rate", type=int, default=50, help="records per second")
    ap.add_argument("--seconds", type=int, default=60)
    ap.add_argument("--attack-ratio", type=float, default=0.3)
    ap.add_argument("--endpoint")
    args = ap.parse_args()

    kinesis = boto3.client("kinesis", endpoint_url=args.endpoint)
    pool = synthetic(n=5000, seed=int(time.time()))
    benign, attacks = pool[pool.label == "Benign"], pool[pool.label != "Benign"]
    devices = [f"iot-{i:03d}" for i in range(args.devices)]

    sent = 0
    end = time.time() + args.seconds
    while time.time() < end:
        batch = []
        for _ in range(min(args.rate, 500)):
            src = attacks if random.random() < args.attack_ratio else benign
            row = src.sample(1).iloc[0]
            dev = random.choice(devices)
            payload = {"device_id": dev, "src_ip": f"10.0.{random.randint(0, 255)}.{random.randint(1, 254)}",
                       "features": row.drop("label").to_dict()}
            batch.append({"Data": json.dumps(payload, default=float), "PartitionKey": dev})
        resp = kinesis.put_records(StreamName=args.stream, Records=batch)
        sent += len(batch) - resp["FailedRecordCount"]
        print(f"\rsent {sent} records", end="", flush=True)
        time.sleep(1)
    print()


if __name__ == "__main__":
    main()
