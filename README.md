# CloudSentinel — Real-Time Serverless IoT Intrusion Detection on AWS


![sentinel](docs/2_sentinel.png)

Takes an ML intrusion-detection model (Random Forest on CICIoT2023 features) out of the notebook and runs it as a **real-time, event-driven, serverless pipeline**: IoT flow records stream into Kinesis, a containerised Lambda classifies them in batches, attacks land in DynamoDB, high-severity incidents fire SNS alerts, and everything is provisioned with Terraform using least-privilege IAM.

```
 IoT devices / producer.py
          │  put_records (partition key = device_id)
          ▼
 Kinesis Data Stream (on-demand, KMS-encrypted)
          │  event source mapping: batch 500, bisect on error, partial-batch failures
          ▼
 Lambda "detector" (container image from ECR, sklearn model cached across warm starts)
   ├──▶ DynamoDB  detections (PK device_id, SK ts#seq, TTL 30 days, PITR)
   ├──▶ SNS       high-severity alerts (CRITICAL/HIGH & confidence ≥ 0.8) ─▶ email
   ├──▶ CloudWatch custom metrics ─▶ alarms (DDoS spike, consumer lag)
   └──▶ SQS DLQ   for records that keep failing
 API Gateway (HTTP, IAM auth, throttled) ─▶ Lambda "api" ─▶ DynamoDB query
```

## Highlights
- **Stream processing done right:** partial batch failure reporting (`ReportBatchItemFailures`), batch bisection, retries and an SQS dead-letter queue so one bad record never blocks a shard.
- **ML in serverless:** the scikit-learn model is shipped in a Lambda container image (too big for zip layers) and loaded once per container.
- **7 attack families:** DDoS, DoS, Mirai, Recon, Spoofing/MITM, Web attacks, Benign, mapped from the 34 CICIoT2023 labels; each has a severity level.
- **Infrastructure as Code:** Kinesis, DynamoDB, SNS, SQS, ECR, 2 Lambdas, API Gateway, CloudWatch alarms, and IAM, all in Terraform.
- **Security:** least-privilege IAM per function (scoped to exact ARNs, CloudWatch namespace condition), encryption at rest everywhere, IAM-authorised API, ECR scan-on-push, Trivy IaC scan in CI.
- **Cost:** fully pay-per-use (on-demand Kinesis, on-demand DynamoDB, Lambda), and TTL auto-expires old detections.
- **Tested without an AWS bill:** end-to-end tests run the real handlers against mocked AWS (moto).

## Quick start
```bash
pip install -r requirements-dev.txt
python model/train.py --synthetic            # or: --csv CICIoT2023_merged.csv for the real dataset
pytest -q                                    # Kinesis→Lambda→DynamoDB/SNS flow + API, on mocked AWS
```

> The `--synthetic` mode generates realistic-shaped flows so the pipeline runs without the 10+ GB dataset. Report accuracy numbers only from a run on the real CICIoT2023 CSV.

## Deploy to AWS
```bash
cd terraform && terraform init
terraform apply -target=aws_ecr_repository.detector    # create the image repo first
REPO=$(terraform output -raw ecr_repo)
aws ecr get-login-password | docker login --username AWS --password-stdin ${REPO%/*}
cd .. && docker build -t $REPO:v1 . && docker push $REPO:v1
cd terraform && terraform apply -var alert_email=you@example.com
python ../src/producer.py --stream $(terraform output -raw stream_name) --seconds 60 --attack-ratio 0.3
```
Run `terraform destroy` when you finish so nothing keeps billing.

**Free local option:** run LocalStack (`docker run -p 4566:4566 localstack/localstack`) and pass `--endpoint http://localhost:4566` to the producer.

## Project layout
```
model/train.py        training + export (pipeline: StandardScaler → RandomForest, class_weight=balanced)
src/detector.py       Kinesis consumer Lambda
src/api.py            query API Lambda
src/producer.py       IoT traffic simulator
terraform/            all infrastructure + least-privilege IAM
tests/                end-to-end tests on mocked AWS
```
