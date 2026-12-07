# Lambda container image: scikit-learn is too large for a zip layer, so ship it as an image.
FROM public.ecr.aws/lambda/python:3.12
COPY requirements-lambda.txt .
RUN pip install --no-cache-dir -r requirements-lambda.txt
COPY model/artifacts/ids_model.joblib /opt/model/ids_model.joblib
COPY src/detector.py src/api.py ${LAMBDA_TASK_ROOT}/
CMD ["detector.handler"]
