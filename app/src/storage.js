// File storage on S3. Locally this talks to LocalStack (a fake AWS running
// in Docker), so nothing ever reaches a real AWS account.
const { S3Client, CreateBucketCommand, PutObjectCommand } = require('@aws-sdk/client-s3');

const BUCKET = process.env.S3_BUCKET || 'owasp-lab-uploads';

const s3 = new S3Client({
  region: 'us-east-1',
  endpoint: process.env.AWS_ENDPOINT_URL || 'http://localhost:4566',
  forcePathStyle: true,
  // LocalStack dummy credentials. They are NOT real keys and work only
  // against LocalStack. Never put real AWS keys in code.
  credentials: { accessKeyId: 'test', secretAccessKey: 'test' },
});

async function ensureBucket() {
  // [OWASP A10:2025 Mishandling of Exceptional Conditions]
  // The error is swallowed: if the bucket cannot be created we never know,
  // and uploads fail later with a confusing message.
  // Fix: log the error and decide explicitly (retry, fail startup, alert).
  await s3.send(new CreateBucketCommand({ Bucket: BUCKET })).catch(() => {});
}

async function saveFile(key, content, contentType) {
  await s3.send(new PutObjectCommand({
    Bucket: BUCKET,
    Key: key,
    Body: content,
    ContentType: contentType,
    // [OWASP A02:2025 Security Misconfiguration]
    // Every uploaded file is world-readable.
    // Fix: keep objects private and hand out short-lived presigned URLs.
    ACL: 'public-read',
  }));
  return `${process.env.AWS_PUBLIC_URL || 'http://localhost:4566'}/${BUCKET}/${key}`;
}

module.exports = { ensureBucket, saveFile };
