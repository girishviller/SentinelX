# AWS Deployment Guide

This guide describes a simple AWS deployment for SentinelX.

## Recommended Architecture

- AWS EC2: Flask backend on Ubuntu
- AWS RDS MySQL: managed MySQL database
- AWS S3 + CloudFront: optional static hosting for React build
- AWS Security Groups: allow HTTP/HTTPS to frontend/backend and MySQL only from EC2

## 1. Create RDS MySQL

1. Open AWS RDS and create a MySQL database.
2. Select free tier for student/demo use.
3. Create database name: `sentinelx`.
4. Save host, username, password, and port.
5. In the RDS security group, allow inbound MySQL port `3306` only from the EC2 security group.

Run the schema:

```bash
mysql -h your-rds-endpoint.amazonaws.com -u admin -p sentinelx < backend/schema.sql
mysql -h your-rds-endpoint.amazonaws.com -u admin -p sentinelx < backend/seed.sql
```

## 2. Deploy Flask Backend On EC2

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip nginx mysql-client
git clone your-repository-url sentinelx
cd sentinelx/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env`:

```text
MYSQL_HOST=your-rds-endpoint.amazonaws.com
MYSQL_PORT=3306
MYSQL_USER=admin
MYSQL_PASSWORD=your-password
MYSQL_DATABASE=sentinelx
ALLOWED_ORIGINS=https://your-frontend-domain.com
```

Run with Gunicorn:

```bash
gunicorn -w 3 -b 0.0.0.0:5000 run:app
```

For production, create a `systemd` service and reverse proxy it through Nginx.

## 3. Deploy React Frontend

Create `frontend/.env.production`:

```text
VITE_API_BASE_URL=http://your-ec2-public-ip:5000
```

Build:

```bash
cd frontend
npm install
npm run build
```

Upload `frontend/dist` to S3 static hosting or serve it through Nginx on EC2.

## 4. Security Checklist

- Use HTTPS with an AWS Certificate Manager certificate.
- Keep RDS private where possible.
- Restrict MySQL security group access to backend only.
- Store secrets in AWS Systems Manager Parameter Store or Secrets Manager.
- Enable CloudWatch logs for EC2 and RDS.
- Use IAM roles instead of access keys on EC2.

