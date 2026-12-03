"""Built-in realistic project bundles for instant 1-click scanning demos."""

from __future__ import annotations

from typing import Any

# NOTE: All secret tokens below are synthetic non-functional fixtures shaped to match
# real credential formats so the scanner engines demonstrate genuine pattern & entropy detection.
SAMPLE_PROJECTS: dict[str, dict[str, Any]] = {
    "vulnerable-fintech": {
        "id": "vulnerable-fintech",
        "name": "FinPay Microservice (Vulnerable)",
        "badge": "CRITICAL RISK DEMO",
        "description": "Full-stack Node + Python API with Terraform S3/RDS, Kubernetes manifest, Dockerfile, and outdated packages.",
        "files": {
            "src/config.js": (
                "const express = require('express');\n"
                "const app = express();\n\n"
                "// Legacy payment gateway integration\n"
                "const STRIPE_KEY = 'sk_live_51N9xDemoKeyFixture9928374651abcXYZ';\n"
                "const AWS_ACCESS_KEY = 'AKIA9XDEMOKEY7654321';\n"
                "const JWT_SECRET = 'super-weak-dev-jwt-secret-123';\n"
                "const DB_URI = 'postgres://finpay_admin:Pr0dPass!987@db.finpay.internal:5432/payments';\n\n"
                "app.use((req, res, next) => {\n"
                "  res.setHeader('Access-Control-Allow-Origin', '*');\n"
                "  next();\n"
                "});\n"
            ),
            "app.py": (
                "import os\n"
                "from flask import Flask\n\n"
                "app = Flask(__name__)\n"
                "OPENAI_API_KEY = 'sk-proj-DemoFixtureToken9918273645abcdefXYZ'\n\n"
                "if __name__ == '__main__':\n"
                "    app.run(host='0.0.0.0', port=5000, debug=True)\n"
            ),
            ".env": (
                "PORT=8080\n"
                "GITHUB_TOKEN=ghp_DemoFixtureToken1234567890abcdefghijKL\n"
                "ADMIN_PASSWORD=FinPayAdmin#2026!\n"
            ),
            "package.json": (
                "{\n"
                '  "name": "finpay-gateway",\n'
                '  "version": "1.2.0",\n'
                '  "dependencies": {\n'
                '    "express": "4.17.1",\n'
                '    "lodash": "4.17.15",\n'
                '    "jsonwebtoken": "8.5.1",\n'
                '    "axios": "0.21.1"\n'
                "  }\n"
                "}\n"
            ),
            "requirements.txt": (
                "flask==2.2.5\n"
                "PyYAML==5.3.1\n"
                "requests==2.28.1\n"
                "Pillow==9.5.0\n"
            ),
            "Dockerfile": (
                "FROM node:latest\n"
                "WORKDIR /app\n"
                "COPY package*.json ./\n"
                "RUN npm install\n"
                "RUN curl -sSL https://get.example-agent.dev/install.sh | bash\n"
                "COPY . .\n"
                "ENV STRIPE_SECRET=sk_live_51N9xBakedInDockerLayer99283\n"
                "USER root\n"
                'CMD ["node", "src/config.js"]\n'
            ),
            "k8s/deployment.yaml": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata:\n"
                "  name: finpay-api\n"
                "spec:\n"
                "  replicas: 2\n"
                "  template:\n"
                "    spec:\n"
                "      hostNetwork: true\n"
                "      containers:\n"
                "        - name: finpay\n"
                "          image: finpay/api:latest\n"
                "          securityContext:\n"
                "            privileged: true\n"
                "            allowPrivilegeEscalation: true\n"
                "            runAsUser: 0\n"
                "          volumeMounts:\n"
                "            - mountPath: /var/run/docker.sock\n"
                "              name: dockersock\n"
            ),
            "infra/main.tf": (
                'resource "aws_s3_bucket" "customer_kyc" {\n'
                '  bucket = "finpay-kyc-documents-prod"\n'
                '  acl    = "public-read"\n'
                "}\n\n"
                'resource "aws_security_group" "api_sg" {\n'
                '  name = "finpay-ssh-db"\n'
                "  ingress {\n"
                "    from_port   = 22\n"
                "    to_port     = 22\n"
                '    protocol    = "tcp"\n'
                '    cidr_blocks = ["0.0.0.0/0"]\n'
                "  }\n"
                "}\n\n"
                'resource "aws_db_instance" "payments_db" {\n'
                '  identifier          = "finpay-pg"\n'
                "  storage_encrypted   = false\n"
                "  publicly_accessible = true\n"
                "}\n\n"
                'resource "aws_iam_policy" "worker_policy" {\n'
                '  name = "finpay-worker"\n'
                "  policy = jsonencode({\n"
                '    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]\n'
                "  })\n"
                "}\n"
            ),
        },
    },
    "student-hackathon-api": {
        "id": "student-hackathon-api",
        "name": "CampusConnect API (Misconfigured)",
        "badge": "TYPICAL STARTUP RISKS",
        "description": "Fast-built Python backend + Nginx + Docker Compose with leaked Gemini/Google key, old Jinja2/urllib3, and weak TLS.",
        "files": {
            "server.py": (
                "from flask import Flask\n"
                "GOOGLE_API_KEY = 'AIzaSyDemoCampusConnectKey99887766554433'\n"
                "SLACK_WEBHOOK = 'https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX'\n"
                "app = Flask(__name__)\n"
                "app.run(debug=True)\n"
            ),
            "requirements.txt": (
                "Flask==2.3.0\n"
                "Jinja2==3.1.2\n"
                "urllib3==1.26.4\n"
            ),
            "nginx.conf": (
                "server {\n"
                "    listen 443 ssl;\n"
                "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
                "}\n"
            ),
            "docker-compose.yml": (
                "version: '3.8'\n"
                "services:\n"
                "  api:\n"
                "    build: .\n"
                "    privileged: true\n"
                "    volumes:\n"
                "      - /var/run/docker.sock:/var/run/docker.sock\n"
            ),
            "Dockerfile": (
                "FROM python:latest\n"
                "WORKDIR /srv\n"
                "COPY . .\n"
                "RUN pip install -r requirements.txt\n"
                'CMD ["python", "server.py"]\n'
            ),
        },
    },
    "hardened-production": {
        "id": "hardened-production",
        "name": "ZeroTrust Service (Hardened Baseline)",
        "badge": "READY TO SHIP",
        "description": "Clean production-ready microservice following OWASP, CIS Docker/K8s, and least-privilege Terraform standards.",
        "files": {
            ".gitignore": ".env\n.env.*\n!.env.example\n__pycache__/\nnode_modules/\n",
            ".env.example": "DATABASE_URL=postgres://user:password@localhost:5432/app\nJWT_SECRET=\n",
            "src/index.js": (
                "const express = require('express');\n"
                "const app = express();\n"
                "const jwtSecret = process.env.JWT_SECRET;\n"
                "app.get('/health', (_req, res) => res.json({ status: 'ok' }));\n"
            ),
            "package.json": (
                "{\n"
                '  "name": "zerotrust-service",\n'
                '  "version": "2.0.0",\n'
                '  "dependencies": {\n'
                '    "express": "^4.19.2",\n'
                '    "lodash": "^4.17.21",\n'
                '    "jsonwebtoken": "^9.0.2"\n'
                "  }\n"
                "}\n"
            ),
            "Dockerfile": (
                "FROM node:20.17.0-alpine\n"
                "WORKDIR /app\n"
                "COPY package*.json ./\n"
                "RUN npm ci --only=production\n"
                "COPY . .\n"
                "RUN addgroup -S appgroup && adduser -S appuser -G appgroup\n"
                "USER appuser\n"
                'CMD ["node", "src/index.js"]\n'
            ),
            "k8s/deployment.yaml": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata:\n"
                "  name: zerotrust-service\n"
                "spec:\n"
                "  template:\n"
                "    spec:\n"
                "      securityContext:\n"
                "        runAsNonRoot: true\n"
                "        runAsUser: 10001\n"
                "      containers:\n"
                "        - name: api\n"
                "          image: ghcr.io/org/zerotrust:2.0.0\n"
                "          securityContext:\n"
                "            privileged: false\n"
                "            allowPrivilegeEscalation: false\n"
                "          resources:\n"
                "            requests:\n"
                "              cpu: 100m\n"
                "              memory: 128Mi\n"
                "            limits:\n"
                "              cpu: 500m\n"
                "              memory: 512Mi\n"
            ),
            "infra/main.tf": (
                'resource "aws_s3_bucket" "assets" {\n'
                '  bucket = "zerotrust-assets-prod"\n'
                '  acl    = "private"\n'
                "}\n\n"
                'resource "aws_db_instance" "main" {\n'
                '  identifier          = "zerotrust-pg"\n'
                "  storage_encrypted   = true\n"
                "  publicly_accessible = false\n"
                "}\n"
            ),
        },
    },
}
