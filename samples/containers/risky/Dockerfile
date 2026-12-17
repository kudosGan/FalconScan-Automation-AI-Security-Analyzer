# Panda Test container - RISKY example. Made up for testing Falcon Scan; every value is fake.
# It shows the CIS Docker Benchmark section 4 problems a Dockerfile can reveal.
FROM node:latest
RUN apt-get update
RUN apt-get install -y --allow-unauthenticated curl openssh-server sudo
RUN chmod u+s /usr/bin/find
ADD https://downloads.panda-test.example.invalid/tool.tar.gz /opt/
COPY .env /app/.env
COPY id_rsa /root/.ssh/id_rsa
ENV API_TOKEN=pandatest-fake-token-9f8e7d6c
COPY . /app
EXPOSE 22 3000
CMD ["node", "/app/server.js"]
