# VULN-DKR-01 | EOL / outdated base image | CWE-1104 | Medium | node:10 is end-of-life with known CVEs
FROM node:10
WORKDIR /app
# VULN-DKR-02 | Secrets baked into image ENV | CWE-798 | High | Credentials in ENV layer
ENV DB_PASSWORD=Admin@123456 AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
# VULN-DKR-03 | ADD from remote URL | CWE-494 | Medium | Use COPY/curl with checksum instead
ADD https://example.com/tool.tar.gz /opt/tool.tar.gz
# VULN-DKR-04 | curl piped to shell | CWE-494 | High | Unverified remote script executed at build
RUN curl -sSL https://example.com/install.sh | sh
# VULN-DKR-05 | World-writable permissions (chmod 777) | CWE-732 | Medium | Overly permissive file mode
COPY . /app
RUN chmod -R 777 /app
# VULN-DKR-06 | Unpinned packages / unnecessary tools / SSH server installed | CWE-1104 | Low | apt-get without version pins, adds netcat and sshd
RUN apt-get update && apt-get install -y curl wget netcat openssh-server
RUN npm install
# VULN-DKR-07 | SSH port exposed | CWE-284 | Medium | EXPOSE 22
EXPOSE 22 3000
# VULN-DKR-08 | Container runs as root, no HEALTHCHECK | CWE-250 | High | No USER instruction
CMD ["node", "app.js"]
