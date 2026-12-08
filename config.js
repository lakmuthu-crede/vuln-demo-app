// All values below are FAKE but match real secret formats so secret scanners should flag them.
module.exports = {
  // VULN-SEC-01 | Hardcoded database credentials | CWE-798 | High | Plaintext DB password
  DB_HOST: '10.0.0.5', DB_USER: 'root', DB_PASSWORD: 'P@ssw0rd123!',
  // VULN-SEC-02 | Hardcoded JWT secret | CWE-798 | High | Weak guessable signing secret
  JWT_SECRET: 'supersecret',
  // VULN-SEC-03 | AWS access key ID | CWE-798 | Critical | AKIA-format key
  AWS_ACCESS_KEY_ID: 'AKIAIOSFODNN7EXAMPLE',
  // VULN-SEC-04 | AWS secret access key | CWE-798 | Critical | 40-char secret
  AWS_SECRET_ACCESS_KEY: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
  // VULN-SEC-05 | Stripe live secret key | CWE-798 | Critical | sk_live_ pattern
  STRIPE_SECRET_KEY: 'sk_live_51HxQwErTyUiOpAsDfGhJkLzXc',
  // VULN-SEC-06 | GitHub personal access token | CWE-798 | Critical | ghp_ pattern
  GITHUB_TOKEN: 'ghp_1234567890abcdefghijklmnopqrstuvwxyz',
  // VULN-SEC-07 | Slack bot token | CWE-798 | High | xoxb- pattern
  SLACK_TOKEN: 'xoxb-123456789012-1234567890123-abcdefghijklmnopqrstuvwx',
  // VULN-SEC-08 | Google API key | CWE-798 | High | AIza pattern
  GOOGLE_API_KEY: 'AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q',
  // VULN-SEC-09 | Credentials embedded in connection string | CWE-798 | High | user:password@host URL
  DATABASE_URL: 'mysql://admin:Admin@1234@db.internal:3306/shop',
  // VULN-SEC-10 | Hardcoded SMTP password | CWE-798 | Medium | Generic password assignment
  SMTP_PASSWORD: 'MailPass#2024'
};
