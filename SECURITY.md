# Security Policy

PaX WebSSH is a high-privilege gateway: anyone who passes the gateway login can
attempt SSH connections from the server's network position. Treat a deployment
like a bastion host.

## Deployment rules

- Serve it only over HTTPS, except for local development on `localhost`.
- Use a unique gateway password of at least 24 random characters.
- Set a unique `SESSION_SECRET` of at least 32 random characters. Rotating it
  immediately invalidates every session and trusted-browser token.
- Set `ALLOWED_SSH_HOSTS` whenever possible so the gateway can only reach your
  own servers, jump hosts, and proxies.
- Prefer SSH keys and a non-root SSH user. Avoid root password login.
- Never commit `.env`, real passwords, private keys, or proxy credentials.
- Do not enable “trust this browser” or saved credentials on a shared computer.
  Use “忘记此浏览器” when you are done.

## Reporting a vulnerability

Please do not publish exploit details in a public issue. Contact the repository
owner privately through GitHub first, with the affected version, impact, and a
minimal reproduction. Do not include real credentials or private keys.
