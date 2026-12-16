# Security Policy — CSI WatchTower

## Responsible Deployment & Employee Privacy
CSI WatchTower is built for authorized IT administration, endpoint security, and workplace operations on company-owned devices.
- Always disclose endpoint monitoring policies to staff in accordance with local labor and data-protection laws.
- Use **Privacy Exclusion Keywords** (`password,bank,otp,incognito,keepass`) to prevent accidental capture of sensitive windows when optional screenshots are enabled.
- Enable `WATCHTOWER_PASSWORD` and place CSI WatchTower behind HTTPS (reverse proxy) in production.

## Secret Hygiene
- Never commit `.env`, `data/watchtower.db`, or agent enrollment keys to Git.
- Connector secrets returned by `/api/connectors` are masked in API responses.

## Reporting a Vulnerability
Please report security issues privately to the Cyber Space Infocom security team before public disclosure.
