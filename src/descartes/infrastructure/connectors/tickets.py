"""Operator-configured ticket destinations. Never follow redirects."""

import hashlib
import json
from http.client import HTTPSConnection, HTTPException
from urllib.parse import urlsplit


class TicketWebhook:
    def __init__(self, url, *, deduplicates=False):
        self.url = urlsplit(url)
        if self.url.scheme != "https" or not self.url.hostname or self.url.username:
            raise ValueError(
                "Ticket destinations require HTTPS without embedded credentials."
            )
        if not isinstance(deduplicates, bool):
            raise ValueError("Ticket destination deduplicates must be a boolean.")
        self.deduplicates = deduplicates
        # Never persist the URL itself, which may contain sensitive query parameters.
        self.destination_id = hashlib.sha256(url.encode()).hexdigest()

    def __call__(self, report, request_id):
        conn = HTTPSConnection(self.url.hostname, self.url.port, timeout=5)
        try:
            path = self.url.path or "/"
            if self.url.query:
                path += "?" + self.url.query
            conn.request(
                "POST",
                path,
                json.dumps(report),
                {
                    "Content-Type": "application/json",
                    "Idempotency-Key": "descartes-" + request_id,
                },
            )
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                raise ValueError("Ticket delivery unconfirmed.")
            body = json.loads(response.read(8192))
            link = body.get("url") if isinstance(body, dict) else None
            if (
                not isinstance(link, str)
                or not link.startswith("https://")
                or not urlsplit(link).hostname
            ):
                raise ValueError("Missing ticket URL.")
            return link
        except HTTPException as exc:
            raise ValueError("Ticket delivery failed.") from exc
        finally:
            conn.close()
