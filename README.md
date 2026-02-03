# Request Sanitizer (Burp Suite Extension)

Burp Suite extension that sanitizes selected HTTP requests/responses by replacing sensitive values with **deterministic placeholders** so you can safely share sanitized output (tickets, vendors, tooling, collaborators) while preserving cross-request consistency for debugging.

## Highlights

- Deterministic placeholders: the same original value becomes the same placeholder everywhere.
- Works on both request and response (headers + body).
- Sanitizes common secrets: auth headers, cookies, tokens, emails, UUIDs, IPs, IDs, credit cards, phone numbers, PEM blocks.
- Custom patterns: add your own sensitive strings to sanitize (one per line).
- Quick export writes sanitized output and a local redaction map file to `/tmp` (or your OS temp directory if `/tmp` isn’t available).
- Export actions automatically copy the saved file path to your clipboard.
- Preview includes a simple search box to find text in the sanitized output.

## Install

1. Burp Suite → **Extender** → **Extensions** → **Add**
2. Extension type: **Python**
3. Select: `burp_request_sanitizer.py`

> Note: Burp’s Python extensions run on **Jython**.

## Usage

- Select one or more items in Proxy/Repeater/Logger/HTTP history.
- Right click → **Sanitize & Preview** (copy/export sanitized content).
- Or use **Quick Export to /tmp (or OS temp)** for a fast file drop.

## Custom patterns

Menu: **Configure Patterns**

Patterns are stored at:

- `~/.burp_request_sanitizer_patterns.txt`

On Windows, these files are stored in your home directory (typically `%USERPROFILE%`).

## Deterministic mapping (how consistency works)

The extension creates a local secret used to generate stable placeholders:

- `~/.burp_request_sanitizer_secret.txt`

With that secret present, sanitization is consistent across:

- All requests/responses in the same selection
- Different runs/sessions on the same machine

## Redaction map (local only)

The Preview dialog can export a **redaction map** that links placeholders back to original values.

- Do **not** share the redaction map (it defeats sanitization).
