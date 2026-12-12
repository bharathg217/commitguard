# Passkey approvals: review from any phone or browser

The review-server can accept decisions confirmed with a **passkey** (WebAuthn) instead of, or as well as, an SSH signature. Open the review page, read the proposal, tap Approve or Reject, and confirm with Face ID, Touch ID, a fingerprint, an Android screen lock, Windows Hello or a security key that has a PIN or fingerprint. Nothing to install on the phone, and the reviewer needs no SSH key or terminal to decide.

Each confirmation covers **one decision on one proposal exactly as stored**, the same thing an SSH signature covers, and it goes through the same approval code (claim, digest and nonce check, agent-account check, drift check, apply, re-read).

## Set it up

1. **Install the extra** on the review-server host: `pip install 'commitguard-mcp[passkeys]'`. It adds [py_webauthn](https://github.com/duo-labs/py_webauthn) (Duo Labs), version 3.0.1 or later. The core package and the MCP server don't need it. The published container image doesn't include it yet.

2. **Give the review page an HTTPS address.** Browsers allow passkeys only on `https://` pages, or on `http://localhost`. To reach the review-server from a phone, put any HTTPS reverse proxy in front of it: Caddy, nginx, [Tailscale Serve](https://tailscale.com/kb/1312/serve) (free, gives a `*.ts.net` certificate on your tailnet) or Cloudflare Tunnel. Keep the review-server itself on 127.0.0.1.

3. **Configure the review-server:**

   ```bash
   export COMMITGUARD_PASSKEYS=/srv/commitguard/allowed_passkeys   # created on first enrollment
   export REVIEW_RP_ID=review.example.com            # the page's host name (or a parent domain)
   export REVIEW_ORIGIN=https://review.example.com   # exactly what the browser's address bar shows
   export COMMITGUARD_REVIEWER_GITHUB_TOKEN=...      # as before
   commitguard --db /srv/commitguard/commitguard.db review-server --port 8090
   ```

   The review-server refuses to start in passkey mode without both `REVIEW_RP_ID` and `REVIEW_ORIGIN`, with an `http://` origin other than localhost, with an RP ID that isn't the origin's host or a parent domain of it, or without the extra installed. The origin's host is added to the accepted Host headers automatically. `COMMITGUARD_APPROVAL_SIGNERS` is optional when passkeys are on; with both set, either kind of proof works. Use the exact host as the RP ID unless you need a parent domain: with a parent domain, other sites under it can ask your browser for the same passkey (their requests can't approve here, because the origin is checked, but there's no reason to allow it).

   For local testing: `REVIEW_RP_ID=localhost REVIEW_ORIGIN=http://localhost:8090`.

4. **Enroll each reviewer's passkey.** On the review-server host, in your own terminal:

   ```bash
   commitguard passkey-enroll --name bharath      # uses $COMMITGUARD_PASSKEYS and $REVIEW_ORIGIN
   ```

   It asks you to type the name again, then shows a one-time code and a link (`https://review.example.com/enroll#code=...`) on the terminal only. Open the link on the device that will hold the passkey (or type the code on the `/enroll` page) and create the passkey. The code works once and for 10 minutes. For a container, use `docker exec -it <container> commitguard passkey-enroll --name bharath`: `-it` gives it a terminal. Every enrollment through the page is written to the audit log (`passkey_enrolled`); a line added to the file by hand isn't, so compare the file with the audit log now and then.

5. **Review** at `https://review.example.com/review`. Sign in with your passkey to see the full text (titles, held comments); signed out, the page shows the same redacted listing as before and no decision buttons. Select several proposals to approve or reject them one after another: each still asks for its own confirmation.

## How it works

| Step | What happens |
|---|---|
| Challenge | The page asks for a challenge for a decision (`approve`, `approve+leak` or `reject`) on a proposal, sending the digest it displayed; if the proposal changed since the page loaded, it's refused. The server builds the same v2 decision message an SSH signature covers (`commitguard-decision:v2:<decision>:<id>:<digest>:<signed_at>`, where the digest includes the proposal's decision nonce) and the challenge is SHA-256 over that message and a 16-byte random salt. The page shows the message. |
| Ticket | The challenge's inputs travel to the browser and back in a ticket sealed with an HMAC key that exists only in the review-server's memory. Unauthenticated requests cost the server no stored state. |
| Assertion | The browser asks the passkey to sign the challenge for this RP ID; user verification is required. |
| Verify | The server opens the ticket, refuses it after 15 minutes, re-reads the proposal and **recomputes the challenge from the proposal's digest now**. If the proposal changed, or a failed attempt rotated its nonce, the challenge no longer matches. py_webauthn checks the signature against the enrolled public key, the challenge, the origin, the RP ID hash, user presence, user verification and the sign counter. |
| Single use | A challenge that verified is recorded until it expires; any second use is refused. |
| Counter | When either the stored or the new sign counter is non-zero, the new one must be higher, checked again under a lock before it's saved. A lower or equal value is refused as a possible clone. |
| Decide | The result is a `VerifiedDecision` (reviewer name, decision, proposal id, digest, `human_verified=True`). `ReviewerClient` checks all three against the stored proposal again, claims it only if its nonce, changes and before-values are unchanged, and runs the same checks and apply path as an SSH-signed decision. The reviewer is recorded as `name (passkey)`; the result and the audit entry carry `human_verified`. If the decision fails after a valid confirmation, the proposal's nonce is rotated. |

**Sessions.** Signing in (a separate challenge, valid 5 minutes) creates a 15-minute session that only shows full proposal text; it never authorizes a decision, and it ends at once if its passkey is revoked. It has two secrets, and both are needed: an `HttpOnly`, `SameSite=Strict` cookie (`__Host-` prefixed and `Secure` over HTTPS), and a view token the page keeps in `sessionStorage` and sends as a header. The second one matters on localhost, where browsers send cookies to every port: another local web server could receive the cookie, but not the view token.

**CSRF.** Every `/passkey/*` request must be a JSON `POST` whose `Origin` header is exactly `REVIEW_ORIGIN`, and is refused when `Sec-Fetch-Site` says it isn't same-origin. A cross-site page can't set that Origin, can't send JSON without a CORS preflight (which is never answered), and doesn't get the SameSite cookie. Decisions don't rely on the session at all.

**The page.** One HTML file with inline CSS and JS, no CDN, fonts or images. Agent-written text is inserted only as text, never as HTML, and the Content-Security-Policy allows only that script and style (by hash) and same-origin requests, with framing denied.

## The credentials file

`allowed_passkeys` has one passkey per line, like `allowed_signers`:

```
# name  credential-id  public-key (COSE)  sign-counter     (base64url)
bharath  gV3k...  pQECAyYgASFYI...  0
```

Only the review-server writes it, replacing the whole file atomically. To revoke a passkey, delete its line: it can't confirm anything after that, and a session it started ends on its next request. Decisions it already confirmed stay made. Pending enrollment codes are stored as SHA-256 hashes in `allowed_passkeys.enroll/` beside it, one file each, removed on first use.

## An agent on the same machine enrolling its own passkey

This is the attack that matters most: a passkey created by software (a script, or a browser's developer-tools "virtual authenticator") can claim user verification without any person present, and the server can't tell it from Face ID. **No passkey system can prove a human approved a passkey's creation.** CommitGuard therefore makes enrollment depend on access the agent shouldn't have, and makes it visible:

What stops it:
- **A code is needed, and creating one needs write access to the credentials directory**, the same access needed to edit `allowed_passkeys` directly. In a [broker deployment](BROKER.md) the agent has neither.
- **The code is shown only on a terminal.** `passkey-enroll` refuses unless stdin and stdout are terminals and it can open the controlling terminal (`/dev/tty`, or the Windows console); it writes the code there, not to stdout, so it isn't captured by pipes, CI logs or an agent's command output. Run from a typical agent shell tool (pipes, no terminal) it refuses before creating anything.
- **It asks you to type the reviewer name again** on that terminal. If something else starts it on a terminal you're using, the prompt appears in front of you and waits for you.
- **Codes are single-use, 10 minutes, 120 bits.** If someone else uses your code first, your attempt fails with "unknown or already used enrollment code": treat that as an alarm, check the file and the audit log, and delete lines you don't recognise.
- **Every enrollment through the page is audited** (`passkey_enrolled` with the reviewer name; a line added to the file by hand isn't), and a passkey can't be enrolled twice or under a second name.

What it doesn't stop:
- **Anything that can write the credentials file or its `.enroll` folder** can add its own passkey. Protect them like `allowed_signers`: owned by the broker, not writable by the agent's user.
- **An agent that gives itself a pseudo-terminal** (with `script` or a pty library) while running as a user who may write the enrollment folder can run `passkey-enroll` and read the code. The terminal check is a speed bump against accidents and naive agents, not a security boundary; the boundary is file access.
- **An agent driving your browser** (a browser-automation extension, remote debugging) can read a code you open in that browser, or open the review page and click Approve. You'd still have to confirm the passkey prompt, and that prompt names the site, not the proposal: confirm only prompts you started, and enroll from a browser no agent controls.
- **Attestation isn't checked.** Synced passkeys (iCloud Keychain, Google Password Manager) don't provide it, so requiring it would exclude them, and it still wouldn't prove a person was present when the key was made.

## Why this design (alternatives considered)

| Choice | Rejected alternatives | Why |
|---|---|---|
| py_webauthn as an optional extra | Hand-written verification; `fido2` (Yubico); a hosted identity provider | WebAuthn parsing (CBOR, COSE, attestation formats, flags) is where bugs hide. py_webauthn is maintained by Duo Labs, is server-side only, is typed, and verifies a registration or an authentication with one call each. `fido2` is a solid alternative; it also contains client and device code this server doesn't need. A hosted provider adds an account, a dependency on a third party for every approval, and doesn't bind the assertion to our decision message. Optional, so the core install stays two dependencies. |
| Challenge = SHA-256 of the SSH v2 decision message + salt | A random challenge looked up in a server-side table of "which proposal this was for" | Deriving it from the message binds the passkey to the proposal's exact digest and nonce, the same binding the SSH path has, and the server re-derives it from the proposal as it is now, so a changed proposal can't verify. |
| HMAC-sealed tickets, remember only verified challenges | Store every issued challenge in memory or the database | Anyone can ask for a challenge. Stored challenges would let unauthenticated callers fill memory, or force eviction of the reviewer's own. Sealed tickets cost nothing to issue; only challenges that verified (which needs an enrolled passkey) are remembered, until they expire. Single use and the 15-minute limit still hold. |
| User verification required, presence required | UV "preferred" | Without UV, anyone holding an unlocked phone or a PIN-less security key could approve. Required UV makes each decision need a biometric or PIN. |
| A text file like `allowed_signers` | Database table | The database is shared with the agent-facing MCP server; credentials belong with the reviewer-side configuration and can be reviewed, versioned and revoked by editing one line. |
| Enrollment code on the terminal | Enrollment open to anyone for a first passkey; enrollment from the review page while signed in; e-mailed links | An open first enrollment is a race any local process wins. Page-only enrollment would let a stolen session add a passkey. E-mail needs a mail setup and puts the code in another system. A terminal on the broker matches who should control enrollment: whoever controls the broker's files. |
| Session cookie plus a page-held view token, read-only | Cookie only; bearer token only; sessions that also authorize decisions | Cookie only leaks to other localhost ports; a bearer token in page storage alone is CSRF-free but not HttpOnly. Both together cover each other's gap. Decisions always need a fresh confirmation bound to the proposal, so a stolen session can only read. |
| One confirmation per proposal, selections run in sequence | One confirmation covering a list | One prompt per proposal keeps the binding identical to the SSH path: no single confirmation can decide something the reviewer didn't see on its own. |

## Known limits

- **One review-server process.** Tickets, used challenges and sessions live in that process's memory. A restart invalidates outstanding challenges and sessions (they fail closed: sign in again). Don't run it with several workers.
- **Synced passkeys always report a sign counter of 0**, so cloning can't be detected for them. Counters are enforced for authenticators that use them (most security keys).
- **The passkey prompt doesn't show the proposal**, the same as the SSH signing prompt. The page shows the exact decision message before the prompt; confirm only prompts you started.
- **`human_verified` means the authenticator reported user verification.** It's proof of a person only for passkeys a person enrolled (see above).
- **Credential ids are listed to anyone who asks for a challenge** (as `allowCredentials`), which reveals how many passkeys are enrolled. Credential ids aren't secret in WebAuthn.
- **The reject reason isn't covered by the confirmation**, the same as with SSH signatures.
- **No batch approval with a passkey.** `POST /decisions/batch` takes only an SSH signature over the whole list; a review-server without `COMMITGUARD_APPROVAL_SIGNERS` refuses it. On the review page, each selected proposal gets its own confirmation.
- **A passkey doesn't allow approval from the agent's own tracker account.** Because a software passkey can report user verification with no one present, same-account approval still needs an SSH signature from a FIDO2 security key (touch proven in the signature) or a key listed in `COMMITGUARD_TOUCH_KEYS` (see [One account for the agent and you](../README.md#one-account-for-the-agent-and-you)). A passkey decision on such a proposal is refused, says so, and the proposal's nonce is rotated.
