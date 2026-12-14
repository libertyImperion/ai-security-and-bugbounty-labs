# IDOR: Accessing Other Users' Chat Transcripts

## Summary

| Field | Value |
|---|---|
| Platform | PortSwigger Web Security Academy |
| Lab | Insecure direct object references |
| Vulnerability class | Broken Access Control / Insecure Direct Object Reference (OWASP A01:2021) |
| Tooling | Caido (intercepting proxy) |
| Impact | Disclosure of another user's chat history, including a plaintext password, leading to full account takeover of user `carlos` |
| Result | Solved |

## Context

The application exposes a live chat feature. Users can download the transcript of their conversation through a "View transcript" function. Transcripts are stored server-side as static text files referenced by a sequential numeric identifier and served directly from a download endpoint.

## Methodology

1. **Baseline traffic capture.** With the browser routed through Caido, a short message was sent in the live chat and the "View transcript" action was triggered. Caido recorded a request of the form:

   ```http
   GET /download-transcript/2.txt HTTP/2
   Host: <lab-id>.web-security-academy.net
   Cookie: session=<own-session>
   ```

2. **Identifier analysis.** The transcript filename was a small, sequential integer. Sequential identifiers that map directly to stored objects are the primary indicator of a potential IDOR.

3. **Object reference tampering.** The request was sent to Caido's Replay tool and the identifier was decremented to reference a transcript that did not belong to the current session:

   ```http
   GET /download-transcript/1.txt HTTP/2
   ```

   The server returned the file with `200 OK` and no authorization check.

4. **Sensitive data discovery.** The retrieved transcript belonged to a conversation involving user `carlos` and contained his password in plaintext.

5. **Account takeover.** The recovered credentials were used on the login page to authenticate as `carlos`, which solved the lab.

## Root cause

- The download endpoint resolved the requested object solely from a client-controlled identifier.
- The server never verified that the authenticated session owned, or was otherwise entitled to, the requested transcript.
- Identifiers were predictable (sequential), making enumeration trivial.
- Sensitive data (a credential) was persisted in a user-retrievable artifact.

## Mitigation

1. **Enforce object-level authorization on the server.** Before serving any transcript, the backend must confirm that the authenticated user is the owner of the requested resource (or holds an explicit role that grants access). This check must happen on every request, not only when generating links.

   ```python
   transcript = Transcript.get(transcript_id)
   if transcript is None or transcript.owner_id != current_user.id:
       abort(404)  # do not reveal whether the object exists
   return send_file(transcript.path)
   ```

2. **Do not serve user-owned data as unauthenticated static files.** Route downloads through an application handler that applies the authorization check above.
3. **Use non-enumerable identifiers** (for example, random UUIDs) as defense in depth. This reduces enumeration but is not a substitute for authorization.
4. **Return a uniform response** (`404`) for objects that do not exist and objects the user may not access, to avoid leaking existence information.
5. **Minimize sensitive data at rest.** Support workflows should never request or store passwords; transcripts should be scanned and redacted for credentials and secrets.
6. **Detect enumeration.** Log and alert on a single session requesting many distinct object identifiers in a short period.

## References

- [PortSwigger: Insecure direct object references (IDOR)](https://portswigger.net/web-security/access-control/idor)
- [OWASP Top 10 2021: A01 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
