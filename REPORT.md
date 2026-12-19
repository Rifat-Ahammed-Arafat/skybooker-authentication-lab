# SkyBooker Authentication Lab: Security Assessment

## Overview

SkyBooker is a small flight booking site built as a sandbox for the Authentication lab of an Ethical Hacking and Web Security course. It has two account types. A traveller demo account is printed on the login page, and staff accounts get an extra menu plus a two-step verification (OTP) page after login. This report covers a black-box test of that login, password reset, OTP, and session handling.

The password reset flow is where the application falls apart. The reset token is the MD5 hash of the username, so anyone who knows or guesses a username can build a valid reset link for that account without ever seeing an email. The reset form also confirms which usernames exist, which made it easy to find the staff account `ops` from a short candidate list. With a predicted token I set a new password for `ops`, signed in as staff, and reached the staff console and its flag.

The second factor did not stop this. The staff page loaded in a session that had not completed OTP verification, so the OTP step could be skipped by opening the staff page directly. The OTP could also be brute-forced. I configured that attack in Burp Suite Intruder first, then ran it with ffuf instead, because Intruder in Burp Community Edition is throttled and slow while ffuf is much faster. The ffuf run tried all 10,000 codes in 51 seconds with no rate limiting, and one response stood out from the rest.

Sessions also survive events that should end them. The session ID stayed the same before and after login, and an already signed-in session was still signed in after the account password was reset again.

## Findings at a glance

| # | Finding | Severity | CWE | OWASP 2021 |
| --- | --- | --- | --- | --- |
| F1 | Predictable password reset token, `md5(username)` | High | CWE-640, CWE-337 | A07 |
| F2 | Staff page does not enforce OTP completion | High | CWE-287, CWE-863 | A01, A07 |
| F3 | 4-digit OTP, no rate limiting | Medium | CWE-307 | A07 |
| F4 | Username enumeration via reset form | Medium | CWE-204 | A07 |
| F5 | Sessions not invalidated after password reset | Medium | CWE-613 | A07 |
| F6 | No login lockout observed (evidence limited, see F6) | Medium | CWE-307 | A07 |
| F7 | Session fixation, ID unchanged at login | Medium | CWE-384 | A07 |
| F8 | Cookie flags missing, version disclosure | Low | CWE-614, CWE-1004, CWE-200 | A05 |
| F9 | Unsalted MD5 password storage (not directly proven) | Medium if present | CWE-327, CWE-759 | A02 |

## Scope and tools

| Item | Detail |
| --- | --- |
| Lab | Authentication |
| Target | SkyBooker sandbox application at http://204.168.187.230:5044/, provided for the course |
| Testing dates | Evidence dated 10 December 2026, with the session fixation check repeated on 19 December 2026 |
| Authorization | Authorized course lab. Every test ran against the sandbox the course provided for that purpose. The same techniques against a system you do not own or have written permission to test would be unauthorized access. |
| Method | Black-box testing from a Kali Linux virtual machine, working through the course tasks in order: describe the login flow and its weaknesses, take over an account and read the flag, test the reset form for user enumeration, try to brute-force the OTP, then classify each finding with CWE and OWASP references and a fix. |

Screenshots are cropped to the part that proves each point, with a red box around the relevant line or value. The lab address is shown as it appeared during testing, since this is a purpose-built testing sandbox. Only the second half of session ID values and the second half of the staff flag are blacked out.

One evidence note before the walkthrough. A screenshot meant to show a successful login after repeated failed attempts turned out to show the same home page as Figure 12, so it is not reproduced here. It does not prove the lockout claim on its own. The ffuf run in Figure 16 is the stronger evidence for missing rate limiting, and it covers the OTP endpoint. The login lockout finding is marked accordingly.

### Tools

| Tool | Used for |
| --- | --- |
| Kali Linux virtual machine | Testing environment for all of the work below |
| Web browser and DevTools | Normal login and reset flows; checking the session cookie before and after login |
| Burp Suite Community Edition | Capturing the login request through the proxy; configuring the OTP brute-force attack in Intruder |
| Gobuster | Directory enumeration, first with the dirb `common.txt` wordlist, then with a small custom list of likely authentication page names |
| ffuf | Running the OTP brute-force attack over all 10,000 codes |
| curl | Reading response headers and testing the reset form responses |
| Nmap | Service scan of the lab port (result inconclusive, see Figure 2) |
| md5sum | Reproducing the reset token as the MD5 hash of the username |

## Walkthrough

### 1. Recon: headers and versions

A plain `curl -i` request to the home page returned the server and PHP versions in the headers, plus a session cookie with only `path=/` set. There was no `Secure`, `HttpOnly`, or `SameSite` attribute on the cookie, and no security headers such as `Content-Security-Policy` or `X-Content-Type-Options` in the response.

<p align="center"><img src="evidence/L1-E01-recon-headers.png" alt="Figure 1. Response headers showing Apache and PHP versions and a session cookie with no protective attributes."></p>

<p align="center"><em>Figure 1. Recon headers.</em></p>

An Nmap service scan of the lab port came back as `filtered` with a guessed service name, even though the site answered HTTP requests in the browser at the same time. I treated that result as inconclusive and relied on the HTTP responses instead. It is included here because it was part of the recon, not because it proved anything about the service.

<p align="center"><img src="evidence/nmap-search.png" alt="Figure 2. Nmap reporting the lab port as filtered."></p>

<p align="center"><em>Figure 2. Nmap service scan.</em></p>

### 2. The login page and the demo account

The login page prints a sandbox test account, `mira` / `mira123`, under the sign-in form. That is fine for a course sandbox. It also gave me a known-good account to learn the normal flow before testing anything else.

<p align="center"><img src="evidence/L1-E02-login-page.png" alt="Figure 3. Login page with the sandbox demo account printed under the form."></p>

<p align="center"><em>Figure 3. Login page.</em></p>

Signing in as `mira` sent a form-encoded POST to `/login.php` with `username` and `password` fields, and the server answered with a redirect to the account page. Burp captured the request, including the session cookie the browser already held before login.

<p align="center"><img src="evidence/L1-E03-burp-login-request.png" alt="Figure 4. Burp capture of the login POST."></p>

<p align="center"><em>Figure 4. Login request in Burp.</em></p>

The account page showed the role `traveller` next to the username and an empty trips list. No staff links were visible for this account, which set the baseline for what a staff session should look like later.

<p align="center"><img src="evidence/L1-E04-account-mira.png" alt="Figure 5. The mira account page with the traveller role."></p>

<p align="center"><em>Figure 5. Traveller account page.</em></p>

### 3. Finding the hidden pages

A Gobuster run with the dirb `common.txt` wordlist and the `php` extension found the expected pages (`index.php`, `login.php`, `logout.php`, `account.php`) and a `staff.php` that returned 403 to an unauthenticated request. A few `.ht*` paths also returned 403. The saved note from this scan lists `staff.php` at the end; the screenshot was taken before the final lines scrolled into view, so the note is the complete record for this scan.

<p align="center"><img src="evidence/L1-E05-gobuster-results.png" alt="Figure 6. Gobuster results from the common wordlist scan."></p>

<p align="center"><em>Figure 6. Directory enumeration, common wordlist.</em></p>

The common wordlist did not surface the password reset or OTP pages, so I wrote a small wordlist of likely authentication page names (`reset`, `reset_confirm`, `otp`, `forgot`, `verify`, `2fa`, `admin`, and similar; the full list is in `notes/auth-pages.txt`) and ran Gobuster again. That scan found `reset.php` and `reset_confirm.php` returning 200, and `otp.php` redirecting to the login page. Neither reset page is linked from the site menus in a way that names the confirm step, and `otp.php` only appears in the staff flow.

<p align="center"><img src="evidence/L1-E05b-gobuster-targeted-results.png" alt="Figure 7. Targeted Gobuster scan finding the reset and OTP pages."></p>

<p align="center"><em>Figure 7. Directory enumeration, custom auth wordlist.</em></p>

### 4. The reset form confirms which usernames exist

Submitting the known username `mira` to `reset.php` returned a message naming a masked email address: "A password-reset link has been emailed to m\*\*\*@sky.example." Submitting a made-up username, `abcd1234xyz`, returned a different, generic message: "If that account exists, a password-reset link has been emailed." Two different answers for real and fake accounts turn the reset form into a username oracle.

<p align="center"><img src="evidence/L1-E06-reset-enumeration.png" alt="Figure 8. Different reset responses for a real and a fake username."></p>

<p align="center"><em>Figure 8. Reset form enumeration.</em></p>

### 5. Finding the staff account

With that oracle available, I ran a short candidate list of likely staff usernames through the same form. Fifteen names were tried. Only two came back as real accounts: the demo account `mira`, and `ops`, with a masked staff email at the SkyBooker domain. Names like `admin`, `staff`, and `support` all returned the generic response.

<p align="center"><img src="evidence/L1-E07-username-enumeration.png" alt="Figure 9. Username candidates tested against the reset form, with ops confirmed."></p>

<p align="center"><em>Figure 9. Username enumeration.</em></p>

### 6. The reset token is MD5 of the username

The lab's reset link takes the form `reset_confirm.php?user=<username>&token=<token>`. The token for `ops` turned out to be the MD5 hash of the string `ops` itself, which I reproduced locally with `md5sum`. There is no random component, no expiry value, and nothing secret in the calculation. Knowing the username is enough to build the token, and the previous step showed how to learn usernames.

<p align="center"><img src="evidence/L1-E08-md5sum.png" alt="Figure 10. Computing the reset token as the MD5 hash of the username."></p>

<p align="center"><em>Figure 10. Token prediction.</em></p>

### 7. Account takeover

Opening the reset confirm URL for `ops` with the predicted token loaded a "Set a new password" form. No email access, no current password, and no other check stood in the way. I set a new password for the account. The password I chose is not recorded in this package.

<p align="center"><img src="evidence/L1-E09-reset_form.png" alt="Figure 11. Password reset form reached with the predicted token."></p>

<p align="center"><em>Figure 11. Reset form for the ops account.</em></p>

Signing in as `ops` with the new password worked. The header now showed a `staff` role badge and a Staff menu item that the traveller account never had.

<p align="center"><img src="evidence/L1-E10-ops-logged_in.png" alt="Figure 12. Signed in as ops with the staff role and Staff menu visible."></p>

<p align="center"><em>Figure 12. Staff session after takeover.</em></p>

### 8. OTP page, and reaching the staff console without it

Staff sign-in leads to a two-step verification page asking for a 4-digit code sent by SMS. That page exists and looks the part.

<p align="center"><img src="evidence/L1-E11-otp.png" alt="Figure 13. Two-step verification page for staff accounts."></p>

<p align="center"><em>Figure 13. OTP verification page.</em></p>

The problem is enforcement. In a session that had signed in as `ops` but had not completed the OTP step, opening `staff.php` directly loaded the staff console, including the staff secret flag. The page appears to check that a user is signed in, but not that the second factor was completed for that session. The first half of the flag is visible in the screenshot and the second half is blacked out. It was read in full during the lab.

<p align="center"><img src="evidence/L1-E12-flag_staff_page.png" alt="Figure 14. Staff console with the flag, reached without completing OTP."></p>

<p align="center"><em>Figure 14. Staff console.</em></p>

### 9. Brute-forcing the OTP

The course also asked whether the OTP could be brute-forced. I configured the attack in Burp Intruder first: a Sniper attack on the `code` parameter of the OTP POST, numeric payloads from 0000 to 9999, formatted to four digits, for 10,000 requests in total. That setup is shown below. I did not run the attack to completion in Intruder. In Burp Community Edition, Intruder is throttled and slow, so a 10,000-request run there takes far longer than it needs to.

<p align="center"><img src="evidence/L1-E13-Intruder_setup.png" alt="Figure 15. Burp Intruder setup for the OTP code space."></p>

<p align="center"><em>Figure 15. OTP attack configured in Burp Intruder. The run itself was done with ffuf.</em></p>

So the same attack was run with ffuf instead, which is much faster. It posted each code from 0000 to 9999 with the staff session cookie and filtered out responses containing "Incorrect code." The run completed all 10,000 requests in 51 seconds at about 212 requests per second, with no errors and no sign of throttling or lockout. One response differed from the rest: a 302 redirect with an empty body, which is the shape of a successful verification. The code that produced it is visible in the screenshot. A 4-digit code has only 10,000 possibilities, and at this rate the whole space takes under a minute.

<p align="center"><img src="evidence/L1-E14-otp_bruteforce-ffuf.png" alt="Figure 16. ffuf run over the full OTP space, one response standing out."></p>

<p align="center"><em>Figure 16. OTP brute-force run.</em></p>

### 10. Session fixation

On 19 December I checked whether the session ID changes at login. Before signing in, the browser held a `PHPSESSID` cookie beginning `8bd393783fff277a`. After signing in as `ops`, the cookie value was the same, beginning with the same characters, and the full values matched. The application does not regenerate the session ID when a session becomes authenticated.

<p align="center"><img src="evidence/L1-E16a-phpsessid-before-login.png" alt="Figure 17. Session cookie before login, signed out."></p>

<p align="center"><em>Figure 17. PHPSESSID before login. First half of the session ID is shown.</em></p>

<p align="center"><img src="evidence/L1-E16b-phpsessid-after-login.png" alt="Figure 18. The same session cookie after signing in as ops."></p>

<p align="center"><em>Figure 18. PHPSESSID after login. First half of the session ID is shown.</em></p>

### 11. Session still valid after a later password reset

The final check was whether changing the account password ends existing sessions. The screenshot below shows the home page still signed in as `ops` with the staff role after a further password reset for the account. I should be precise about what this image proves: it shows an authenticated staff session at the time it was taken. The sequence of steps behind it (which browser held the session, and when the second reset happened) was not written down in my notes, so the finding below rests on the screenshot plus the lab procedure, and I have flagged the exact sequence as something to confirm before this is quoted elsewhere.

<p align="center"><img src="evidence/L1-E17-same_session_after_reset.png" alt="Figure 19. Home page still signed in as ops after a further password reset."></p>

<p align="center"><em>Figure 19. Existing session after password reset.</em></p>

## Findings

Severity ratings are my judgement for a small web application of this kind. They are not CVSS scores.

### F1. Predictable password reset token

Severity: High
CWE-640 (Weak Password Recovery Mechanism), CWE-337 (Predictable Seed in Pseudo-Random Number Generator)
OWASP Top 10 2021: A07 Identification and Authentication Failures
Evidence: Figures 10, 11, 12

The reset token is `md5(username)`. It never changes, it has no expiry, and anyone can compute it. Combined with the enumeration issue in F4, an attacker needs nothing but a guessed staff username to take over the account, which is exactly the path used in this lab.

Fix: generate the token from a cryptographically secure random source, for example 32 bytes from `random_bytes()` in PHP. Store only a hash of the token on the server, tie it to the account, expire it after 15 to 30 minutes, and delete it after first use or when a new one is requested.

Why the fix works: a 32-byte random token has far too many possibilities to guess or compute, and hashing it at rest means a database leak does not hand out working reset links. Expiry and single use shrink the window in which a leaked link is useful.

### F2. Staff page does not enforce OTP completion

Severity: High
CWE-287 (Improper Authentication), CWE-863 (Incorrect Authorization)
OWASP Top 10 2021: A01 Broken Access Control, A07 Identification and Authentication Failures
Evidence: Figures 13, 14

The OTP page is shown after staff login, but `staff.php` loaded in a session that had not passed it. The check that matters, whether this session completed the second factor, is missing on the page that holds the secret.

Fix: record OTP completion in the session (for example an `otp_ok` flag set only after a correct code) and check it on every staff page, not only in the login redirect flow. Redirect to the OTP page when the flag is absent.

Why the fix works: access control then depends on server-side session state that the user cannot set by typing a URL. Skipping the OTP page no longer skips the check.

### F3. Four-digit OTP with no rate limiting

Severity: Medium
CWE-307 (Improper Restriction of Excessive Authentication Attempts)
OWASP Top 10 2021: A07 Identification and Authentication Failures
Evidence: Figures 15, 16

The OTP space is 10,000 codes. I configured the attack in Burp Intruder (Figure 15) and ran it with ffuf, because Intruder in Burp Community Edition is throttled and slow. The ffuf run tried all 10,000 codes in 51 seconds with no throttling, no lockout, and no error responses, and one code produced a success-shaped redirect. Even without F2, the second factor would fall to a short automated run.

Fix: limit attempts per account and per session, for example five tries before the code is invalidated and a new one must be requested. Add a delay or lockout after repeated failures, expire codes within a few minutes, and consider a longer code for staff accounts.

Why the fix works: with five attempts against a 10,000-code space, guessing succeeds about once in 2,000 tries per issued code, and each new code resets the target. Rate limiting removes the speed advantage the run above relied on.

### F4. Username enumeration through the reset form

Severity: Medium
CWE-204 (Observable Response Discrepancy)
OWASP Top 10 2021: A07 Identification and Authentication Failures
Evidence: Figures 8, 9

Real usernames get a response naming a masked email. Fake usernames get a generic response. Fifteen candidate names were enough to confirm the staff account.

Fix: return the same message for every submission, along the lines of "If that account exists, a password-reset link has been emailed." Keep response timing similar as well, and rate-limit the form.

Why the fix works: with identical answers, the form stops confirming which accounts exist, so an attacker cannot build a target list from it. The legitimate user still gets the email.

### F5. Sessions are not invalidated after a password reset

Severity: Medium
CWE-613 (Insufficient Session Expiration)
OWASP Top 10 2021: A07 Identification and Authentication Failures
Evidence: Figure 19 (see the honesty note in the walkthrough)

An existing signed-in session appeared to remain valid after the account password was reset again. If a reset is how a user responds to a compromise, leaving old sessions alive defeats the purpose.

Fix: when a password changes or is reset, invalidate all other sessions for that account and require a fresh login. Keep a server-side session record per account so this is possible.

Why the fix works: a stolen session cookie stops working at the moment the password changes, which is the point where the real user is trying to take the account back.

### F6. No login lockout observed

Severity: Medium, with weaker evidence than the other findings
CWE-307 (Improper Restriction of Excessive Authentication Attempts)
OWASP Top 10 2021: A07 Identification and Authentication Failures
Evidence: Figure 16 covers the OTP endpoint. The login-specific screenshot does not by itself show repeated failures, so this finding needs a cleaner test before it is stated as proven for the login form.

Nothing in the testing suggested throttling on authentication attempts, and the OTP endpoint accepted 10,000 requests without complaint. I did not capture evidence that cleanly proves the same for password login, so I am recording it as likely rather than confirmed.

Fix: apply progressive delays or temporary lockout after repeated failed logins, alert on unusual failure volume, and consider a CAPTCHA after a small number of failures.

Why the fix works: password guessing depends on volume. Slowing attempts down turns a feasible online attack into one that takes longer than the password is likely to stay unchanged.

### F7. Session fixation: ID does not change at login

Severity: Medium
CWE-384 (Session Fixation)
OWASP Top 10 2021: A07 Identification and Authentication Failures
Evidence: Figures 17, 18

The `PHPSESSID` value was identical before login and after signing in as `ops` (both beginning `8bd393783fff277a`, full values matched). If an attacker can plant a known session ID in a victim's browser before login, that ID becomes an authenticated session afterwards.

Fix: call `session_regenerate_id(true)` at login and at any privilege change, so the pre-login ID is discarded.

Why the fix works: the session ID an attacker might have fixed is replaced at the exact moment it gains value, and the old ID no longer maps to the authenticated session.

### F8. Cookie flags and information disclosure in headers

Severity: Low
CWE-614 (Sensitive Cookie Without Secure Attribute), CWE-1004 (Sensitive Cookie Without HttpOnly Flag), CWE-200 (Exposure of Sensitive Information)
OWASP Top 10 2021: A05 Security Misconfiguration
Evidence: Figure 1

The session cookie is set with only `path=/`. It has no `Secure`, `HttpOnly`, or `SameSite` attribute. The response also advertises exact Apache and PHP versions, and the site is served over plain HTTP in the lab, which the browser flags as not secure.

Fix: set `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict` where the flow allows) on the session cookie, serve the site over HTTPS, drop version details from `Server` and `X-Powered-By`, and add standard security headers.

Why the fix works: `HttpOnly` keeps the cookie away from JavaScript, `Secure` keeps it off plain HTTP, and `SameSite` limits cross-site sending. Together they narrow the ways a session ID can be stolen or abused. Hiding versions does not fix anything by itself, but it stops handing out a fingerprint for free.

### F9. Unsalted MD5 password storage (not directly proven)

Severity: Medium if present
CWE-327 (Use of a Broken or Risky Cryptographic Algorithm), CWE-759 (Use of a One-Way Hash Without a Salt)
OWASP Top 10 2021: A02 Cryptographic Failures
Evidence: indirect only. The reset token uses MD5. Password storage could not be observed from black-box testing.

The lab design suggests passwords may also be stored as unsalted MD5 hashes. I could not confirm that from outside the application, and this report does not claim it as a tested finding. It is listed because the course asked for it to be classified, with the evidence limit stated plainly.

Fix: store passwords with Argon2id or bcrypt, with a unique salt per password handled by the algorithm.

Why the fix works: these algorithms are deliberately slow and salted, so a leaked password database cannot be cracked at MD5 speeds and identical passwords do not produce identical hashes.

## Evidence index

| Figure | Shows |
| --- | --- |
| 1 | Response headers, versions, cookie attributes |
| 2 | Nmap service scan, port reported filtered |
| 3 | Login page and printed demo account |
| 4 | Login POST captured in Burp |
| 5 | Traveller account page |
| 6 | Gobuster, common wordlist |
| 7 | Gobuster, custom auth wordlist |
| 8 | Real vs fake reset responses |
| 9 | Candidate usernames, ops confirmed |
| 10 | Token computed as MD5 of username |
| 11 | Reset form reached with predicted token |
| 12 | Staff session after takeover |
| 13 | Two-step verification page |
| 14 | Staff console and flag, second half blacked out |
| 15 | OTP attack configured in Burp Intruder (run with ffuf) |
| 16 | ffuf OTP run, 10,000 requests |
| 17 | Session cookie before login |
| 18 | Same session cookie after login |
| 19 | Session still signed in after reset |

One original screenshot is not reproduced: it shows the same home page as Figure 12 and does not add proof. Text notes are in the `notes/` folder.

## Limitations

This was a black-box assessment of one lab application, done by hand over a short period. I did not test for injection flaws, cross-site scripting, or anything outside the authentication tasks the course set. Two findings carry evidence limits that are stated where they appear: the login lockout claim (F6) and the session-after-reset sequence (F5). Password storage (F9) could not be observed at all.

## Conclusion

The takeover needed no exotic technique. A reset form that confirms usernames, plus a reset token anyone can compute, is enough to become staff. The OTP step then failed twice over: it could be skipped, and its code space could be exhausted in under a minute. Fixing the token generation and enforcing the OTP check on staff pages would close the path used here. The session issues are worth fixing in the same pass, because they decide how much damage a stolen cookie can do after the main holes are closed.