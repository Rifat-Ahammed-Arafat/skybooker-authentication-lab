# SkyBooker Authentication Lab: Security Assessment

## Overview

This is a black-box security assessment of the SkyBooker sandbox at http://204.168.187.230:5044/, from the Authentication lab of an Ethical Hacking and Web Security course. The password reset token turned out to be the MD5 hash of the username, and the reset form confirmed which usernames exist, so the staff account `ops` was found from a 15-name candidate list and taken over with a predicted reset link. The staff console then loaded without completing the OTP step, and the 4-digit OTP itself was brute-forced: the attack was configured in Burp Suite Intruder, then run with ffuf because Intruder in Burp Community Edition is throttled and slow, and the 10,000-request ffuf run finished in 51 seconds. Session IDs also stayed the same across login and after a password reset.

Full detail, screenshots, and fixes are in [REPORT.md](REPORT.md), with a PDF version in [REPORT.pdf](REPORT.pdf).

## Findings at a glance

| # | Finding | Severity | CWE | OWASP 2021 |
| --- | --- | --- | --- | --- |
| F1 | Predictable password reset token, `md5(username)` | High | CWE-640, CWE-337 | A07 |
| F2 | Staff page does not enforce OTP completion | High | CWE-287, CWE-863 | A01, A07 |
| F3 | 4-digit OTP, no rate limiting | Medium | CWE-307 | A07 |
| F4 | Username enumeration via reset form | Medium | CWE-204 | A07 |
| F5 | Sessions not invalidated after password reset | Medium | CWE-613 | A07 |
| F6 | No login lockout observed (evidence limited, see report) | Medium | CWE-307 | A07 |
| F7 | Session fixation, ID unchanged at login | Medium | CWE-384 | A07 |
| F8 | Cookie flags missing, version disclosure | Low | CWE-614, CWE-1004, CWE-200 | A05 |
| F9 | Unsalted MD5 password storage (not directly proven) | Medium if present | CWE-327, CWE-759 | A02 |

## Repository structure

```text
.
├── README.md      This file
├── REPORT.md      Full assessment with walkthrough and fixes
├── REPORT.pdf     PDF version of the report
├── evidence/      Screenshots, cropped and annotated
└── notes/         Text notes and the two wordlists used
```

## About the evidence

Screenshots are cropped to the part that proves each point, with a red box around the relevant line or value. The lab address is shown as it appeared during testing. Only the second half of session ID values and the second half of the staff flag are blacked out. The demo account printed on the login page is left visible because the application itself publishes it. One original screenshot is not included because it shows the same home page as the staff session screenshot and adds no proof; the report explains this where the lockout finding is discussed.

## Disclaimer

SkyBooker is a deliberately vulnerable sandbox built for teaching. All testing was done against the course-provided instance with authorization. Nothing here should be run against systems you do not own or have written permission to test.
