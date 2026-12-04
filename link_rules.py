"""
link_rules.py  -  link and structure check (rules R1-R7, plus R5b)

Looks at WHERE an email's links go and HOW the email is built, not at the sender.
Each rule returns a signal: "raise_strong", "raise", "lower" or "neutral", plus a short reason
the results page can show. How the signals are combined with the text model is decided
in the combining file - this file only finds them.

R8 (topic match between the new part and a forwarded email) needs the MiniLM
model, so it lives in a separate file that runs on your machine.

Needs: features.py in the same folder (reuses its link helpers and lists).
"""

import re

from features import (
    FORM_OR_FREE_HOST, IP_HOST_RE, SHORTENERS, HREF_RE, TEXT_URL_RE,
    is_form_or_free_host, url_host,
)

# ------------------------------------------------------------------ lists

# R3a - official OU destinations, taken from OU's own websites (not from our test emails)
#   oakland.edu and all its subdomains (MySAIL, Moodle, eBill, SAIL, webmail, support...)
#   login.microsoftonline.com: OU's official sign-in page since July 2026 (with sso.oakland.edu)
#   touchnet.com: the company behind OU's eBill system
#   joinhandshake.com: OU's official job platform (Career and Life Design Center, Student Employment)
OFFICIAL_OU = ("oakland.edu", "login.microsoftonline.com", "touchnet.com", "joinhandshake.com")

# R2 - tracking / redirect services: the real destination is hidden behind them
TRACKERS = (
    "e2ma.net", "myemma.com",                 # Emma (OU's mass-email service)
    "email.mail.joinhandshake.com",           # Handshake email click tracker
    "ct.sendgrid.net", "list-manage.com",     # SendGrid, Mailchimp
    "safelinks.protection.outlook.com", "urldefense.com", "urldefense.proofpoint.com",
)

# Links that are not destinations a reader is asked to visit (fonts, social footers)
IGNORED = (
    "fonts.googleapis.com", "fonts.gstatic.com",
    "facebook.com", "twitter.com", "x.com", "instagram.com", "linkedin.com",
    "youtube.com", "tiktok.com",
)

# Free email providers - a job offer asking you to write to one of these is a red flag
FREE_MAIL = ("gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com",
             "aol.com", "proton.me", "protonmail.com", "live.com")

# R7 - lines that start a forwarded email.
# Replies ("On Monday, X wrote:") are NOT split: people often answer below the quoted
# text, so cutting there would throw away the real message. Quoted reply lines (">")
# are already removed by features.clean_text.
FORWARD_MARKERS = re.compile(
    r"^-{2,}\s*Forwarded message\s*-{2,}"
    r"|^-{2,}\s*Original Message\s*-{2,}"
    r"|^Begin forwarded message:",
    re.IGNORECASE | re.MULTILINE,
)

# R5 - a job offer = job wording AND pay wording
JOB_WORDS = re.compile(
    r"\b(?:part[- ]time|position|assistant|hiring|job|employment|work from home|remote)\b",
    re.IGNORECASE)
PAY_WORDS = re.compile(
    r"\$\s?\d[\d,.]*\s*(?:-\s*\$?\s?\d[\d,.]*\s*)?(?:/|per|a)\s*(?:hr|hour|week|month)\b"
    r"|\$\s?\d[\d,.]*\s*(?:weekly|hourly)\b"
    r"|\bweekly payment\b|\bsalary\b|\bcompensation\b",
    re.IGNORECASE)

# R5b - money or account-verification topic (payment, password, verify your account...)
MONEY_ACCOUNT_WORDS = re.compile(
    r"\b(?:password|verify|verification|account status"
    r"|account (?:will be|has been) (?:suspended|deleted|disabled|locked)"
    r"|direct deposit|bank|wire transfer|gift card|payment|refund|login credentials"
    r"|sign in|log ?in)\b",
    re.IGNORECASE)

# R5 - asked to contact someone outside official channels
CONTACT_OUTSIDE = re.compile(
    r"\b(?:text|sms|imessage|whatsapp|telegram|signal)\b.{0,40}(?:\d{3}|\[REDACTED_PHONE\]|@)"
    r"|\bcontact\b.{0,60}\bat\b\s*\[REDACTED",   # contact details hidden by our redaction
    re.IGNORECASE)
EMAIL_ADDR = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")

# R6 - asked to do something risky without a clickable link
RISKY_ASK = re.compile(
    r"\b(?:download|open)\b.{0,60}\b(?:attach\w*|file|document)\b"
    r"|\b(?:log ?in|sign ?in)\b\s+(?:to|at)\s+(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+/\S+",
    re.IGNORECASE)


# ------------------------------------------------------------------ helpers

def _s(x):
    return "" if x is None or (isinstance(x, float) and x != x) else str(x)


def _ends_with(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def split_forwarded(body):
    """R7: return (new_part, forwarded_part). If nothing is forwarded, forwarded_part is ''."""
    body = _s(body)
    m = FORWARD_MARKERS.search(body)
    if not m:
        return body, ""
    return body[:m.start()], body[m.start():]


def link_type(url, learned_ou=()):
    """Sort one link into: tracker, ignored, official_ou, learned_ou, risky, other."""
    host = url_host(url)
    if _ends_with(host, TRACKERS):
        return "tracker"
    if _ends_with(host, IGNORED):
        return "ignored"
    if _ends_with(host, OFFICIAL_OU):
        return "official_ou"
    if host in SHORTENERS or is_form_or_free_host(url) or IP_HOST_RE.match(host):
        return "risky"
    if host in learned_ou:
        return "learned_ou"
    return "other"


# ------------------------------------------------------------------ main check

def check_email(subject, body, body_html="", extra_links=(), learned_ou=()):
    """
    Run rules R1-R7 on one email.

    subject, body, body_html : the email (body_html may be empty)
    extra_links              : links typed in the website's "links" box
    learned_ou               : domains seen in OTHER real OU emails (R3b). In testing this
                               is built leave-one-out; in the real app it is a fixed list.

    Returns a dict:
      new_part, is_forwarded, links (url -> type),
      signals: list of (rule, effect, reason)
               effect = "raise_strong" / "raise" / "lower" / "neutral"
    """
    subject, body, body_html = _s(subject), _s(body), _s(body_html)

    # R7 - split forwarded emails; everything below looks only at the new part
    new_part, forwarded = split_forwarded(body)
    is_forwarded = bool(forwarded.strip())

    # R1 - collect links (new part only if forwarded; the HTML copy also holds the forwarded
    # email, so for forwarded emails we use the plain-text new part alone)
    urls = TEXT_URL_RE.findall(subject + " " + new_part)
    if not is_forwarded:
        urls += HREF_RE.findall(body_html)
    urls += [u for u in extra_links if u]
    urls = [u.rstrip(">).,;") for u in urls]
    links = {u: link_type(u, learned_ou) for u in dict.fromkeys(urls)}
    types = set(links.values())

    signals = []
    if is_forwarded:
        signals.append(("R7", "neutral", "Contains a forwarded email - only the new message was checked"))

    # R2 - tracking links: destination unknown
    if "tracker" in types:
        signals.append(("R2", "neutral", "Some links go through a tracking service, so their real destination is unknown"))

    # R3 - usual OU destinations (lowers risk a little, never clears)
    if types & {"official_ou", "learned_ou"} and not types & {"risky", "other"}:
        signals.append(("R3", "lower", "Links go to Oakland University sites or services OU normally uses"))

    # R4 - risky destinations
    risky_hosts = sorted({url_host(u) for u, t in links.items() if t == "risky"})
    if risky_hosts:
        signals.append(("R4", "raise", "Links go to a form builder, free hosting, link shortener or raw IP address: "
                        + ", ".join(risky_hosts)))

    # R5 - topic vs link: a job offer with an unusual link or outside contact
    text = subject + " " + new_part
    job_offer = bool(JOB_WORDS.search(text) and PAY_WORDS.search(text))
    free_mail = [d for d in EMAIL_ADDR.findall(text) if _ends_with(d.lower(), FREE_MAIL)]
    # strong only when the evidence is clear; mixed or unknown evidence gives a normal warning
    if job_offer:
        outside_contact = bool(free_mail or CONTACT_OUTSIDE.search(text))
        has_official_link = bool(types & {"official_ou", "learned_ou"})
        if "risky" in types:
            signals.append(("R5", "raise_strong", "A job offer that sends you to a form builder, link shortener or raw IP address"))
        elif outside_contact and not has_official_link:
            signals.append(("R5", "raise_strong", "A job offer that asks you to contact someone by text or a personal email"))
        elif outside_contact:
            signals.append(("R5", "raise", "A job offer that asks you to contact someone by text or a personal email "
                            "(it also has an official link, so this is a softer warning)"))
        elif "other" in types:
            signals.append(("R5", "raise", "A job offer whose application link goes to a site we don't know"))

    # R5b - money / account-verification email with a RISKY link (form builder, shortener, IP).
    # Unknown links are not enough here: real OU money and verification emails often use
    # outside services we don't know yet (e.g., CampusLogic), so those are left to the
    # text model and urlscan.
    if not job_offer and MONEY_ACCOUNT_WORDS.search(text) and "risky" in types:
        signals.append(("R5b", "raise_strong", "Asks about money or your account and sends you to a form builder, "
                        "link shortener or raw IP address"))

    # R6 - risky request without a clickable link
    if RISKY_ASK.search(text) and not any(t in types for t in ("official_ou", "learned_ou", "risky", "other")):
        signals.append(("R6", "raise", "Asks you to open a file or type in an address to log in, without a normal link"))

    return {"new_part": new_part, "is_forwarded": is_forwarded, "links": links, "signals": signals}
