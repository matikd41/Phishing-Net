"""
final_decision.py  -  turn the text model's score and the rule signals into one answer

Rules (fixed before the final test):
  1. Start from the text model's score:
       below 0.5 -> safe,  0.5 to 0.9 -> suspicious,  0.9 or above -> phishing
  2. Any strong warning ("raise_strong") -> phishing, whatever the score.
  3. Any normal warning ("raise") -> one level up.
  4. Any "lower" signal -> one level down.
  5. Warnings and "lower" signals cancel out; the answer moves at most one level.
"""

LEVELS = ["safe", "suspicious", "phishing"]
SUSPICIOUS_FROM = 0.5
PHISHING_FROM = 0.9


def text_level(score):
    if score >= PHISHING_FROM:
        return 2
    if score >= SUSPICIOUS_FROM:
        return 1
    return 0


def text_reason(score):
    if score >= PHISHING_FROM:
        return "The wording is very similar to phishing emails"
    if score >= SUSPICIOUS_FROM:
        return "The wording has some things often seen in phishing emails"
    return "The wording looks like a normal email"


def decide(text_score, signals):
    """
    text_score : Model C's phishing probability (0 to 1)
    signals    : list of (rule, effect, reason) from link_rules / template_match / topic match

    Returns a dict: verdict, risk_score (0-100, the text model's score), reasons (list of str)
    """
    effects = [effect for _, effect, _ in signals]
    level = text_level(text_score)

    if "raise_strong" in effects:
        level = 2
    else:
        step = ("raise" in effects) - ("lower" in effects)   # -1, 0 or +1
        level = min(2, max(0, level + step))

    reasons = [text_reason(text_score)] + [reason for _, effect, reason in signals if effect != "neutral"]
    reasons += [reason for _, effect, reason in signals if effect == "neutral"]
    return {"verdict": LEVELS[level], "risk_score": round(100 * text_score), "reasons": reasons}
