"""
phishing_detector.py  -  the full AI check for one email, in one place

    from phishing_detector import PhishingDetector
    detector = PhishingDetector()            # loads the model files once
    result = detector.predict(subject, body, body_html="", links=[], attachments=[])

result is a dict:
    verdict       "safe" / "suspicious" / "phishing"
    risk_score    0-100, the text model's score
    reasons       list of short sentences for the results page
    model_version which model files were used

What happens inside, in order:
  1. link_rules: split off any forwarded email, sort the links, find warning signals
  2. text model (Model C): MiniLM embedding + hand-made features -> phishing score,
     using only the new part of a forwarded email
  3. template match: does it look almost the same as a known real OU email?
  4. topic match (R8): for forwarded emails, does the new part fit the forwarded part?
  5. final_decision: combine everything into one answer

Needs in the same folder: features.py, link_rules.py, template_match.py, final_decision.py,
train_embed.py, phishing_model_embed.pkl, template_library.pkl
"""
import torch  # Windows: load PyTorch before pandas/scikit-learn

import joblib
import pandas as pd

from features import make_feature_table, clean_text
from final_decision import decide
from link_rules import check_email
from template_match import template_signal
from train_embed import get_embedder, to_matrix

MODEL_FILE = "phishing_model_embed.pkl"
LIBRARY_FILE = "template_library.pkl"
MODEL_VERSION = "modelC-embed+rules-v1"

TOPIC_MATCH_LINE = 0.20   # R8: below this, the new part and the forwarded part are about different things
TOPIC_MIN_WORDS = 20      # R8 only runs when the new part has at least this many words

def _meaningful_words(text):
    """Words in the new part, leaving out short greeting / sign-off lines ("Hi John", "Thanks,")."""
    lines = [ln for ln in str(text).splitlines() if len(ln.split()) > 3]
    return clean_text("", "\n".join(lines)).split()


class PhishingDetector:
    def __init__(self, model_file=MODEL_FILE, library_file=LIBRARY_FILE):
        self.classifier = joblib.load(model_file)["classifier"]
        library = joblib.load(library_file)
        self.library_vectors = library["vectors"]
        self.library_subjects = library["subjects"]
        self.learned_ou = set(library["learned_ou"])
        self.embedder = get_embedder()

    def _embed(self, texts):
        return self.embedder.encode(list(texts), batch_size=32, normalize_embeddings=True,
                                    convert_to_numpy=True, show_progress_bar=False)

    def predict(self, subject, body, body_html="", links=(), attachments=()):
        subject, body, body_html = subject or "", body or "", body_html or ""

        # 1. link and structure rules (also splits off a forwarded email)
        checked = check_email(subject, body, body_html, extra_links=links, learned_ou=self.learned_ou)
        signals = list(checked["signals"])
        new_part = checked["new_part"]

        # 2. text model on the new part only (the HTML copy also holds any forwarded email)
        email = pd.DataFrame([{
            "subject": subject,
            "body": new_part,
            "body_html": "" if checked["is_forwarded"] else body_html,
            "attachments": ";".join(attachments),
        }])
        table = make_feature_table(email)
        vector = self._embed(table["text"])
        text_score = float(self.classifier.predict_proba(to_matrix(table, vector))[0, 1])

        # 3. template match
        tm_signal, _, _ = template_signal(vector[0], checked["links"].values(),
                                          self.library_vectors, self.library_subjects)
        if tm_signal:
            signals.append(tm_signal)

        # 4. topic match between the new part and the forwarded part (R8)
        if checked["is_forwarded"] and len(_meaningful_words(new_part)) >= TOPIC_MIN_WORDS:
            forwarded = body[len(new_part):]
            pair = self._embed([clean_text(subject, new_part), clean_text("", forwarded)])
            similarity = float(pair[0] @ pair[1])
            if similarity < TOPIC_MATCH_LINE:
                signals.append(("R8", "raise", "The new message is about something different from the "
                                               "email it forwards"))

        # 5. combine
        result = decide(text_score, signals)
        result["model_version"] = MODEL_VERSION
        return result


if __name__ == "__main__":
    detector = PhishingDetector()
    examples = {
        "Real OU style notice": (
            "OU OFFICIAL: Balance Due Immediately",
            "Your Oakland University student account has a past due balance. "
            "Please log in to MySAIL to view and pay your eBill: https://mysail.oakland.edu",
        ),
        "Job scam with Google Form": (
            "Part-time remote assistant",
            "Hiring a part-time remote assistant, $500 weekly. Apply now: https://forms.gle/abc123",
        ),
        "Job offer, apply on Handshake": (
            "Research assistant position",
            "We are hiring a part-time research assistant, $18 per hour. "
            "Apply on Handshake: https://app.joinhandshake.com/jobs/123",
        ),
    }
    for name, (subj, text) in examples.items():
        out = detector.predict(subj, text)
        print(f"\n{name}: {out['verdict']} (score {out['risk_score']})")
        for reason in out["reasons"]:
            print("  -", reason)
