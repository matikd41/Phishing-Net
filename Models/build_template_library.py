"""
build_template_library.py  -  build the library of known real OU emails (run once)

Saves template_library.pkl with:
  - vectors      : MiniLM embeddings of the real OU emails (same text the model reads)
  - subjects     : their subjects (shown in the "matches a known OU email" reason)
  - learned_ou   : link domains seen in these real OU emails that are not already on the
                   official list, not tracking links and not risky (e.g., CampusLogic)

Only embeddings, subjects and domains are saved - no email bodies.
To add new real OU emails later, add them to the CSV (label 0) and run this again.

Run from the DATA folder:   python build_template_library.py
"""
import torch  # Windows: load PyTorch before pandas/scikit-learn

import joblib
import pandas as pd

from features import make_feature_table, url_host
from link_rules import check_email
from train_embed import get_embedder

SOURCE_CSV = "ou_holdout.csv"
OUT_FILE = "template_library.pkl"

emails = pd.read_csv(SOURCE_CSV)
emails = emails[emails["label"] == 0].reset_index(drop=True)

texts = make_feature_table(emails)["text"]
vectors = get_embedder().encode(list(texts), batch_size=32, normalize_embeddings=True,
                                convert_to_numpy=True, show_progress_bar=False)

learned = set()
for _, row in emails.iterrows():
    links = check_email(row["subject"], row["body"], row["body_html"])["links"]
    learned |= {url_host(u) for u, kind in links.items() if kind == "other"}

joblib.dump({"vectors": vectors,
             "subjects": emails["subject"].fillna("").tolist(),
             "learned_ou": sorted(learned)}, OUT_FILE)

print(f"Saved {OUT_FILE}: {len(emails)} real OU emails, {len(learned)} learned link domains")
print("Learned domains:", ", ".join(sorted(learned)))
