"""
template_match.py  -  compare an email with known real OU emails

If a new email looks almost the same as a real OU email we already know, and its
links look normal, that lowers the risk a little:
  - matches a known OU email and its links look normal   -> "lower"
  - anything else                                        -> no signal

Template match never raises risk. An unknown link is not proof of anything (real OU
emails link to services we may not know yet, like CampusLogic or the OU Credit Union).
Risky links are handled by link_rules.py.

"Looks almost the same" = cosine similarity of the MiniLM embeddings >= MATCH_LINE.
MATCH_LINE = 0.80 was fixed before testing: in a check on training emails, even two
halves of the same email scored above 0.76 only 5% of the time.

The library is a set of real OU emails (embeddings + subjects). Embeddings must be
normalized (length 1), which is how train_embed.py makes them.
"""

import numpy as np

MATCH_LINE = 0.80

# link types (from link_rules.link_type) that are normal for a real OU email
NORMAL_LINK_TYPES = {"official_ou", "learned_ou", "tracker", "ignored"}


def closest_template(email_vec, library_vecs, skip=()):
    """Return (best_similarity, best_index) over the library, ignoring indexes in `skip`."""
    sims = library_vecs @ email_vec
    for i in skip:
        sims[i] = -1.0
    best = int(np.argmax(sims))
    return float(sims[best]), best


def template_signal(email_vec, link_types, library_vecs, library_subjects, skip=()):
    """
    email_vec        : normalized embedding of the email (new part only if forwarded)
    link_types       : the link types found by link_rules.check_email (its "links" values)
    library_vecs     : normalized embeddings of the known OU emails, shape (n, 384)
    library_subjects : their subjects, used in the reason text
    skip             : library indexes to leave out (used for the fair tests)

    Returns (signal, similarity, matched_subject). signal is a (rule, effect, reason)
    tuple, or None when nothing matches.
    """
    sim, best = closest_template(email_vec, library_vecs, skip)
    if sim < MATCH_LINE:
        return None, sim, None

    subject = library_subjects[best]
    if set(link_types) - NORMAL_LINK_TYPES:
        return None, sim, subject
    return (("TM", "lower",
             f'Matches a known OU email ("{subject}") and its links look normal'),
            sim, subject)
