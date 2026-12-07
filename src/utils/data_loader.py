"""
Data Loader — Load, validate, clean, and generate datasets.
"""

import os
import random
import pandas as pd
from src.utils.logger import logger

# ---------------------------------------------------------------------------
# Synthetic data templates
# ---------------------------------------------------------------------------
SPAM_TEMPLATES = [
    "Congratulations! You have won a ${amount} prize. Click here to claim now!",
    "URGENT: Your account has been compromised. Verify your identity immediately.",
    "FREE {item} for you! Limited time offer, act now!",
    "You are selected for a special cashback offer of {percent}%. Reply YES.",
    "Win a brand new {item}! Click the link below to enter the draw.",
    "Make money fast! Earn ${amount} per week working from home.",
    "Your loan of ${amount} has been pre-approved. No credit check required.",
    "CONGRATULATIONS! Claim your reward of ${amount} gift card now!",
    "Act now to receive exclusive discounts on {item}. Offer expires soon!",
    "WARNING: Your computer is infected! Download our antivirus now.",
    "PayPal security notice: your account access is limited. Confirm billing at https://paypa1-verify.xyz/login",
    "Microsoft 365 password expires in {days} hours. Keep current access via http://office365-auth.top/sso",
    "Amazon Order Notice: billing card declined. Update details at http://amzn-support-billing.click/update",
    "Google Workspace alert: suspicious sign-in from 185.44.12.9. Verify immediately: http://g00gle-check.bid/auth",
    "CEO {name}: Need an urgent wire transfer of ${amount} before 4 PM today for vendor acquisition, reply now",
    "MetaMask wallet synchronization required: verify your 12-word seed phrase at https://metamask-restore.xyz",
    "Netflix billing suspended due to payment error: reactivate at https://netf1ix-account.ga/billing",
    "Binance airdrop allocation ready: connect wallet for ${amount} bonus at https://b1nance-claim.tk",
    "Unclaimed tax refund of ${amount} approved. Submit routing details at http://192.168.10.55/refund",
    "Apple ID locked: verify ownership within 24 hours at https://app1e-support-id.men/unlock",
]

HAM_TEMPLATES = [
    "Hi {name}, just wanted to follow up on our meeting yesterday.",
    "Please find attached the quarterly report for your review.",
    "Reminder: team standup is at 10 AM tomorrow in the conference room.",
    "Hey {name}, are you available for a quick call this afternoon?",
    "The project deadline has been moved to next Friday. Please plan accordingly.",
    "Thanks for sending over the documents, I'll review them by end of day.",
    "Could you please share the updated spreadsheet with the latest numbers?",
    "I've completed the code review for the pull request. See my comments.",
    "Happy birthday {name}! Hope you have a wonderful day!",
    "Let's schedule a meeting to discuss the new feature requirements.",
    "The server maintenance is scheduled for this Saturday from 2-4 AM.",
    "Great job on the presentation today, {name}! Very well done.",
    "Please confirm your attendance for the company picnic next week.",
    "Your PayPal payment receipt: you paid ${amount}.00 to CloudHost at https://www.paypal.com/myaccount/activity",
    "Amazon order shipped: track package delivery status inside https://www.amazon.com/orders",
    "Microsoft account security update: passkey added on workstation. Review at https://account.microsoft.com/security",
    "Google Workspace billing invoice #{amount} is ready for download at https://admin.google.com",
    "GitHub pull request #412 merged by {name}: CI pipeline passed all automated checks.",
    "Finance team: Q3 wire reconciliation ledger attached in PDF for Monday audit review.",
    "Netflix monthly billing confirmation: receipt sent for ${percent}.99 subscription renewal.",
]

NAMES = ["Alex", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Sam", "Quinn"]
ITEMS = ["iPhone", "laptop", "vacation", "car", "tablet", "watch", "TV", "camera"]


def _fill_template(template: str) -> str:
    """Fill a template string with random placeholder values."""
    return (
        template.replace("{name}", random.choice(NAMES))
        .replace("{item}", random.choice(ITEMS))
        .replace("{amount}", str(random.randint(50, 50000)))
        .replace("{percent}", str(random.randint(5, 80)))
        .replace("{days}", str(random.randint(3, 30)))
    )


def generate_sample_dataset(path: str, n: int = 1000) -> pd.DataFrame:
    """
    Generate a synthetic email dataset with *n* rows (50 / 50 spam / ham).
    Saves to *path* and returns the DataFrame.
    """
    rows = []
    pairs = n // 2
    for _ in range(pairs):
        rows.append(
            {"text": _fill_template(random.choice(SPAM_TEMPLATES)), "label": "spam"}
        )
        rows.append(
            {"text": _fill_template(random.choice(HAM_TEMPLATES)), "label": "ham"}
        )
    if n % 2 == 1:
        rows.append(
            {"text": _fill_template(random.choice(HAM_TEMPLATES)), "label": "ham"}
        )
    random.shuffle(rows)
    df = pd.DataFrame(rows)
    out_dir = os.path.dirname(path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    df.to_csv(path, index=False)
    logger.info("Generated synthetic dataset with %d rows → %s", len(df), path)
    return df


# Common alternative column names that map to the canonical 'text' / 'label' columns
_TEXT_ALIASES = ["message", "email", "body", "content", "subject", "v2"]
_LABEL_ALIASES = ["spam", "category", "class", "type", "v1", "target", "sentiment"]


def load_dataset(path: str) -> pd.DataFrame:
    """
    Load a CSV dataset and validate (or auto-map) required columns.

    The function accepts any CSV that has *at least* a text column.  It will
    try to locate columns named ``text`` and ``label`` first, then fall back
    to a list of well-known aliases so that popular public datasets (Enron,
    SpamAssassin, SMS Spam Collection, Kaggle spam datasets …) work without
    pre-processing.

    If no label column can be found at all, every row is labelled ``'ham'``
    and a warning is emitted — useful for inference-only datasets.
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"Dataset not found: {path}")

    df = pd.read_csv(path)
    df.columns = df.columns.str.strip()
    col_map = {c.lower(): c for c in df.columns}

    # ── text column ──────────────────────────────────────────────────────────
    if "text" not in df.columns:
        if "text" in col_map:
            df = df.rename(columns={col_map["text"]: "text"})
        else:
            matched_alias = next((a for a in _TEXT_ALIASES if a in col_map), None)
            if matched_alias is None:
                # last resort: pick the first string/object-typed column that isn't a label column
                str_cols = [
                    c
                    for c in df.columns
                    if c.lower() not in ({"label"} | set(_LABEL_ALIASES))
                    and (
                        pd.api.types.is_string_dtype(df[c])
                        or pd.api.types.is_object_dtype(df[c])
                    )
                ]
                if not str_cols:
                    raise ValueError(
                        f"Cannot find a suitable text column in {path}. "
                        f"Columns present: {list(df.columns)}"
                    )
                matched = str_cols[0]
                logger.warning(
                    "No recognised text column found — using '%s' as 'text'.", matched
                )
            else:
                matched = col_map[matched_alias]
                logger.info("Remapping column '%s' → 'text'.", matched)
            df = df.rename(columns={matched: "text"})
            col_map = {c.lower(): c for c in df.columns}

    # ── label column ─────────────────────────────────────────────────────────
    if "label" not in df.columns:
        if "label" in col_map:
            df = df.rename(columns={col_map["label"]: "label"})
        else:
            matched_alias = next((a for a in _LABEL_ALIASES if a in col_map), None)
            if matched_alias is None:
                logger.warning(
                    "No label column found in %s — defaulting all rows to 'ham'. "
                    "The model will be trained / evaluated without ground-truth labels.",
                    path,
                )
                df["label"] = "ham"
            else:
                matched = col_map[matched_alias]
                logger.info("Remapping column '%s' → 'label'.", matched)
                df = df.rename(columns={matched: "label"})

    logger.info("Loaded dataset with %d rows from %s", len(df), path)
    return df


def clean_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """
    Remove null text rows and normalise labels to 'spam' / 'ham'.
    """
    before = len(df)
    df = df.dropna(subset=["text"]).copy()
    df["label"] = (
        df["label"]
        .astype(str)
        .str.strip()
        .str.lower()
        .replace(
            {"1": "spam", "1.0": "spam", "0": "ham", "0.0": "ham", "phishing": "spam"}
        )
    )
    df = df[df["label"].isin(["spam", "ham"])]
    logger.info("Cleaned dataset: %d → %d rows", before, len(df))
    return df
